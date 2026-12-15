"""Materialize locked build commands and run compiler and linker probes."""

import json
from hashlib import sha256
import os
import re
import shlex
import shutil
from pathlib import Path
import target_paths

import batch_dependencies
import blink_toolchain
import gnu_guest
import clang_frontend
import diagnostics
import layout_align
import project_layout
import rebuild as package
import run_metrics
from run_store import UNFINISHED
from elf_verify import (
    digest,
)
from source_safety import check_expanded, safe_source
from stage_runtime import LIMIT, ZIG, read_json, tool_versions, write, write_json

import toolchains


class BuildStages:
    def library_dir(self, out=None):
        if out is not None and (out.parent / "dependencies").is_dir():
            return out.parent / "dependencies"
        root = target_paths.sysroot()
        return Path(os.environ.get("SO2SRC_LIBDIR", root / "usr/lib64")).resolve()

    def dependencies(self, s, needed, *, destination=None):
        work = destination if destination is not None else self.folder(s)
        folder = work / "dependencies"
        linked = []
        # Inputs imported via HTTP are stored under hashes. Preserve the ELF dependency name.
        with self.ws.library.lock:
            entries = {e["id"]: e["name"] for e in self.ws.library.entries}
            paths = dict(self.ws.library.paths)
        providers = self.store.providers(s["job"]) if s.get("job") else {}
        scope = self.store.batch_scope(s["job"]) if s.get("job") else None
        provenance = {}
        for name in needed:
            if not re.fullmatch(r"[\w.+-]+", name) or name in (".", ".."):
                raise ValueError("无效的动态库名称")
            if name in providers:
                provider = providers[name]
                folder.mkdir(exist_ok=True)
                clean = self.root / provider["id"] / "clean"
                rebuilt, verdict = clean/"candidate.so", clean/"independent.json"
                if provider["state"] not in UNFINISHED and rebuilt.is_file() and verdict.is_file() and read_json(verdict)["exact"]:
                    staged = folder/(name + ".new")
                    shutil.copyfile(rebuilt, staged)
                    if digest(staged) != read_json(verdict)["rebuiltSha256"]:
                        staged.unlink()
                        raise ValueError("批内依赖与独立复验记录摘要不符 " + name)
                    staged.replace(folder/name)
                    origin = "rebuilt"
                else:
                    batch_dependencies.stub(paths[provider["lib"]], folder/name, name)
                    origin = "stub"
                provenance[name] = dict(origin=origin, provider=provider["id"], sha256=digest(folder/name))
                linked.append(name)
                continue
            # OCI and native compilers own their default sysroot. Only use an external
            # library from the workspace or a directory explicitly selected for this run.
            path = self.library_dir() / name
            if not (os.environ.get("SO2SRC_LIBDIR") and path.is_file()):
                matches = {
                    p for key, p in paths.items()
                    if key != s["lib"] and (scope is None or key in scope)
                    and Path(entries.get(key, "")).name == name
                }
                if len(matches) > 1:
                    raise ValueError("工作区同名依赖不唯一，请用 SO2SRC_LIBDIR 指定 " + name)
                if matches:
                    path = matches.pop()
                elif s.get("profile", toolchains.HOST)["kind"] not in ("host", "blink") or not path.is_file():
                    provenance[name] = dict(origin="toolchain-sysroot")
                    continue
            folder.mkdir(exist_ok=True)
            if not (folder / name).exists():
                tmp = folder / (name + ".new")
                shutil.copyfile(path, tmp)
                tmp.replace(folder / name)
            provenance[name] = dict(origin="original" if path in paths.values() else "sysroot",
                                    sha256=digest(folder/name))
            linked.append(name)
        write_json(work/"dependency-provenance.json", provenance)
        return linked

    def build_files(
        self,
        directory,
        soname,
        opt,
        language="c",
        frame_pointer=False,
        linked=(),
        profile=None,
        flags=None,
        libraries=None,
        needed=None,
        *, stage="full", project=(), target_object=None, metrics_dir=None, sweep_failures=None,
        measurement_phase="definitions",
    ):
        profile = profile or toolchains.HOST
        oci = profile["kind"] == "oci"
        flags = flags if flags is not None else [opt]
        libraries = libraries or self.library_dir(directory)
        historical = profile["kind"] == "blink"
        guest_gcc = historical and profile.get("guestFamily") == "gcc"
        system = profile["kind"] in ("oci", "native", "sysroot", "blink")
        compiler = (
            shlex.quote(profile.get("cc", "gcc")) if system else '"${CLANG:-clang}"'
        )
        linker = (
            shlex.quote(profile.get("ld", profile.get("cc", "gcc")))
            if system
            else '"${ZIG:-zig}" ld.lld'
        )
        driver = system and profile.get("linkDriver", "ld" not in profile)
        if profile["kind"] == "sysroot":
            compiler += ' --sysroot="${SO2SRC_SYSROOT:?}"'
            linker += ' --sysroot="${SO2SRC_SYSROOT:?}"'
        target = [] if system else ["--target=x86_64-unknown-linux-gnu", "-nostdlibinc"]
        mode = profile.get("linkMode", "shared")
        relocation = {"shared": "-fPIC", "pie": "-fPIE", "static-pie": "-fPIE",
                      "executable": "-fno-pie", "static": "-fno-pie"}[mode]
        ccflags = [
            *target,
            *(
                [relocation]
                if not profile.get("flagsKnown") and not set(flags).intersection(
                    {"-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pie", "-fno-PIE", "-fno-pic", "-fno-PIC"})
                else []
            ),
            *flags,
            *(["-fno-omit-frame-pointer"] if frame_pointer else []),
        ]
        units = project or [dict(source="candidate.c", object="candidate.o", language=language, flags=[])]
        layout = profile.get("layout", {})
        layout_align.materialize(directory, layout)
        auxiliary = layout_align.auxiliary_files(directory)
        if project:
            if not (directory / "project.json").exists():
                project_layout.materialize(directory, project_layout.draft(directory, legacy_plan=project), project)
            write(directory / "CMakeLists.txt", project_layout.cmake(project, auxiliary))
        compile_lines, preprocess_lines = [], []
        for tu in units:
            obj, src = tu["object"], tu["source"]
            local_flags = tu["flags"] if not profile.get("flagsKnown") else []
            local_flags = [*local_flags, *layout.get("unitFlags", {}).get(obj, ())]
            if layout.get("pool"):
                local_flags += ["-include", "layout-pool.h"]
                if tu == units[0]:
                    local_flags += ["-DSO2SRC_DEFINE_LITERALS"]
            args = [*ccflags, *local_flags, *(["-Iinclude"] if project else []), "-x", tu["language"]]
            helper = layout_align.helper_name(obj,tu["language"]) if project and historical and not guest_gcc else None
            helper_line = ""
            effective = [*ccflags, *local_flags]
            if "-fplt" in local_flags:
                effective = [f for f in effective if f != "-fno-plt"]
            if guest_gcc:
                if tu["language"] != "c" or layout.get("helpers"):
                    raise ValueError("GNU guest requires a C translation unit without LLVM helpers")
                command, pre = gnu_guest.commands(profile, effective, src, obj, project)
                compile_lines.append(command)
                preprocess_lines.append(pre)
                continue
            if historical:
                args = [*blink_toolchain.compile_flags(effective,tu["language"]),
                        *(["-Iinclude"] if project else []), "-x", tu["language"]]
                compiler = "guest_cc " + shlex.quote(tu["language"]) + " " + shlex.quote(profile["cc"])
                if helper in layout.get("helpers",{}):
                    safe_source((directory/helper).read_text(),language=tu["language"],**project_layout.source_policy(project))
                    helper_mode = layout.get("helperMode",{}).get(helper,"-fno-plt")
                    helper_flags = [f for f in args if f not in ("-fno-plt","-fplt")]
                    if helper_mode == "-fno-plt":
                        helper_flags.append(helper_mode)
                    if helper in layout.get("preserveHelperCalls", ()):
                        # The shim is always_inline. Retain the distinct
                        # imported operator it invokes when link evidence
                        # shows that operation survived in the original.
                        helper_flags.append("-fno-inline")
                    helper_line = compiler+" "+shlex.join([*helper_flags,"-emit-llvm-bc",helper,"-o",obj+".bc"])+"\n"
                    args.extend(["-mlink-builtin-bitcode",obj+".bc"])
            command = [*args, "-emit-obj" if historical else "-c", src, "-o", obj]
            if (measurement_phase == "interface" and stage == "object"
                    and profile["kind"] in ("host", "native", "sysroot")):
                command.append("-fdiagnostics-parseable-fixits")
            if historical:
                command.extend(["-dependency-file", str(Path(obj).with_suffix(".d")), "-MT", obj, "-sys-header-deps"])
            if (profile["kind"] in ("native", "sysroot") or
                    profile["kind"] in ("host", "oci") and project and metrics_dir and (metrics_dir / "schedule.jsonl").exists()):
                command.extend(["-MD", "-MF", str(Path(obj).with_suffix(".d")) if project else "headers.d"])
            compile_lines.append(helper_line + compiler + " " + shlex.join(command))
            expanded = str(Path(obj).with_suffix(".i"))
            # Stream the complete -E output through an already open host
            # descriptor, just like the guest linker. Avoid the guest's
            # temporary-file/rename path for large system headers.
            pre_args = [*(args[:-2] if helper_line else args), "-E", src,
                        "-o", "-" if historical else expanded]
            redirect = " > " + shlex.quote(expanded) if historical else ""
            preprocess_lines.append(compiler + " " + shlex.join(pre_args) + redirect)
        ld = {"shared": ["-shared"], "pie": ["-pie"],
              "executable": ["-no-pie"] if driver else [],
              "static": ["-static"],
              "static-pie": ["-static-pie"] if driver else ["-static", "-pie", "--no-dynamic-linker"]}[mode]
        if not profile.get("allowUndefined"):
            ld.append("-Wl,--no-undefined" if driver else "--no-undefined")
        ld.extend(profile.get("ldflags", []))
        if profile["kind"] in ("native", "sysroot"):
            ld.append("-Wl,-t" if driver else "-t")
        if soname and mode == "shared":
            ld += (
                ["-Xlinker", "-soname", "-Xlinker", soname]
                if driver
                else ["-soname", soname]
            )
        objects = layout.get("objects", [tu["object"] for tu in units])
        prelink = ""
        if layout.get("inputOrder"):
            if profile["kind"] not in ("host", "blink") or not project or driver:
                raise ValueError("当前链接器不支持输入节重排")
            # Keep the direct compiler outputs as evidence. Do not combine
            # independent TUs or let their local symbols change owners.
            ordered = []
            for i, obj in enumerate(objects):
                dest = f"ordered_{i}.o"
                command = ("guest " + linker + ("" if guest_gcc else " --no-threads") if historical else linker)
                output = "-o - > " + dest if historical and not guest_gcc else "-o " + dest
                prelink += f"{command} -r -T input-order.ld {shlex.quote(obj)} {output}\n"
                ordered.append(dest)
            objects = ordered
        ld.extend(objects)
        deps = list(needed if system and needed is not None else linked)
        if deps:
            ld += ["-Wl,--no-as-needed" if driver else "--no-as-needed"]
        args = [
            (
                '"${SO2SRC_LIBDIR:?}"/' + shlex.quote(n)
                if n in linked
                else shlex.quote("-l:" + n)
            )
            for n in deps
        ]
        preamble = ('#!/bin/sh\nset -eu\ncd "$(dirname "$0")"\n'
                    'unset CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH\n')
        compile_line = "\n".join(compile_lines) + "\n"
        link_line = linker + " " + " ".join([shlex.join(ld), *args, "-o candidate.so"]) + "\n"
        shell_start = preamble
        if historical:
            preamble += blink_toolchain.shell(profile)
            crt = profile["crt"]
            start = ['"$tools"/'+shlex.quote(crt[n]) for n in blink_toolchain.start_objects(layout) if n in crt]
            end = ['"$tools"/'+shlex.quote(crt[n]) for n in ("crtendS.o","crtn.o") if n in crt]
            options = [] if guest_gcc else ["--no-threads"]
            dest = "-o candidate.so" if guest_gcc else "-o - > candidate.so"
            link_line = " ".join(["guest", shlex.quote(profile["ld"]), *options,
                                  *start, shlex.join(ld), *args, *end, dest]) + "\n"
        link_line = prelink + link_line
        script_body = compile_line + link_line
        if project:
            actions = [f'  {tu["object"]}) {line} ;;' for tu, line in zip(units, compile_lines, strict=True)]
            script_body = "\n".join(['case "${1:-all}" in', *actions, '  link) ' + link_line.rstrip() + ' ;;',
                                     '  all)', compile_line + link_line + '    ;;', '  *) exit 2 ;;', 'esac', ''])
        write(directory / "build.sh", preamble + script_body)
        script = "build.sh"
        if stage in ("object", "link"):
            script = "probe.sh"
        write_json(directory / "linked.json", list(linked))
        if oci and project and metrics_dir and (metrics_dir / "schedule.jsonl").exists():
            profile = dict(profile, collectDepfiles=True)
        write_json(directory / "toolchain.json", dict(profile, selectedFlags=flags))
        env = dict(ZIG=str(ZIG), SO2SRC_LIBDIR=str(libraries))
        if profile["kind"] == "sysroot":
            env["SO2SRC_SYSROOT"] = profile["sysroot"]
        if historical:
            env.update(SO2SRC_BLINK_ROOT=profile["root"], SO2SRC_SYSROOT=profile["sysroot"])
        if profile["kind"] == "host":
            env["CLANG"] = toolchains.host_clang()

        active = [i for i, tu in enumerate(units) if target_object is None or tu["object"] == target_object]
        if target_object and (stage != "object" or len(active) != 1):
            raise ValueError("未知的局部试编目标")
        policy = project_layout.source_policy(project)

        def run_script(name, phase):
            run_metrics.record(metrics_dir, phase, target=target_object, phase=measurement_phase)
            ok = False
            try:
                if oci:
                    result = package.container_build(profile, directory, libraries, linked, stage=phase,
                                                     target_object=target_object)
                else:
                    action = [target_object] if target_object and phase == "object" else []
                    # Blink executes both the guest compiler and the linker
                    # under emulation. A full build may contain multiple TUs.
                    # This bounds the producer only. The independent sandbox
                    # keeps its own resource limits and acceptance criteria.
                    timeout = 60
                    if historical and phase in ("preprocess", "full", "object", "link"):
                        timeout = min(900, 180 * max(1, len(active)))
                    result = self._execute(["/bin/sh", "-x", name, *action], directory, env=env, timeout=timeout)
                ok = not result["code"]
                if not ok and historical and not guest_gcc and metrics_dir and phase != "link":
                    # Only driver/frontend diagnostics without source locations.
                    # A model edit cannot change the locked compiler invocation.
                    for stream in ("diagnosticStart", "stderr"):
                        for line in (result.get(stream) or "").splitlines():
                            if re.match(r"^(?:clang(?:-\d+)?(?: -cc1)?: )?error: "
                                        r"(?:unknown argument|unsupported option|invalid argument|"
                                        r"unknown option|unsupported argument)[: ]", line):
                                run_metrics.schedule(metrics_dir, "toolchain-error", stage=phase,
                                                     target=target_object, diagnostic=line[:500])
                                raise RuntimeError("目标编译器拒绝构建参数，已停止源码修复 · " + line[:500])
                return result
            finally:
                run_metrics.record(metrics_dir, "execution", stage=phase, phase=measurement_phase, ok=ok,
                                   target=target_object, units=len(active) if phase != "link" else 0)

        failure_key = None
        if stage != "link":
            try:
                inspect_units = []
                preprocess = stage == "preprocess"
                for i in active:
                    tu = units[i]
                    source = safe_source((directory / tu["source"]).read_text(), language=tu["language"],
                                         declarations=tu.get("initializersOnly", False), **policy)
                    if tu["language"] == "c++" or re.search(r"attribute|\[\[|\basm\b", source):
                        inspect_units.append(tu)
                    preprocess |= "#" in source
                if preprocess:
                    preprocess_script = "\n".join(preprocess_lines[i] for i in active) + "\n"
                    write(directory / "probe.sh", preamble + preprocess_script)
                    log = run_script("probe.sh", "preprocess")
                    if historical and log["code"] == 124:
                        # A stuck guest must not turn every body in this TU
                        # into an individual retry. Start the same mandatory
                        # preprocessing from scratch once, never use a partial
                        # translation even if its file happens to exist.
                        for i in active:
                            (directory / Path(units[i]["object"]).with_suffix(".i")).unlink(missing_ok=True)
                        if not guest_gcc:
                            # Disable guest JIT on the retry. This does not
                            # change the compiler, inputs or target flags.
                            interpreter = blink_toolchain.shell(profile, interpreter=True)
                            write(directory / "probe.sh", shell_start + interpreter + preprocess_script)
                        log = run_script("probe.sh", "preprocess")
                    if log["code"]:
                        return [log]
                    for i in active:
                        tu = units[i]
                        owned = {tu["source"], *("include/"+name for name in policy["controlled_headers"])}
                        owned.update(auxiliary)
                        if project:
                            owned.add(tu["header"])
                            owned.update(name for group in project for name in group.get("extraHeaders", ()))
                        check_expanded(directory / Path(tu["object"]).with_suffix(".i"), tu["language"], owned, **policy)
                    if stage == "preprocess":
                        return [log]
                    if sweep_failures is not None and stage == "object" and not target_object and not layout:
                        failure_key = sweep_failures.key(directory, units, ccflags)
                        cached = sweep_failures.lookup(failure_key)
                        if cached:
                            run_metrics.record(metrics_dir, "reusedFrontendError", phase=measurement_phase)
                            return [cached]
                for tu in inspect_units:
                    # Parse only a validated, complete TU. The target compiler still owns
                    # syntax diagnostics when its dialect or headers differ from Clang's.
                    frontend = dict(profile, selectedFlags=ccflags)
                    if sweep_failures is None or target_object or layout:
                        clang_frontend.check_policy(clang_frontend.tree(directory, tu, frontend))
                    else:
                        raw = (directory / tu["source"]).read_bytes()
                        key = (tu["source"], sha256(raw).digest(),
                               sweep_failures.key(directory, [tu], ccflags) if preprocess else
                               tuple(f for f in ccflags if not sweep_failures._codegen.fullmatch(f)))
                        sweep_failures.check(directory, tu, frontend, key)
            except ValueError as exc:
                return [dict(command="source_safety", code=1, stdout="", stderr=str(exc))]
        if stage in ("object", "link"):
            write(directory / script, preamble + (compile_line if stage == "object" else link_line))
        log = run_script("build.sh" if target_object else script, stage)
        if failure_key is not None:
            sweep_failures.remember(failure_key, log)
        if stage != "object" and profile["kind"] in ("native", "sysroot") and not log["code"]:
            files = package.native_inputs(
                directory, profile, log["stdout"], language, libraries, linked
            )
            write_json(
                directory / "toolchain.json",
                dict(profile, selectedFlags=flags, nativeInputs=files),
            )
        if stage != "object" and historical and not log["code"]:
            write_json(directory/"toolchain.json", dict(profile, selectedFlags=flags,
                       lockedInputs=blink_toolchain.lock_headers(profile,directory,units)))
        return [log]

    def compile_attempt(self, s, out, index, opt, linked):
        profile = s.get("profile", toolchains.HOST)
        trials = []
        libraries = self.library_dir(out)
        failures = (clang_frontend.SweepFailures() if run_metrics.enabled()
                    and profile["kind"] in ("host", "blink") else None)

        def build(folder, flags, *, stage="full"):
            if s.get("scheduler") != "graph":
                return execute(folder, flags, stage)
            from scheduler import compiler_action
            return compiler_action(out.parent, folder, s, stage, profile, flags, index, execute)

        def execute(folder, flags, stage):
            logs = self.build_files(
                folder,
                index["soname"],
                opt,
                s.get("language", "c"),
                s.get("framePointer", False),
                linked,
                profile,
                flags,
                libraries,
                index["dependencies"],
                stage=stage, project=index.get("translationUnits", []), metrics_dir=out.parent,
                sweep_failures=failures, measurement_phase="repair" if s.get("turn", 1) > 1 else "definitions",
            )
            return logs

        flags = list(profile.get("cflags", []))
        if s.get("partialGraph"):
            flags = toolchains.graph_flags(profile, opt)
        elif not profile.get("flagsKnown") and not any(
            f.startswith("-O") for f in flags
        ):
            flags.append(opt)
        pinned = out / "repair-build.json"
        if pinned.exists():
            configuration = read_json(pinned)
            profile = dict(profile, ldflags=configuration["ldflags"], layout=configuration.get("layout", {}))
            flags = configuration["flags"]
            if s.get("scheduler") == "graph" and (out / "repair.json").is_file():
                from scheduler import rebuild_selected
                return rebuild_selected(self, s, index, out, configuration, linked), trials
        if not profile.get("flagsKnown") and not pinned.exists() and not s.get("partialGraph"):
            project = index.get("translationUnits", [])
            logs, trials = self.sweep_flags(out, dict(profile, language=s.get("language", profile.get("language", "c"))),
                                            flags, build, index["units"], project)
            if run_metrics.enabled() and logs[-1]["code"]:
                guard = clang_frontend.system_record_guard(logs[-1], profile, project)
                if guard and guard not in flags:
                    # Retain the original evidence header. A successful retry
                    # persists the guard in selectedFlags and the rebuild script.
                    retry = [*read_json(out/"toolchain.json")["selectedFlags"], guard]
                    logs = build(out, retry)
                    trials.append(dict(stage="full", flags=retry, systemRecordGuard=guard,
                                       ok=logs[-1]["code"] == 0))
            return logs, trials
        return build(out, flags), trials

    def compile(self, s):
        out = self.attempt(s)
        opt = s.get("opt", "-O2")
        profile = s.get("profile", toolchains.HOST)
        index = read_json(self.folder(s) / "index.json")
        if s.get("partialGraph"):
            files = set(s["partialGraph"]["files"])
            index["translationUnits"] = [u for u in index["translationUnits"] if u["source"] in files]
            if not index["translationUnits"] or not files == {u["source"] for u in index["translationUnits"]}:
                raise ValueError("inconsistent graph subset")
        linked = self.dependencies(s, index["dependencies"])
        missing = [n for n in index["dependencies"] if n not in linked]
        if profile["kind"] == "host" and missing:
            message = "缺少目标动态依赖 · " + ", ".join(missing)
            return dict(
                built=False, status="partial", halt=True, reason=message
            ), dict(ok=False, missingLibraries=missing)
        logs, trials = self.compile_attempt(s, out, index, opt, linked)
        ok = logs[-1]["code"] == 0
        earlier = (s.get("partialGraph") or {}).get("beforeExpansion")
        if (not ok and earlier and s["turn"] == 1 and s.get("scheduler") == "graph"
                and not (out.parent / "draft-input.json").exists()):
            # Restore only the source from this invocation's measured
            # pre-expansion component. Rebuild in a new attempt, including
            # the normal source checks, original link and isolated verdict.
            prior = out.parent / "before-expansion"
            full = read_json(out.parent / "index.json")
            plan = [u for u in full["translationUnits"] if u["source"] in earlier["files"]]
            destination = self.attempt(s, 2)
            destination.mkdir(exist_ok=True)
            project_layout.materialize(destination, project_layout.draft(prior), plan)
            keys = read_json(prior / "units.json")
            write_json(destination / "units.json", keys)
            run_metrics.schedule(out.parent, "expansion-build-failure", functions=keys,
                                 diagnostic=logs[-1]["stderr"][-2000:], turn=1)
            changes, payload = self.compile(dict(s, turn=2, partialGraph=earlier))
            changes.update(turn=2, partialGraph=earlier)
            payload.update(rejectedExpansion=logs, priorTrials=trials)
            return changes, payload
        reason = "编译与链接成功" if ok else "构建失败"
        changes = dict(
            built=ok, reason=reason, feedback=logs[-1]["stderr"][-2000:] or reason
        )
        if ok and s.get("scheduler") == "graph" and (out / "repair.json").is_file():
            # Only a reproduced snapshot can renew a model round. The local
            # compiler trial budget stays job-wide in activity.jsonl.
            pending = read_json(out / "repair.json").get("interfaceSelection")
            if pending and pending["functions"]:
                changes["functionRounds"] = {k: n for k, n in s.get("functionRounds", {}).items()
                                             if k not in pending["functions"]}
        if not ok:
            if (out / "repair-build.json").is_file():
                # Trials used this exact source and configuration. A failed
                # rebuild must not trigger a whole-TU rewrite of frozen bodies.
                changes.update(status="partial", halt=True, reason="已试编的修复快照复编失败")
                return changes, dict(ok=False, commands=logs, trials=trials)
            index = read_json(self.folder(s) / "index.json")
            diagnosis = diagnostics.build_failure(
                logs,
                project_layout.draft(out),
                s.get("language", "c"),
                index["dependencies"],
            )
            changes.update(
                diagnosis=diagnosis, feedback=json.dumps(diagnosis, ensure_ascii=False)
            )
            if diagnosis["action"] == "resolve-imports":
                needed = index["dependencies"]
                missing = [
                    n
                    for n in needed
                    if not re.fullmatch(r"[\w.+-]+", n)
                    or n in (".", "..")
                    or not (self.library_dir(out) / n).is_file()
                ]
                diagnosis["missingLibraries"] = missing
                if needed and not missing and not s.get("linked"):
                    changes["linked"] = needed
                else:
                    changes.update(
                        halt=True,
                        status="partial",
                        reason=diagnosis["error"] + " · " + ", ".join(missing),
                    )
            if diagnosis["action"] == "inspect-toolchain":
                changes.update(halt=True, status="partial", reason=diagnosis["error"])
        if not ok and s["turn"] >= LIMIT:
            changes["status"] = "partial"
        if not ok and s.get("scheduler") == "graph" and (
                s.get("partialGraph") or changes.get("diagnosis", {}).get("action") != "resolve-imports"):
            context = "历史草稿构建失败" if (out.parent / "draft-input.json").is_file() else "逐簇复验后的最终构建失败"
            changes.update(status="partial", halt=True, reason=context + " · " +
                           changes.get("diagnosis", {}).get("error", reason))
        return changes, dict(
            commands=logs,
            diagnosis=changes.get("diagnosis"),
            ok=ok,
            optimization=opt,
            trials=trials,
            toolchain=read_json(out / "toolchain.json"),
            tools=(dict(compiler=profile.get("compiler", profile.get("cc","gcc")), linker=profile.get("ld","driver"))
                   if profile["kind"] in ("native", "sysroot", "oci", "blink") else tool_versions()),
        )
