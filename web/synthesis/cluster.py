"""Materialize and measure one TU edit against a frozen set of sibling objects."""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

import diagnostics
from elf_verify import dynamic_contract
from function_repair import location
import project_layout
import run_metrics
import source_batches
from source_safety import safe_source
from stage_runtime import write_json
from synthesis import abi_probe, declarations, graph_objects, versions


def evidence_interfaces(work, plan, groups):
    """Extract declarations only from actual, complete decompiler definitions."""
    drafts = source_batches.dwarf_drafts(work / "original.so", plan, groups)
    result = {}
    for i, (tu, group) in enumerate(zip(plan, groups, strict=True)):
        language = tu["language"]
        signatures, bodies = [], {}
        by_name = {u["name"]: u for u in group}
        sources = [drafts[i]] if drafts else [u["code"] for u in group]
        for source in sources:
            if not source:
                continue
            try:
                tree = source_batches.parse(source, language)
            except ValueError:
                continue
            edits = []
            for node in tree.named_children:
                functions = list(source_batches.descendants(node, "function_definition"))
                if not functions:
                    continue
                if len(functions) != 1:
                    continue
                fn, = functions
                body = fn.child_by_field_name("body")
                unit = by_name.get(source_batches.declarator_name(fn))
                if not unit or not body or fn.has_error or body.type != "compound_statement":
                    continue
                prefix = ""
                if unit.get("local") and not any(c.type == "storage_class_specifier" for c in fn.named_children):
                    prefix = "static "
                elif unit.get("hidden"):
                    prefix = '__attribute__((visibility("hidden"))) '
                if (language == "c++" and not unit.get("local") and not unit["name"].startswith("_Z")
                        and node.type == "function_definition"):
                    prefix = 'extern "C" ' + prefix
                lo, hi = body.start_byte - node.start_byte, body.end_byte - node.start_byte
                prototype = prefix + (node.text[:lo] + b";" + node.text[hi:]).decode()
                if drafts:
                    edits.append((node.start_byte, node.end_byte, prototype.encode()))
                else:
                    signatures.append(prototype)
                key = unit.get("key", unit["name"])
                if key in bodies:
                    raise ValueError("ambiguous decompiled definition " + key)
                bodies[key] = prefix + node.text.decode()
            if drafts:
                data = source.encode()
                for a, b, replacement in reversed(edits):
                    data = data[:a] + replacement + data[b:]
                signatures.append(data.decode())
        result[tu["source"]] = ("\n".join(signatures), bodies)
    return result


@dataclass
class Snapshot:
    interfaces: dict = field(default_factory=dict)
    definitions: dict = field(default_factory=dict)
    objects: dict = field(default_factory=dict)
    indices: dict = field(default_factory=dict)
    included: dict = field(default_factory=dict)
    shared: dict = field(default_factory=dict)
    inline_headers: dict = field(default_factory=dict)
    files: dict = field(default_factory=dict)
    spans: dict = field(default_factory=dict)
    ends: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    conflicts: list = field(default_factory=list)

    def edit(self, file, *, interface=None, bodies=None):
        headers = dict(self.interfaces)
        if interface is not None:
            headers[file] = interface
        return Snapshot(interfaces=headers, definitions={**self.definitions, **(bodies or {})},
                        objects=dict(self.objects), indices=dict(self.indices), included=dict(self.included),
                        shared=dict(self.shared), inline_headers=dict(self.inline_headers))

    def bind_inline(self, file, header, text=None):
        if text is not None:
            if header in self.shared:
                raise ValueError("shared inline provider already bound")
            self.shared[header] = b"#pragma once\n" + text.strip().encode() + b"\n"
        if header not in self.shared:
            raise ValueError("missing shared inline provider")
        self.inline_headers[file] = (*self.inline_headers.get(file, ()), header)

    def render(self, plan, ordered):
        """Exactly one header prefix per file; restore original CU and ELF order."""
        self.files = project_layout.headers(plan)
        self.files.update(self.shared)
        for tu in plan:
            name = tu["source"]
            text = self.interfaces.get(name, "").strip().encode()
            include = project_layout.include(tu)
            if not text.startswith(include):
                text = include + text
            raw = bytearray(text.rstrip())
            for header in self.inline_headers.get(name, ()):
                raw.extend(f'\n#include "{Path(header).name}"'.encode())
            self.ends[name] = len(raw)
            spans = {}
            for key in ordered[name]:
                body = self.definitions.get(key)
                if body is None:
                    continue
                raw.extend(b"\n\n")
                start = len(raw)
                raw.extend(body.strip().encode())
                spans[key] = (start, len(raw))
            raw.extend(b"\n")
            self.files[name] = bytes(raw)
            versions = {name: sha256(raw).hexdigest()}
            self.spans.update({k: location(name, versions, *span) for k, span in spans.items()})

    def object_digests(self):
        return project_layout.versions(self.objects)

    def interface_digests(self):
        headers = project_layout.versions({p: v for p, v in self.files.items() if p.startswith("include/")})
        return {name: run_metrics.identity(dict(preamble=sha256(self.files[name][:end]).hexdigest(),
                                                headers=headers, includes=self.included.get(name, {})))
                for name, end in self.ends.items()}

    def version(self, configuration):
        return run_metrics.identity(dict(configuration=configuration, objects=self.object_digests(),
                                         files=project_layout.versions(self.files), included=self.included))


class Rejected(ValueError):
    def __init__(self, diagnostic):
        self.diagnostic = diagnostic
        super().__init__(diagnostic["primary"]["message"])


class Compiler:
    def __init__(self, runner, work, info, graph, profile, manifest):
        self.runner, self.work, self.info = runner, work, info
        self.graph, self.manifest = graph, manifest
        self.plan = info["translationUnits"]
        self.tus = {tu["source"]: tu for tu in self.plan}
        self.profile = profile
        self.inputs = versions.Inputs(work, graph, profile)
        flags = list(profile.get("cflags", ()))
        if not profile.get("flagsKnown") and not any(f.startswith("-O") for f in flags):
            flags.append("-O2")
        self.flags = flags
        self.config = run_metrics.identity(dict(original=graph["originalSha256"], facts=graph["factsSha256"],
                                               profile=profile, flags=flags, plan=self.plan, declarations=manifest,
                                               target=self.inputs.target))
        self.ordered = {name: [self.key_at(a) for a in tu["addresses"]] for name, tu in self.tus.items()}
        self.names = {u.get("key", u["name"]): u["name"] for u in info["units"]}
        self.imports = {n["name"] for n in graph["entities"].values() if n.get("external")}
        self.imports.update(row.partition("|")[0] for row in dynamic_contract(work / "original.so")["imports"])
        self.globals = {s for n in graph["entities"].values() for s in n.get("symbols", ())}

    def key_at(self, address):
        return next(u.get("key", u["name"]) for u in self.info["units"] if u["address"] == address)

    def selected(self, snapshot):
        return set(snapshot.definitions) | {
            k for file in snapshot.objects for k in self.ordered[file] if source_batches.compiler_init(self.names[k])
        }

    def check_globals(self, path, index, keys):
        """Refuse invented externally linked storage, including hidden definitions."""
        if not index["objects"]:
            return
        with path.open("rb") as stream:
            table = ELFFile(stream).get_section_by_name(".symtab")
            for symbol in table.iter_symbols() if table else ():
                if (symbol.name in index["objects"] and symbol.name not in self.globals
                        and symbol["st_info"]["type"] in ("STT_OBJECT", "STT_TLS")
                        and symbol["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK")
                        and isinstance(symbol["st_shndx"], int)):
                    raise Rejected(dict(primary=dict(reason="unsubstantiated-global",
                        message="No original data definition for " + symbol.name,
                        declaration=index["objects"][symbol.name]), affected=keys))

    def build(self, trial, file, *, skeleton=False, changed=(), action="definitions", withheld=()):
        tu = self.tus[file]
        self.inputs.check(trial.included)
        trial.render(self.plan, self.ordered)
        phase = "interface" if skeleton or action == "repair-interface" else "definitions"
        plan = [dict(t, initializersOnly=True) for t in self.plan] if skeleton else self.plan
        run_metrics.schedule(self.work, "cluster-write", action=action, file=file, functions=sorted(changed),
                             files=project_layout.versions(trial.files), configuration=self.config,
                             revision=self.graph["revision"], placeholders=[])
        with TemporaryDirectory(dir=self.work, prefix="cluster-") as tmp:
            directory = Path(tmp)
            project_layout.materialize(directory, trial.files, plan)
            logs = self.runner.build_files(directory, self.info["soname"], "-O2", tu["language"],
                    profile=self.profile, flags=self.flags, stage="object", target_object=tu["object"],
                    project=plan, measurement_phase=phase, metrics_dir=self.work)
            if logs[-1]["code"]:
                feedback = diagnostics.compiler_diagnostics(logs[-1], changed or self.ordered[file],
                                                            imports=self.imports, globals_=self.globals)
                if skeleton:
                    feedback["includeFixes"] = diagnostics.include_fixes(logs[-1], file, tu["language"])
                raise Rejected(feedback)
            obj = directory / tu["object"]
            trial.objects[file] = obj.read_bytes()
            trial.included[file] = versions.include_closure(directory, tu)
            profile = dict(self.profile, selectedFlags=self.flags)
            index = declarations.index(directory, trial.files, tu, profile)
            trial.indices[file] = index
            if index:
                self.check_globals(obj, index, list(changed) or self.ordered[file])
            if skeleton:
                active = [k for k in self.ordered[file] if k not in withheld]
                declarations.check_interface(index, self.graph, active, language=tu["language"],
                                             allow_lifetime=action == "shared-inline",
                                             reserved=self.manifest.get(file, {}).get("sharedInlines", {}))
                records = self.manifest.get(file, {}).get("types", [])
                result = abi_probe.measure(self.runner, self.work, trial.files, tu, plan, self.profile,
                                           self.flags, self.graph, records, functions=active)
                run_metrics.schedule(self.work, "skeleton-probe", file=file, action=action, ok=result["ok"],
                                     version=result["version"], checks=len(result["checks"]),
                                     probeObjectSha256=result.get("probeObjectSha256"), placeholders=[],
                                     objectSha256=sha256(trial.objects[file]).hexdigest())
                if not result["ok"]:
                    raise Rejected(dict(primary=dict(message="target ABI probe failed", reason="abi-probe"),
                                        errors=result["errors"][:12], affected=self.ordered[file]))
                if action == "headers-only":
                    self.inputs.check(trial.included)
                    return
            elif changed:
                declarations.check_bodies(index, self.graph, [k for k in changed if trial.definitions.get(k)])
            # Reuse only the immutable object bytes already measured under these
            # exact sibling TUs and flags. Helpers live in another directory.
            available = []
            for sibling in self.plan:
                other = sibling["source"]
                if other in trial.objects:
                    available.append(sibling)
                    if other != file:
                        (directory / sibling["object"]).write_bytes(trial.objects[other])
            if len(available) != len(self.plan):
                project_layout.materialize(directory, {k: trial.files[k] for k in project_layout.inputs(available)},
                                           available)
            selected = self.selected(trial)
            if selected:
                trial.checks, trial.conflicts = graph_objects.audit(self.work / "original.so", directory, self.graph,
                                                                  self.info["units"], selected, trial.indices)
            self.inputs.check(trial.included)
            return trial

    def publish_source(self, snapshot, out, *, subset=None):
        self.inputs.check(snapshot.included)
        selected = self.selected(snapshot) if subset is None else subset
        plan = [tu for tu in self.plan if selected.intersection(self.ordered[tu["source"]])]
        for tu in plan:
            file = tu["source"]
            raw = snapshot.files[file]
            if safe_source(raw.decode(), language=tu["language"], declarations=tu.get("initializersOnly", False),
                           **project_layout.source_policy(plan)).encode() != raw:
                raise ValueError("changed source after target object audit " + file)
        source = {n: snapshot.files[n] for n in project_layout.inputs(plan)}
        project_layout.materialize(out, source, plan)
        write_json(out / "units.json", [k for name in self.tus for k in self.ordered[name] if k in selected])
        return plan
