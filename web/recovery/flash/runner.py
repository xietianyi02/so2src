"""Opt-in regression for the Flash C++ recipe."""
import difflib
import os

from executor import ROOT, Runner, digest, execute, inspect, read_json, runtime_units, write_json
from . import recipe as flash


class FlashRunner(Runner):
    recipe_name = "flash"
    limit = flash.LIMIT
    source_files = flash.FILES
    recipe_versions = dict(Clang="10.0.0", LLD="10.0.0", Blink="3747a3a")
    package_extras = tuple(flash.TEMPLATE / name for name in
                          ("README.md", "install_toolchain.sh", "host-dwarf.json"))

    def evidence(self, s):
        work = self.folder(s)
        original = work / "original.so"
        info = inspect(original)
        if info["sha256"] != flash.FINGERPRINT:
            raise ValueError("Flash 回归输入指纹不符")
        write_json(work / "index.json", info)
        extra = runtime_units(original)
        facts = (
            flash.dwarf_layouts(original)
            + read_json(flash.TEMPLATE / "host-dwarf.json")["types"]
        )
        write_json(work / "types.json", facts)
        return dict(recipe="flash"), dict(
            provider="pyelftools DWARF · Capstone x86-64 · C++ 恢复规则",
            inputSha=info["sha256"],
            functions=info["eligible"],
            selected=len(info["units"]),
            recovered=len(info["units"]),
            dependencies=info["dependencies"],
            notes=[f"{len(extra)} 个 CRT / PLT 区间另由链接器、运行库提供"],
            types=facts,
            units=[
                dict(name=u["name"], address=hex(u["address"]), size=u["size"])
                for u in info["units"] + extra
            ],
        )

    def source(self, s):
        work = self.folder(s)
        turn = s.get("turn", 0) + 1
        out = self.attempt(s, turn)
        out.mkdir(exist_ok=True)
        prior = self.attempt(s) if turn > 1 else None
        stats = flash.recover(work / "original.so", out)
        note = flash.configure(out, work / "original.so", prior)
        index = read_json(work / "index.json")
        names = [u["name"] for u in index["units"]]
        write_json(out / "units.json", names)
        chunks = []
        for filename in flash.FILES:
            prev = (
                (prior / filename).read_text()
                if prior and (prior / filename).exists()
                else ""
            )
            cur = (out / filename).read_text() if (out / filename).exists() else ""
            chunks.extend(
                difflib.unified_diff(
                    prev.splitlines(True),
                    cur.splitlines(True),
                    fromfile=f"r{turn-1}/{filename}",
                    tofile=f"r{turn}/{filename}",
                )
            )
        opt = (out / "profile.sh").read_text().strip()
        return dict(
            turn=turn, opt=opt, status="running", reason="C++ 整库候选已生成"
        ), dict(
            agent="本机 C++ 规则 Agent · FlashModulesAddressAgent",
            profile=opt,
            oldProfile=s.get("opt"),
            note=note,
            feedback=s.get("feedback", "DWARF 字段布局、构造调用、重定位和 ELF 符号"),
            diff="".join(chunks),
            functions=names,
            sha256=digest(out / "flash_modules_address_agent.cpp"),
            initializers=stats,
        )

    def compile_attempt(self, s, out, index, opt, linked):
        sysroot = os.environ.get(
            "SO2SRC_SYSROOT", str(ROOT.parent / "935553.probe.files")
        )
        return [
            execute(
                ["/bin/sh", "build.sh"],
                out,
                timeout=180,
                env={"SO2SRC_SYSROOT": sysroot},
            )
        ], []
