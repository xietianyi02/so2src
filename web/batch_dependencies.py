"""Read batch dependencies and construct link-only interfaces from dynamic symbols."""

from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

import toolchains


def edges(inputs):
    providers, contracts = {}, {}
    for key, (path, filename) in inputs.items():
        with path.open("rb") as stream:
            dynamic = ELFFile(stream).get_section_by_name(".dynamic")
            soname = (
                next((t.soname for t in dynamic.iter_tags("DT_SONAME")), filename) if dynamic else filename
            )
            contracts[key] = [t.needed for t in dynamic.iter_tags("DT_NEEDED")] if dynamic else []
        providers.setdefault(soname, []).append(key)
    graph = {k: {} for k in inputs}
    for key, needed in contracts.items():
        for name in needed:
            matches = providers.get(name, [])
            if len(matches) > 1:
                raise ValueError("批次中有多个库提供 SONAME " + name)
            if matches:
                graph[key][name] = matches[0]

    def reachable(start):
        visited, stack = set(), [start]
        while stack:
            node = stack.pop()
            if node not in visited:
                visited.add(node)
                stack.extend(graph[node].values())
        return visited

    reachable_from = {key: reachable(key) for key in graph if graph[key]}
    return [
        (key, name, provider, key in reachable_from.get(provider, set()))
        for key, needed in graph.items()
        for name, provider in needed.items()
    ]


def stub(original, output, soname):
    """Build a non-executable placeholder DSO. Function symbols have zero size in .text."""
    safe_name = re.compile(r"[A-Za-z_.$0-9][\w.$+-]*", re.ASCII)
    with original.open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_machine"] != "EM_X86_64" or elf.elfclass != 64:
            raise ValueError("链接桩只支持 ELF64 x86-64")
        symbols = elf.get_section_by_name(".dynsym")
        definitions = elf.get_section_by_name(".gnu.version_d")
        versions = elf.get_section_by_name(".gnu.version")
        names, script, assembly = {}, [], []
        for node, aux in definitions.iter_versions() if definitions else ():
            name, *parents = [a.name for a in aux]
            if node["vd_flags"] & 1:
                continue
            if not all(safe_name.fullmatch(v) for v in [name, *parents]):
                raise ValueError("不支持的 ELF 版本名")
            names[node["vd_ndx"]] = name
            script.append(name + " {}" + (" " + " ".join(parents) if parents else "") + ";")
        for i, symbol in enumerate(symbols.iter_symbols() if symbols else ()):
            name = symbol.name
            kind = symbol["st_info"]["type"]
            bind = symbol["st_info"]["bind"]
            if not name or symbol["st_shndx"] == "SHN_UNDEF" or bind == "STB_LOCAL":
                continue
            if symbol["st_shndx"] == "SHN_ABS" and name in names.values():
                continue
            if not safe_name.fullmatch(name):
                raise ValueError("不支持的 ELF 导出名 " + repr(name))
            idx = versions.get_symbol(i)["ndx"] if versions else None
            version = names.get(idx & 0x7FFF) if isinstance(idx, int) else None
            label = f"__so2src_stub_{i}" if version else name
            assembly.extend([".weak " + label if bind == "STB_WEAK" else ".globl " + label])
            if symbol["st_other"]["visibility"] == "STV_PROTECTED":
                assembly.append(".protected " + label)
            if kind == "STT_TLS":
                assembly.append('.section .tbss,"awT",@nobits')
                symbol_type = "tls_object"
            elif kind in ("STT_FUNC", "STT_LOOS", "STT_GNU_IFUNC"):
                assembly.append(".text")
                symbol_type = "function" if kind == "STT_FUNC" else "gnu_indirect_function"
            else:
                assembly.append(".bss")
                symbol_type = "object" if kind == "STT_OBJECT" else "notype"
            assembly.extend([f".type {label},@{symbol_type}", label + ":"])
            size = symbol["st_size"] if symbol_type in ("object", "tls_object") else 0
            if size:
                assembly.append(f".zero {size}")
            assembly.append(f".size {label},{size}")
            if version:
                sep = "@" if idx & 0x8000 else "@@"
                assembly.append(f".symver {label},{name}{sep}{version},remove")
    with TemporaryDirectory(dir=output.parent) as tmp:
        folder = Path(tmp)
        (folder / "exports.s").write_text("\n".join(assembly) + "\n")
        (folder / "versions.map").write_text("\n".join(script))
        commands = [
            [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-c", "exports.s", "-o", "stub.o"],
            [
                toolchains.ZIG,
                "ld.lld",
                "-shared",
                "-soname",
                soname,
                "stub.o",
                "-o",
                "stub.so",
                *(["--version-script=versions.map"] if script else []),
            ],
        ]
        for command in commands:
            r = subprocess.run(command, cwd=folder, capture_output=True, text=True, timeout=30)
            if r.returncode:
                raise ValueError("构建临时链接桩失败 " + r.stderr[-500:])
        (folder / "stub.so").replace(output)
