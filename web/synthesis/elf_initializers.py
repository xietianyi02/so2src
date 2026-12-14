"""Recover ordered C++ object definitions, stopping at the first unsupported effect.

A recovered prefix is an input to source generation. It is never a proof
for a function. Only an actual emitted initializer can enter object matching.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from elftools.elf.elffile import ELFFile
from iced_x86 import (Decoder, FlowControl, InstructionInfoFactory, OpAccess,
                      Register, RegisterExt)

import dependency_graph as graph
from dwarf_header_gen import wrapped
from forensics import itanium, static_objects
from init_evidence import Addresses
from stage_runtime import read_json
from synthesis import elf_bitflow, elf_regions, elf_staged_calls, elf_value_ctors, elf_writes
from synthesis.elf_storage import Storage, quoted
from synthesis.elf_types import Types, Unsupported, canonical, require


@dataclass
class Prefix:
    source: str = ""
    consumed: int = 0
    events: int = 0
    through: int = 0
    headers: set = field(default_factory=set)
    tables: set = field(default_factory=set)
    ranges: list = field(default_factory=list)
    inlines: set = field(default_factory=set)
    storage: set = field(default_factory=set)
    defaults: dict = field(default_factory=dict)
    reason: str = ""


def constructor(tree):
    fn = itanium.lifetime(tree)
    if fn and fn["role"] == "constructor" and fn["variant"] in (1, 2):
        return fn["owner"], fn["parameters"]


def ctor_argument(arg, spec, value):
    """Match a supported LLVM parameter node to a DWARF declaration."""
    kind = canonical(spec)
    if not kind and arg == ["NameType", spec["name"]]:
        values = static_objects.arguments({"args": [value]}, [spec])
        if values:
            return values[0]
    if (kind == ["pointer_type", "const_type"] and spec.get("encoding") in (6, 8)
            and spec.get("size") == 1 and isinstance(value, dict) and "string" in value
            and arg == ["PointerType", ["QualType", ["NameType", spec["name"]], 1]]):
        return quoted(value["string"].encode("ascii"))
    raise Unsupported("unresolved-constructor-argument")


class Builder:
    def __init__(self, compiler, tu, storage, unit, fn, evidence):
        self.storage, self.types = storage, storage.types
        self.fn, self.rows, self.key = fn, fn["events"], unit.get("key", unit["name"])
        self.evidence = evidence
        self.file = tu["source"]
        self.includes = {h["rows"][0]: h for h in fn.get("sourceIncludes", ()) if h.get("typed")}
        self.symbols = self.types.nodes.get("abi:relocations", {}).get("symbols", {})
        self.abi = {r["name"]: r["itanium"] for r in self.types.nodes.values()
                    if r["kind"] == "FuncNode" and r.get("itanium")}
        self.effects = defaultdict(list)
        self.effect_ranges = defaultdict(list)
        self.headers = defaultdict(set)
        self.constructors = []
        self.covered = set()
        startup_headers = set(self.types.manifest.get("startupHeaders", {}).get(self.key, ()))
        for edge in compiler.graph["edges"]:
            if edge["to"] != graph.function(self.key) or edge["confidence"] != "confirmed":
                continue
            if edge["kind"] == "inline" and self.types.nodes[edge["from"]]["role"] == "constructor":
                self.constructors.append((edge["from"], edge["evidenceRef"]["ranges"]))
            if edge["kind"] != "initializer-effect":
                continue
            pcs = {int(a, 16) for a in edge["evidenceRef"]["eventPcs"]}
            self.effect_ranges[frozenset(pcs)].extend(edge["evidenceRef"].get("ranges", ()))
            origin = self.types.nodes[edge["from"]]
            for pc in pcs:
                self.effects[pc].append(pcs)
            header = (origin.get("targetHeader") or {}).get("path")
            if header in startup_headers and origin["origin"] in ("system", "standard-library"):
                self.headers[header].update(pcs)
        self.image = storage.image
        self.start, self.size = unit["address"], unit["size"]
        self.declared = set()
        self.opaque_constructors = {}
        self.output = []
        self.result = Prefix(events=len(self.rows))

    def abi_tree(self, name):
        return self.abi.get(name) or self.symbols.get(name)

    def system_include(self, index):
        row = self.rows[index]
        for name, pcs in self.headers.items():
            if row["pc"] not in pcs:
                continue
            end = index + len(pcs)
            require(pcs and pcs == {r["pc"] for r in self.rows[index:end]}, "split-system-initializer")
            self.output.append(f"#include <{name}>")
            self.result.headers.add(name)
            return end

    def construct(self, row, tree):
        owner, params = tree
        address, *actuals = row["args"]
        require(owner and isinstance(address, dict) and not address.get("displacement"), "unresolved-receiver")
        symbol = address.get("symbol")
        if pending := self.fn.get("constructorStorage", {}).get(symbol):
            self.external_constructor(row, tree, pending)
            return
        var = require(self.fn.get("objectArguments", {}).get(symbol), "missing-receiver-origin")
        key = var["type"]
        typ = self.types.names.get(key)
        require(typ and owner == tuple(typ.split("::")) and address["size"] == var["width"]
                and self.types.visible[key]["size"] == var["width"], "receiver-layout")
        require(symbol not in self.declared, "repeated-initialization")
        candidates = []
        for member in self.types.nodes[key].get("specialMembers", ()):
            declaration = self.types.methods.get((member["cu"], member["die"]))
            if (member["role"] != "constructor" or member.get("deleted") or not declaration
                    or declaration.get("status") != "proposed"
                    or len(member["parameters"]) != len(params) or len(params) > len(actuals)):
                continue
            try:
                args = [ctor_argument(arg, spec, value)
                        for arg, spec, value in zip(params, member["parameters"], actuals)]
            except Unsupported:
                continue
            candidates.append(args)
        require(len(candidates) == 1, "ambiguous-constructor")
        args, = candidates
        suffix = "(" + ", ".join(args) + ")" if args else ""
        qualifier = "const " if var["const"] else ""
        source = f'static {qualifier}::{typ} {var["path"][-1]}{suffix};'
        self.output.append(wrapped(var["path"][:-1], source))
        self.declared.add(symbol)

    def external_constructor(self, row, tree, var):
        """Give an imported constructor its original local object, without field access."""
        owner, params = tree
        target = static_objects.callee(row)
        life = itanium.lifetime(self.abi_tree(target))
        address, *values = row["args"]
        symbol = address["symbol"]
        typ = self.types.nodes[var["type"]]
        extent, va = var["width"], var["address"]
        require(life["variant"] == 1 and target not in self.storage.defined
                and typ["layout"] == "unknown" and var["type"] not in self.types.visible
                and var["type"] not in self.types.surfaces and self.types.paths.get(owner) == [var["type"]]
                and "::".join(owner) == var["name"] and owner[:-1] in self.types.namespaces and owner[0] != "std"
                and self.effects[row["pc"]] == [{row["pc"]}] and symbol not in self.declared
                and address.get("section") == ".bss" and 0 < extent == address.get("size")
                and len(params) <= len(values), "incomplete-constructor-binding")
        require(all(p[0] == "NameType" for p in params), "unconfirmed-external-parameter")
        # Both st_value and st_size bound the alignment of a complete
        # object. Do not expose this hypothesis as a type-layout fact.
        alignment = min(16, va & -va, extent & -extent)
        require(alignment, "unknown-object-alignment")
        name = owner[-1]
        formals = ", ".join(self.types.imported_type(t) for t in params)
        code = (f"// Only the object extent and the imported constructor are known.\n"
                f"struct alignas({alignment}) {name} {{\n"
                f"    unsigned char so2src_storage[{extent}]; /* Opaque Span */\n"
                f"    {name}({formals});\n}};\n"
                f'static_assert(sizeof({name}) == {extent}, "imported object extent");')
        declaration = wrapped(owner[:-1], code)
        specs = require(static_objects.constructor_parameters(declaration, target, params),
                        "unknown-import-scalar") if params else []
        args = [ctor_argument(arg, spec, value) for arg, spec, value in zip(params, specs, values)]
        if owner not in self.opaque_constructors:
            self.output.append(declaration)
            self.opaque_constructors[owner] = code
        require(self.opaque_constructors[owner] == code, "conflicting-imported-constructor")
        qualifier = "const " if var["const"] else ""
        suffix = "(" + ", ".join(args) + ")" if args else ""
        line = f'static {qualifier}::{var["name"]} {var["path"][-1]}{suffix};'
        self.output.append(wrapped(var["path"][:-1], line))
        self.declared.add(symbol)

    def dead_result(self, pc, width):
        """Follow the actual result registers up to a kill or an ABI call boundary."""
        if self.effects[pc] != [{pc}]:
            return False
        live = {Register.RAX}
        if width > 8:
            live.add(Register.RDX)
        sec, off = self.image.locate(pc)
        data = self.image.data(sec)[off:off + self.start + self.size - pc]
        factory = InstructionInfoFactory()
        for ins in Decoder(64, data, ip=pc):
            if ins.ip == pc:
                if ins.flow_control not in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                    return False
                continue
            for use in factory.info(ins).used_registers():
                full = RegisterExt.full_register(use.register)
                if full not in live:
                    continue
                if use.access != OpAccess.WRITE or RegisterExt.size(use.register) < 4:
                    return False
                live.remove(full)
            if not live or ins.flow_control == FlowControl.RETURN:
                return True
            if ins.flow_control in (FlowControl.CALL, FlowControl.INDIRECT_CALL):
                # RDX can also be an argument. A C++ constructor with
                # fewer than two explicit register arguments cannot read it.
                event = next((e for e in self.rows if e["pc"] == ins.ip), None)
                if not event:
                    return False
                symbol = static_objects.callee(event)
                if api := self.fn.get("typedFactories", {}).get(symbol):
                    # The concrete, non-variadic scalar prototype rules
                    # out a read of AL. RDX may have been killed separately.
                    return Register.RDX not in live or len(api["formals"]) < 3
                ctor = constructor(self.abi_tree(symbol))
                return bool(ctor and len(ctor[1]) < 2 and
                            all(arg[0] == "PointerType" for arg in ctor[1]))
            if ins.flow_control != FlowControl.NEXT:
                return False
        return False

    def discard(self, row, api):
        args = static_objects.arguments(row, api["formals"])
        require(args is not None and self.dead_result(row["pc"], api["width"]), "live-factory-result")
        require(self.types.names.get(api["result"]) == api["type"], "missing-return-layout")
        name = "so2src_initialization_" + str(len(self.declared))
        self.declared.add(name)
        expr = "::" + "::".join(api["path"]) + "(" + ", ".join(args) + ")"
        # An unused aggregate result may still create storage and stores
        # for its ABI return registers. Preserve only the observed call.
        # Keep an effect-only initialization inside its initializer
        # expression. There is no corresponding user-written function
        # declaration in the original. The empty result has no consumers.
        tag = name + "_effect"
        self.output.extend([api["source"], f'namespace {{ struct {tag} {{}}; }}',
                            f'static auto {name} = [] {{', f'    static_cast<void>({expr});',
                            f'    return {tag}{{}};', '}();'])

    def step(self, index):
        if end := self.system_include(index):
            return end
        if table := self.includes.get(index):
            self.output.append(f'#include "{table["header"]}"')
            self.result.tables.add(table["header"])
            return table["rows"][1]
        row = self.rows[index]
        if (row.get("write") and type(row.get("value")) is int
                and any(lo <= row["pc"] < hi for _, spans in self.constructors for lo, hi in spans)):
            return elf_value_ctors.lift(self, index)
        for origin, ranges in self.constructors:
            if not any(lo <= row["pc"] < hi for lo, hi in ranges):
                continue
            affected = {j for j, item in enumerate(self.rows)
                        if any(lo <= item["pc"] < hi for lo, hi in ranges)}
            if (min(affected) != index or affected.intersection(self.covered)
                    or {self.rows[j]["pc"] for j in affected} not in self.effects[row["pc"]]):
                continue
            cleared = elf_regions.cleared_array(self, row, origin)
            body, name, providers = cleared or elf_regions.constructor(self, origin, ranges)
            require(not providers.intersection(self.result.inlines), "repeated-inline-owner")
            self.output.extend(body)
            self.declared.add(name)
            self.covered.update(affected)
            self.result.ranges.extend(ranges)
            self.result.inlines.update(providers)
            return index + 1
        if row.get("write"):
            elf_writes.assignment(self, row)
            return index + 1
        if not static_objects.callee(row) and self.effects[row["pc"]]:
            if row.get("width") and (end := elf_staged_calls.lift(self, index)):
                return end
            return elf_bitflow.lift(self, index)
        name = require(static_objects.callee(row), "unresolved-store-or-call")
        if tree := constructor(self.abi_tree(name)):
            self.construct(row, tree)
        elif api := self.fn.get("typedFactories", {}).get(name):
            self.discard(row, api)
        elif end := elf_regions.computed_initializer(self, index):
            return end
        else:
            raise Unsupported("initializer-requires-body")
        return index + 1

    def recover(self):
        result = self.result
        index = 0
        while index < len(self.rows):
            try:
                end = self.step(index)
            except Unsupported as exc:
                result.reason = str(exc)
                break
            self.covered.update(range(index, end))
            index = end
            while index in self.covered:
                index += 1
            result.through = self.rows[index - 1]["pc"]
        result.consumed = len(self.covered)
        result.storage.update(self.declared.intersection(self.storage.by_symbol))
        if index == len(self.rows):
            self.trailing_scalars()
        result.source = "\n".join(self.output)
        return result

    def trailing_scalars(self):
        """Defer constant-initialized exports following the CU's dynamic objects.

        Without startup evidence these definitions belong to the ordinary
        interface. When startup is complete, a same-section address comparison
        can place them after all observed writes without reordering effects.
        """
        ends = {}
        for name in self.result.storage:
            symbol = self.storage.by_symbol[name]
            section = symbol["st_shndx"]
            ends[section] = max(ends.get(section, 0), symbol["st_value"] + symbol["st_size"])
        for name, definition in self.storage.exported_scalars():
            symbol = self.storage.by_symbol[name]
            end = ends.get(symbol["st_shndx"])
            if end and name not in self.result.storage and end <= symbol["st_value"]:
                self.output.append(definition)
                self.result.storage.add(name)


def recover(compiler, evidence):
    data = read_json(compiler.work / "init-evidence.json")["initializers"]
    if not data:
        return {}
    result = {}
    by_address = {u["address"]: u for u in compiler.info["units"]}
    with (compiler.work / "original.so").open("rb") as stream:
        elf = ELFFile(stream)
        addresses = Addresses(elf)
        for tu in compiler.plan:
            if tu["language"] != "c++":
                continue
            file = tu["source"]
            types = Types(compiler.graph, tu, compiler.manifest.get(file, {}))
            storage = Storage(elf, addresses, types)
            for address in tu["addresses"]:
                if fn := data.get(hex(address)):
                    unit = by_address[address]
                    builder = Builder(compiler, tu, storage, unit, fn, evidence.get(unit.get("key", unit["name"]), {}))
                    result[builder.key] = builder.recover()
    return result
