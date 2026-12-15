"""Recover values of concrete inline parameters, with original PC coverage.

Location lists describe values at program points. In particular a constant
location without DW_OP_stack_value is an address, not an integer argument.
Only the latter kind of value can be used to recover a scalar actual.
"""

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.dwarf_expr import DWARFExprParser, DW_OP_name2opcode as OP
from elftools.dwarf.locationlists import BaseAddressEntry, LocationExpr, LocationParser

from dwarf_header_gen import attribute
from forensics import dwarf


class InlineArguments:
    def __init__(self, cu):
        self.base = attribute(cu.get_top_DIE(), "low_pc")
        self.parser = LocationParser(cu.dwarfinfo.location_lists())
        self.expr = DWARFExprParser(cu.structs)
        self.formals = {}

    def _positions(self, parent):
        # Inline instances often refer to the same abstract subprogram.
        key = dwarf.uid(parent)
        if key not in self.formals:
            offsets = (p.offset for p in parent.iter_children()
                       if p.tag == "DW_TAG_formal_parameter" and not dwarf.inherited(p, "artificial"))
            self.formals[key] = {offset: i for i, offset in enumerate(offsets)}
        return self.formals[key]

    def integer(self, data):
        if not data or len(data) > 32:
            return None
        ops = self.expr.parse_expr(data)
        if len(ops) != 2 or ops[-1].op != OP["DW_OP_stack_value"]:
            return None
        first = ops[0]
        if OP["DW_OP_lit0"] <= first.op <= OP["DW_OP_lit31"]:
            return first.op - OP["DW_OP_lit0"]
        if OP["DW_OP_const1u"] <= first.op <= OP["DW_OP_consts"]:
            return first.args[0]
        return None

    def register(self, data):
        """Whole x86-64 GPR locations, excluding addresses, pieces and entry values."""
        if not data or len(data) > 12:
            return None
        ops = self.expr.parse_expr(data)
        if len(ops) != 1:
            return None
        op, = ops
        if OP["DW_OP_reg0"] <= op.op <= OP["DW_OP_reg15"]:
            return op.op - OP["DW_OP_reg0"]
        if op.op == OP["DW_OP_regx"] and 0 <= op.args[0] <= 15:
            return op.args[0]

    def values(self, parameter, spans, *, registers=False):
        attr = parameter.attributes.get("DW_AT_location")
        decode = self.register if registers else self.integer
        if not attr:
            value = dwarf.inherited(parameter, "const_value")
            if not registers and isinstance(value, int):
                yield value, spans
            return
        location = self.parser.parse_from_attribute(attr, parameter.cu["version"], parameter)
        if isinstance(location, LocationExpr):
            if (value := decode(location.loc_expr)) is not None:
                yield value, spans
            return
        base = self.base
        for row in location:
            if isinstance(row, BaseAddressEntry):
                base = row.base_address
                continue
            if row.begin_offset < 0 or not row.is_absolute and base is None:
                continue
            offset = 0 if row.is_absolute else base
            low, high = row.begin_offset + offset, row.end_offset + offset
            clipped = [(max(low, a), min(high, b)) for a, b in spans if low < b and a < high]
            if clipped and (value := decode(row.loc_expr)) is not None:
                yield value, clipped

    def registers(self, instance, spans):
        """Bind to the formal list of the abstract subprogram.

        Optimized instances can omit formals entirely. The position of
        an instance child must never decide its argument number.
        """
        result = []
        if not spans:
            return result
        for parameter in instance.iter_children():
            if parameter.tag != "DW_TAG_formal_parameter" or dwarf.inherited(parameter, "artificial"):
                continue
            try:
                origin = list(dwarf.chain(parameter))[-1]
                parent = origin.get_parent()
                if parent.tag != "DW_TAG_subprogram":
                    continue
                formals = self._positions(parent)
                position = formals[origin.offset]
                values = list(self.values(parameter, spans, registers=True))
            except (DWARFError, ELFError, KeyError, IndexError, TypeError, ValueError, AttributeError):
                continue
            for reg, ranges in values:
                result.append(dict(formal=dwarf.uid(origin), position=position, count=len(formals),
                                   register=reg, ranges=ranges))
        return result

    def constants(self, instance, spans):
        if not spans:
            return []
        result = []
        for parameter in instance.iter_children():
            if parameter.tag != "DW_TAG_formal_parameter" or dwarf.inherited(parameter, "artificial"):
                continue
            try:
                values = list(self.values(parameter, spans))
            except (DWARFError, ELFError, KeyError, IndexError, TypeError, ValueError, AttributeError):
                # Optional evidence. Unknown DWARF operators are not literals.
                continue
            if not values:
                continue
            origin = list(dwarf.chain(parameter))[-1]
            parent = origin.get_parent()
            identity = {}
            if parent and parent.tag == "DW_TAG_subprogram":
                formals = self._positions(parent)
                if origin.offset in formals:
                    identity.update(position=formals[origin.offset], count=len(formals))
            for value, ranges in values:
                result.append(dict(formal=dwarf.uid(origin), name=dwarf.text(dwarf.inherited(parameter, "name")),
                                   instance=dwarf.uid(parameter), value=value, ranges=ranges, **identity))
        return result
