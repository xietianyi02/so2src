"""C/C++ declarators for expressions recovered from ELF, not decompiler text.

The type ledger belongs to one CU. A method whose receiver is never inspected
can use a non-constructible declaration surface. Such a surface does not enter
the complete-type inventory and cannot satisfy a by-value dependency.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from dwarf_header_gen import wrapped
from forensics import itanium
from synthesis import abi_probe, elf_virtuals


class Unsupported(ValueError):
    """The current expression or declaration has insufficient original evidence."""


def require(value, message):
    if not value:
        raise Unsupported(message)
    return value


def ident(value):
    return value and value.isascii() and value.isidentifier()


def scoped(parts):
    return parts and all(ident(s) for s in parts)


def canonical(spec):
    return [kind for kind in spec["modifiers"] if kind != "typedef"]


def is_void(spec):
    return not spec.get("typeRef") and not canonical(spec) and spec["name"] == "void"


@dataclass
class Declarations:
    """Source dependencies of one body, removable without editing a sibling."""
    forwards: list = field(default_factory=list)
    records: dict = field(default_factory=dict)
    storage: dict = field(default_factory=dict)
    local_storage: dict = field(default_factory=dict)
    methods: dict = field(default_factory=dict)
    nested: set = field(default_factory=set)
    layouts: dict = field(default_factory=dict)
    inlines: dict = field(default_factory=dict)
    forwarded_receivers: dict = field(default_factory=dict)
    receiver_uses: dict = field(default_factory=dict)
    receiver_reads: dict = field(default_factory=dict)
    receiver_extent: int | None = None
    interface_fields: dict = field(default_factory=dict)
    c_declarations: set = field(default_factory=set)
    method_abi: dict | None = None
    demand_body: str | None = None

    def declare(self, scope, line):
        self.methods.setdefault(tuple(scope), []).append(line)


def render(proposals, *, supplied_storage=()):
    lines, records, owners, layouts = {}, {}, {}, {}
    fields = {}
    locals_in_scope = {linkage for prop in proposals.values() for linkage in prop.local_storage}
    nested = set()
    for key, prop in proposals.items():
        nested.update(prop.nested)
        for scope, members in prop.interface_fields.items():
            for offset, slots in members.items():
                table = fields.setdefault(scope, {}).setdefault(offset, {})
                require(all(table.setdefault(i, t) == t for i, t in slots.items()), "conflicting-interface-slot")
        for text in prop.forwards:
            lines.setdefault(text, set()).add(key)
        for scope, methods in prop.methods.items():
            records.setdefault(scope, {}).update(dict.fromkeys(methods))
            owners.setdefault(scope, set()).add(key)
        for scope, layout in prop.layouts.items():
            require(layouts.setdefault(scope, layout) == layout, "inconsistent-receiver-proposals")
            records.setdefault(scope, {})
            owners.setdefault(scope, set()).add(key)
    for path, members in fields.items():
        from synthesis import elf_receiver
        layouts[path] = elf_receiver.layout_of(layouts[path], members)
    for path in records:
        if path in nested:
            continue
        forward = wrapped(path[:-1], f"struct {path[-1]};")
        lines.setdefault(forward, set()).update(owners[path])
    # Base declarations precede derived classes. Nested members can only
    # come from already measured complete types or be used indirectly.
    pending = dict(records)
    while pending:
        progress = [p for p in pending if layouts.get(p, {}).get("parent") not in pending
                    and not pending.keys() & layouts.get(p, {}).get("dependencies", set())]
        require(progress, "recursive-base")
        for path in progress:
            methods = pending.pop(path)
            text = receiver(path, methods, layouts.get(path), nested=path in nested)
            lines.setdefault(text, set()).update(owners[path])
    for key, prop in proposals.items():
        for text in prop.records.values():
            lines.setdefault(text, set()).add(key)
        for symbol, text in prop.storage.items():
            if isinstance(symbol, tuple) and symbol[0] == "section" and symbol[-1] in locals_in_scope:
                continue
            if symbol not in supplied_storage:
                lines.setdefault(text, set()).add(key)
    return lines.items()


def receiver(path, methods, layout, *, nested=False):
    leaf = path[-1]
    label = "::".join(path) if nested else leaf
    if layout:
        slots = layout.get("slots", ())
        text = [
            *layout["notes"],
            f'struct {label}{layout["inheritance"]} {{',
            *("    " + field for field in layout["fields"]),
            *("    " + method for method in methods if method not in slots),
            *("    " + method for method in slots),
            "};",
            *layout["checks"],
        ]
    else:
        # No member layout, instantiation, implicit copy or fabricated base.
        # Definitions using this surface come only from a receiver-independent
        # expression, and cannot introduce storage for this class.
        text = [
            "// Declaration surface only. Object layout is unavailable.",
            f"struct {label} {{",
            f"    {leaf}() = delete;",
            f"    {leaf}(const {leaf}&) = delete;",
            f"    {leaf}& operator=(const {leaf}&) = delete;",
            *("    " + method for method in methods),
            "};",
        ]
    return wrapped(() if nested else path[:-1], "\n".join(text))


class Types:
    def __init__(self, graph, tu, manifest):
        self.nodes = graph["entities"]
        self.tu, self.manifest = tu, manifest
        self.cpp = tu["language"] == "c++"
        self.visible = {"type:{cu:x}:{die:x}".format(**t): t for t in manifest.get("types", ())}
        self.surfaces = {"type:{cu:x}:{die:x}".format(**t): t for t in manifest.get("declarationSurfaces", ())}
        self.names = {k: t["name"] for k, t in self.visible.items() if not t.get("opaqueSlot")}
        self.paths = {}
        self.scopes = defaultdict(list)
        self.tls = {item["symbol"]: item for item in manifest.get("threadLocals", ())}
        self.imported_data = {item["symbol"]: item for item in manifest.get("importedData", ())}
        # A declaration-only system record may have a target-checked
        # pointer spelling but no recoverable byte extent. Keep this map
        # separate from complete layouts, including for field access.
        self.system_pointers = {"type:{cu:x}:{die:x}".format(**m): m["name"]
                                for m in manifest.get("systemTypes", ())
                                if m.get("status") == "target-checked" and m.get("name")
                                and m.get("declarationHeader")}
        self.instances = defaultdict(list)
        for edge in graph["edges"]:
            if edge["kind"] == "inline" and edge["confidence"] == "confirmed":
                self.instances[edge["to"]].append((edge["from"], edge["evidenceRef"]))
                for start, end in edge["evidenceRef"].get("ranges", ()):
                    self.scopes[edge["to"]].append((start, end, edge["from"]))
        self.namespaces = {()}
        self.values = {}
        self.functions = {}
        self.odr_methods = set()
        for node in self.nodes.values():
            if node["kind"] == "FuncNode" and not node.get("external") and node.get("tu") == tu["source"]:
                symbol = node["name"]
                self.functions[symbol] = node if symbol not in self.functions else None
        self.out_of_line = {e["from"] for e in graph["edges"] if e["kind"] in ("call", "tail-jump")
                            and e["confidence"] in ("confirmed", "preemptible") and e["from"] != e["to"]
                            and self.nodes[e["from"]].get("tu") == tu["source"]
                            and self.nodes[e["to"]].get("tu") == tu["source"]}
        self.methods = {(m["cu"], m["die"]): m for m in manifest.get("memberDeclarations", ())}
        self.imports = {m["linkage"]: m for m in self.methods.values() if m.get("linkage")
                        and m.get("status") == "proposed" and m.get("role") == "method"
                        and not m.get("deleted")}
        for key, node in self.nodes.items():
            if node.get("cu") != tu.get("cuOffset") or node["kind"] != "TypeNode" or not node.get("qualified"):
                continue
            self.paths.setdefault(tuple(node["qualified"].split("::")), []).append(key)
            ns = node.get("namespace", ())
            self.namespaces.update(tuple(ns[:i+1]) for i in range(len(ns)))
        for row in graph["entities"].values():
            if row["kind"] == "FuncNode" and row.get("tu") == tu["source"]:
                self.namespaces.add(tuple(row.get("signature", {}).get("namespace", ())))
        self.virtuals = elf_virtuals.interfaces(self)
        self.indirect_templates = self._indirect_templates() if self.cpp else {}

    def _indirect_templates(self):
        """Associate a declaration-only type DIE with its encoded parameter tree.

        Incomplete specializations need not carry template parameter DIEs.
        Restrict the association to the same function, linkage, argument and
        pointer indirection. Never use it to instantiate or size the pointee.
        """
        found = {}
        for node in self.functions.values():
            if not node or not (sig := node.get("signature")) or sig["linkage"] != node["name"]:
                continue
            abi = itanium.function(node.get("itanium"))
            args = [a for a in sig["parameters"] if not a.get("artificial")]
            if not abi or not abi["name"] or len(args) != len(abi["parameters"]):
                continue
            for spec, tree in zip(args, abi["parameters"], strict=True):
                key = spec.get("record")
                if (key not in self.nodes or key in self.visible or key in self.surfaces
                        or canonical(spec) != ["pointer_type"] or tree[0] != "PointerType"
                        or tree[1][0] != "NameWithTemplateArgs"):
                    continue
                record = self.nodes[key]
                primary = itanium.qualified(tree[1][1])
                if (record.get("size") or record.get("enclosingRecord") or not primary
                        or record.get("origin") in ("system", "standard-library") or primary[0] == "std"
                        or record["tag"] not in ("DW_TAG_class_type", "DW_TAG_structure_type")
                        or primary[:-1] != tuple(record.get("namespace", ()))
                        or record["name"].partition("<")[0] != primary[-1]):
                    continue
                if found.setdefault(key, tree[1]) != tree[1]:
                    found[key] = None
        return {key: tree for key, tree in found.items() if tree}

    def indirect_template(self, key, props):
        """Render a forward declaration, keeping untyped external addresses opaque."""
        tree = self.indirect_templates[key]
        primary = itanium.qualified(tree[1])
        require(tree[2][0] == "TemplateArgs" and not tree[2][2], "unknown-template-constraints")
        params, actuals, forwards = [], [], []
        for arg in tree[2][1]:
            if arg[:2] == ["PrefixExpr", "&"] and arg[2][0] == "NameType":
                # An Itanium external-name expression without a function
                # signature proves only address identity. Declare the
                # external name with an incomplete type, never define it,
                # call it, take storage from it or infer its real prototype.
                path = itanium.qualified(arg[2])
                require(len(path) == 1 and path not in self.paths and path[0] not in self.functions
                        and "import:" + path[0] not in self.nodes
                        and not any(path[0] in n.get("symbols", ()) for n in self.nodes.values()),
                        "ambiguous-address-template-argument")
                name, = path
                forwards.append("// Only the external address identity is known. No storage is defined.\n"
                                f"extern struct so2src_incomplete_external {name};")
                actuals.append("&::" + name)
                params.append(f"decltype(&::{name})")
                continue
            path = itanium.qualified(arg)
            matches = self.paths.get(path, ())
            require(len(matches) == 1 and path[0] != "std", "unknown-indirect-type-argument")
            target = self.nodes[matches[0]]
            require(not target.get("enclosingRecord") and tuple(target["namespace"]) == path[:-1]
                    and target["tag"] in ("DW_TAG_class_type", "DW_TAG_structure_type"),
                    "unavailable-indirect-type-argument")
            if matches[0] not in self.visible:
                forwards.append(wrapped(path[:-1], f"struct {path[-1]};"))
            params.append("class")
            actuals.append("::" + "::".join(path))
        require(actuals, "missing-indirect-template-arguments")
        props.forwards.extend(forwards)
        props.forwards.append(wrapped(primary[:-1], f'template<{", ".join(params)}> struct {primary[-1]};'))
        return "::".join(primary) + "<" + ", ".join(actuals) + ">"

    def width(self, spec):
        if spec.get("indirect"):
            return 8
        return spec.get("size") or self.nodes.get(spec.get("record"), {}).get("size")

    def simple(self, spec):
        if spec.get("indirect"):
            return True
        if spec.get("record"):
            node = self.nodes.get(spec["record"], {})
            if not node:
                return False
            return node["tag"] == "DW_TAG_enumeration_type" and node["size"] in (1, 2, 4, 8)
        return spec.get("encoding") in (2, 5, 6, 7, 8) and spec.get("size") in (1, 2, 4, 8)

    def abi_tree(self, symbol):
        node = self.nodes.get("import:" + symbol, {})
        other = self.nodes.get("abi:relocations", {}).get("symbols", {})
        local = self.functions.get(symbol) or {}
        return node.get("itanium") or other.get(symbol) or local.get("itanium")

    def import_abi(self, symbol):
        return itanium.function(self.abi_tree(symbol))

    def spell(self, spec, props):
        names = self.names
        key = spec.get("record")
        if key in self.system_pointers and key not in names and canonical(spec)[:1] == ["pointer_type"]:
            names = {**names, key: self.system_pointers[key]}
        elif key in self.indirect_templates and canonical(spec) == ["pointer_type"]:
            names = {**names, key: self.indirect_template(key, props)}
        elif key and key not in names:
            node = self.nodes[key]
            path = tuple(node["qualified"].split("::"))
            enclosing = node.get("enclosingRecord")
            family = self.virtuals.get(enclosing)
            nested = bool(enclosing and self.names.get(enclosing) == "::".join(path[:-1])
                          and not self.visible[enclosing]["system"])
            if (family and family.get("ordered") and self.paths.get(path[:-1]) == [enclosing]
                    and path[:-2] in self.namespaces and scoped(path)):
                nested = True
                tag = "union" if node["tag"] == "DW_TAG_union_type" else "struct"
                props.declare(path[:-1], f"{tag} {path[-1]};")
            require(self.cpp and spec["indirect"] and scoped(path) and node["tag"] in
                    {"DW_TAG_structure_type", "DW_TAG_class_type", "DW_TAG_union_type"}
                    and (nested or path[:-1] in self.namespaces and not enclosing) and path[0] != "std"
                    and node["origin"] not in ("system", "standard-library")
                    and self.paths.get(path) == [key], "unavailable-parameter-type")
            tag = "union" if node["tag"] == "DW_TAG_union_type" else "struct"
            if nested:
                # The reconstructed owner declares the nested tag itself.
                # A namespace of the same spelling would be ill-formed.
                props.nested.add(path)
            else:
                props.forwards.append(wrapped(path[:-1], f"{tag} {path[-1]};"))
            names = {**names, key: "::".join(path)}
        result = abi_probe._type(spec, names, self.cpp)
        return require(result, "unrenderable-type")

    def imported_type(self, tree):
        """Use LLVM type nodes for imports. Do not parse the text of a declaration."""
        kind = tree[0]
        if kind == "PointerType":
            return self.imported_type(tree[1]) + " *"
        if kind == "ReferenceType":
            return self.imported_type(tree[1]) + (" &&" if tree[2] else " &")
        if kind == "QualType":
            return self.imported_type(tree[1]) + "".join(
                s for bit, s in ((1, " const"), (2, " volatile"), (4, " __restrict__")) if tree[2] & bit)
        if kind == "NameWithTemplateArgs":
            parts = itanium.standard_type(tree[1])
            require(parts and parts[0] == "std" and tree[2][0] == "TemplateArgs" and not tree[2][2],
                    "unavailable-template-type")
            args = [self.imported_type(t) for t in tree[2][1]]
            return "::".join(parts) + "<" + ", ".join(args) + ">"
        parts = itanium.standard_type(tree)
        if parts and parts[0] == "std":
            return "::".join(parts)
        if len(self.paths.get(parts, ())) == 1:
            key, = self.paths[parts]
            return require(self.names.get(key), "unavailable-import-type")
        if kind == "NameType" and all(ident(s) for s in tree[1].split()):
            # The target compiler must still reproduce the actual import.
            return tree[1]
        raise Unsupported("unresolved-import-type")


class Function:
    def __init__(self, types, node):
        self.types, self.node = types, node
        self.props = Declarations()
        self.sig = sig = require(node.get("signature"), "no-signature")
        require(sig["role"] in ("method", "function", "constructor", "destructor") and sig.get("origin") == "project"
                and not sig["variadic"] and not node["aliases"], "unsupported-declarator")
        self.path = tuple(sig["qualified"].split("::"))
        self.destructor = sig["role"] == "destructor"
        self.deleting = False
        self.deallocation = False
        self.constructor = sig["role"] == "constructor"
        self.method = self.destructor or self.constructor or sig["role"] == "method"
        namespace = tuple(sig["namespace"])
        self.owner = node.get("memberOf")
        specialization = itanium.template_method(node.get("itanium"))
        instance = itanium.method_instance(node.get("itanium"))
        self.specialized = bool(instance)
        if instance:
            decl = require(types.imports.get(node["name"]), "unconfirmed-member-specialization")
            record = types.nodes.get(self.owner, {})
            reference = sig.get("declaration", {})
            path = instance["name"]
            require(sig["role"] == "method" and decl.get("specialization")
                    and self.owner in types.names and decl["owner"] == record["die"]
                    and decl["cu"] == record["cu"] == reference.get("cu") and decl["die"] == reference.get("die")
                    and namespace == path[:-2] and record["qualified"] == "::".join(path[:-1])
                    and path[-1] == decl["selector"].partition("<")[0], "inconsistent-member-specialization")
            self.path = (*path[:-1], decl["selector"])
        elif specialization:
            path, _, selector = specialization
            decl = require(types.imports.get(node["name"]), "unconfirmed-template-member")
            record = types.nodes.get(self.owner, {})
            registered = types.names.get(self.owner)
            require(sig["role"] == "method" and registered and decl["owner"] == record["die"]
                    and decl["cu"] == record["cu"] and selector == decl["selector"]
                    and namespace == path[:-1] and record["name"].partition("<")[0] == path[-1]
                    and sig["qualified"] == record["qualified"] + "::" + selector,
                    "inconsistent-template-owner")
            # The qualified spelling comes from typed declarations. In
            # particular, nested scopes in arguments never delimit owners.
            self.path = (registered, selector)
        else:
            require(scoped(self.path[:-1] if self.destructor else self.path), "complex-declarator")
        self.receiver = None
        self.surface = False
        self.qualifiers = ""
        self.result = sig["result"]
        self.ret = types.spell(self.result, self.props)
        encoded = instance or itanium.function(node.get("itanium"))
        self.c_linkage = not self.method and self.path == (*namespace, node["name"])
        if self.destructor:
            life = itanium.lifetime(node.get("itanium"))
            owner = types.nodes.get(self.owner, {})
            family = types.virtuals.get(self.owner)
            self.deleting = bool(family and family["derived"] == self.owner and life and life["variant"] == 0)
            require(life and life["role"] == sig["role"] and (life["variant"] in (1, 2) or self.deleting)
                    and life["owner"] == self.path[:-1] and self.path[-1] == "~" + life["owner"][-1]
                    and not life["parameters"] and is_void(self.result)
                    and (self.deleting or not owner.get("bases") and not owner.get("members"))
                    and sum(m["role"] == "destructor" and not m.get("deleted")
                            for m in owner.get("specialMembers", ())) == 1, "unsupported-destructor-layout")
        elif self.constructor:
            from synthesis.elf_record_args import ordinary
            life = itanium.lifetime(node.get("itanium"))
            require(life and life["role"] == sig["role"] and life["variant"] in (1, 2)
                    and self.owner in types.names and life["owner"] == self.path[:-1]
                    and self.path[-2] == self.path[-1] and is_void(self.result)
                    and (not types.nodes[self.owner]["bases"] and not types.nodes[self.owner]["members"]
                         or ordinary(types, self.owner, constructing=True))
                    and not types.nodes[self.owner]["virtualMethods"], "unsupported-lifetime-layout")
        elif not self.c_linkage:
            require(types.cpp and sig["linkage"] == node["name"] and encoded
                    and (instance or specialization or encoded["name"] == self.path), "unconfirmed-abi-path")
        args = list(sig["parameters"])
        if self.method:
            owner = types.nodes[self.owner]
            require((specialization or self.path[:-1] == tuple(owner["qualified"].split("::"))) and
                    owner.get("origin") not in ("system", "standard-library") and
                    self.path[0] != "std", "unknown-method-owner")
            self.surface = self.owner not in types.visible
            if self.surface:
                require(self.path[:-2] == namespace and types.paths.get(self.path[:-1]) == [self.owner]
                        and owner["tag"] in ("DW_TAG_structure_type", "DW_TAG_class_type"),
                        "nested-or-ambiguous-receiver")
            if args and args[0]["artificial"]:
                receiver = args.pop(0)
                mods = canonical(receiver)
                require(receiver.get("record") == self.owner and mods and mods[0] == "pointer_type"
                        and set(mods[1:]) <= {"const_type", "volatile_type"}, "unknown-receiver")
                cv = int("const_type" in mods) + 2 * int("volatile_type" in mods)
                require(cv == encoded["cv"], "receiver-qualifiers")
                self.receiver = receiver
                self.qualifiers = (" const" if cv & 1 else "") + (" volatile" if cv & 2 else "")
                self.qualifiers += {0: "", 1: " &", 2: " &&"}[encoded["ref"]]
            require(self.receiver or not (encoded["cv"] or encoded["ref"]), "missing-receiver")
        else:
            require(self.path[:-1] == namespace and (types.cpp or not namespace), "unconfirmed-namespace")
        require(not any(p["artificial"] for p in args), "hidden-argument")
        require(not encoded or len(args) == len(encoded["parameters"]), "abi-argument-count")
        self.args = args
        self.parameters = [types.spell(p, self.props) for p in args]
        self.variables = []
        for i, p in enumerate(args):
            name = p["nameInSource"]
            if not ident(name) or name in self.variables or name in self.path:
                name = f"argument_{i}"
            require(name not in self.variables, "argument-collision")
            self.variables.append(name)

    def render(self, statements):
        prefix = ["template<>"] if self.specialized else []
        leaf = self.path[-1]
        if not self.method:
            if self.node["local"] and not self.sig["external"]:
                prefix.append("static")
            elif self.c_linkage and self.types.cpp:
                prefix.append('extern "C"')
        attrs = []
        if self.node.get("hidden") or self.node["local"] and self.sig["external"]:
            attrs.append('visibility("hidden")')
        if self.destructor and self.owner in self.types.virtuals:
            prefix.append("inline")
        elif self.node.get("weak") and (self.specialized or self.props.local_storage or
                                        self.node["id"] in self.types.odr_methods and not self.constructor):
            # Implicit instantiations have ODR linkage. Preserve the
            # separately emitted targets of confirmed out-of-line calls.
            prefix.append("inline")
            if self.node["id"] in self.types.out_of_line:
                attrs.append("noinline")
        elif self.node.get("weak") and self.constructor:
            # Explicit weak definitions can require both complete and
            # base symbols where C++ inline semantics only emit the needed
            # ABI entry. Let the target ABI choose the actual variants.
            prefix.append("inline")
        elif self.node.get("weak"):
            attrs.append("weak")
        if self.node["local"] and self.node["id"] in self.types.out_of_line:
            attrs.append("noinline")
        registrations = self.node.get("registrations", ())
        if registrations:
            require(not self.method and len(registrations) == 1 and not self.args and is_void(self.result),
                    "unsupported-init-array-entry")
            priority = 101 + registrations[0]["index"]
            require(priority < 65535, "init-array-order")
            attrs.append(f"constructor({priority})")
        elif not self.destructor and (self.node["local"] or self.node.get("weak")):
            attrs.append("used")
        def specifiers(attributes):
            words = prefix.copy()
            if attributes:
                words.append("__attribute__((" + ", ".join(attributes) + "))")
            return " ".join(words if self.constructor or self.destructor else [*words, self.ret])
        result = specifiers(attrs)
        params = ", ".join(self.parameters) or "void"
        decl = ", ".join(t + " " + n for t, n in zip(self.parameters, self.variables, strict=True)) or "void"
        if self.method:
            prototype = None
            if self.destructor:
                # Only a base or complete entry with no object effects
                # can justify this body. Never implement a deleting entry
                # as an explicit function or assume its symbol is an alias.
                require(not statements and not self.args and self.receiver and self.deallocation == self.deleting,
                        "nonempty-destructor")
                if self.surface:
                    virtual = "virtual " if self.sig.get("virtual") else ""
                    inline = "inline " if self.owner in self.types.virtuals else ""
                    if self.deleting:
                        from synthesis import elf_layout
                        elf_layout.ensure_record(self, self.owner)
                    self.props.declare(self.path[:-1], f"{virtual}{inline}{leaf}();")
            elif self.surface:
                virtual = self.types.virtuals.get(self.owner)
                kind = "virtual " if virtual and self.node["name"] in virtual["methods"] else (
                    "" if self.receiver else "static ")
                if self.owner in self.types.surfaces:
                    require(self.sig.get("declaration", {}).get("die") in self.types.surfaces[self.owner]["methods"],
                            "missing-surface-method")
                else:
                    self.props.declare(self.path[:-1], f"{kind}{self.ret} {leaf}({params}){self.qualifiers};")
                # Select this exact overload, including the implicit object
                # qualifiers and return type which the symbol alone cannot prove.
                owner = "::".join(self.path[:-1])
                self.props.method_abi = dict(owner=owner, static=not self.receiver, result=self.ret,
                                             parameters=params, selector=leaf, qualifiers=self.qualifiers)
            path, name = (), "::".join(self.path)
        else:
            path, name = self.path[:-1], leaf
            prototype = wrapped(path, f"{result} {leaf}({params});")
        # The empty compound body also gives a virtual destructor with
        # only implicit member/base teardown an explicit source extent.
        # The compiler supplies the deleting and base entry points.
        body = [*self.props.local_storage.values(), *statements]
        def definition(head):
            start = f"{head} {name}({decl}){self.qualifiers}".lstrip()
            return wrapped(path, "\n".join([start + " {", *("    " + line for line in body), "}"]))
        if self.method and "inline" in prefix and "used" in attrs and "noinline" in attrs:
            self.props.demand_body = definition(specifiers([a for a in attrs if a != "used"]))
        return prototype, definition(result), self.props
