"""DWARF identity and source provenance shared by facts and target header selection.

A DIE offset only has meaning with its CU and input identity. Paths from a
line table are evidence, never permission to open an arbitrary host file.
"""
from functools import lru_cache
from hashlib import sha256
from pathlib import Path, PurePosixPath
import posixpath

from dwarf_header_gen import QUALIFIERS, RECORDS, attribute, spelling
from forensics.source_paths import relative_file


def ref(die):
    return dict(cu=die.cu.cu_offset, die=die.offset)


def uid(die):
    return f"{die.cu.cu_offset:x}:{die.offset:x}"


def chain(die):
    """Instance -> abstract subprogram -> declaration, with cycle detection."""
    seen = set()
    while die is not None:
        identity = uid(die)
        if identity in seen:
            raise ValueError("cyclic DWARF origin " + identity)
        seen.add(identity)
        yield die
        die = next((die.get_DIE_from_attribute(k) for k in ("DW_AT_abstract_origin", "DW_AT_specification")
                    if k in die.attributes), None)


def inherited(die, name, default=None):
    for node in chain(die):
        if "DW_AT_" + name in node.attributes:
            return attribute(node, name)
    return default


def target(die):
    return next((node.get_DIE_from_attribute("DW_AT_type") for node in chain(die)
                 if "DW_AT_type" in node.attributes), None)


def scopes(die):
    parents = []
    node = die.get_parent()
    while node and node.tag not in ("DW_TAG_compile_unit", "DW_TAG_type_unit"):
        if node.tag in RECORDS | {"DW_TAG_namespace", "DW_TAG_subprogram"}:
            parents.append(node)
        node = node.get_parent()
    return list(reversed(parents))


def qualified(die):
    return "::".join(spelling(d, "<anonymous>") for d in [*scopes(die), die])


def text(value):
    return value.decode(errors="replace") if isinstance(value, bytes) else str(value or "")


def linkage(die):
    return text(inherited(die, "linkage_name") or inherited(die, "MIPS_linkage_name"))


def lifetime_symbols(symbol, role, *, declaration=False, virtual=False):
    """Relate ABI entries only when their source-level declaration is known."""
    values = {symbol} if symbol else set()
    if symbol and role in ("constructor", "destructor"):
        code = "C" if role == "constructor" else "D"
        # Only a virtual destructor declaration covers the deleting entry.
        # No call, relocation or object comparison may use that relation.
        if declaration and virtual and role == "destructor" and symbol.startswith("_ZN"):
            if symbol.endswith(("D0Ev", "D1Ev", "D2Ev", "D4Ev")):
                values.update(symbol[:-3] + n + "Ev" for n in ("0", "1", "2"))
            return values
        for variant in (("1", "2", "4") if declaration else ("4",)):
            owner, marker, args = symbol.rpartition(code + variant + "E")
            if marker:
                values.update(owner + code + n + "E" + args for n in ("1", "2"))
                break
    return values


def transfer_kind(member):
    """Identify a special member from its owning record and argument type DIEs."""
    if (member.tag != "DW_TAG_subprogram" or attribute(member, "artificial")
            or attribute(member, "defaulted") == 1 or attribute(member, "deleted")):
        return None
    if role(member) == "destructor":
        return "destructor"
    if role(member) != "constructor":
        return None
    param = next((target(p) for p in member.iter_children()
                  if p.tag == "DW_TAG_formal_parameter" and not attribute(p, "artificial")), None)
    if not param or param.tag not in ("DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
        return None
    seen = set()
    typ = target(param)
    while typ and typ.tag in QUALIFIERS:
        if typ.offset in seen:
            return None
        seen.add(typ.offset)
        typ = target(typ)
    if typ and typ.offset == member.get_parent().offset:
        return "copy" if param.tag == "DW_TAG_reference_type" else "move"
    return None


def template_arguments(die):
    for node in chain(die):
        args = []
        for arg in node.iter_children():
            if arg.tag not in ("DW_TAG_template_type_param", "DW_TAG_template_value_param",
                                "DW_TAG_GNU_template_parameter_pack"):
                continue
            typ = target(arg)
            item = dict(parameter=spelling(arg), **ref(arg))
            if typ:
                item.update(type=qualified(typ), typeRef=ref(typ))
            value = attribute(arg, "const_value")
            if isinstance(value, (int, bytes)):
                item["value"] = value if isinstance(value, int) else text(value)
            args.append(item)
        if args:
            return args
    return []


def method_owner(declaration):
    """Use lexical membership, or an explicit DW_AT_object_pointer for detached definitions."""
    owner = declaration.get_parent()
    if owner and owner.tag in RECORDS:
        return owner
    if "DW_AT_object_pointer" not in declaration.attributes:
        return None
    param = declaration.get_DIE_from_attribute("DW_AT_object_pointer")
    if param.tag != "DW_TAG_formal_parameter" or param.get_parent() != declaration or not inherited(param, "artificial"):
        return None
    pointer = target(param)
    if not pointer or pointer.tag != "DW_TAG_pointer_type":
        return None
    owner = target(pointer)
    seen = set()
    while owner and owner.tag in QUALIFIERS:
        if owner.offset in seen:
            return None
        seen.add(owner.offset)
        owner = target(owner)
    if owner and owner.tag in RECORDS and owner.cu == declaration.cu:
        return owner


def role(declaration):
    """Use record ownership, not a mangled-name substring, to identify lifetimes."""
    owner = method_owner(declaration)
    if owner and owner.tag in RECORDS:
        name, record = spelling(declaration), spelling(owner).partition("<")[0]
        if record and name == "~" + record:
            return "destructor"
        if record and name == record:
            return "constructor"
        return "method"
    return "function"


def header_roots(profile):
    """Only catalogued target search roots can supply a file witness."""
    if profile.get("kind") == "oci":
        for root in profile.get("targetIncludeRoots", ()):
            path = PurePosixPath(root)
            if path.is_absolute() and path != PurePosixPath("/") and ".." not in path.parts:
                yield "includes", path
        return
    for kind in ("cxxIncludes", "includes"):
        for origin, rel in profile.get(kind, ()):
            key = "root" if origin == "toolchain" else "sysroot"
            if profile.get(key):
                p = (Path(profile[key]) / rel).resolve()
                yield kind, p
    for root in profile.get("targetIncludeRoots", ()):
        path = Path(root).resolve()
        if path.is_dir() and path != Path(path.anchor):
            yield "includes", path
    if profile.get("sysroot"):
        yield "includes", (Path(profile["sysroot"]) / "usr/include").resolve()


def header_digest(profile, root, rel):
    """Resolve a target-relative witness without ever opening an image path on the host."""
    if profile.get("kind") == "oci":
        from forensics.target_headers import image_index
        for lang in profile.get("targetHeaderLanguages", [profile.get("language", "c")]):
            roots, files, _ = image_index(profile, lang)
            if root in roots and (digest := files.get(str(root / rel))):
                return digest
        return None
    try:
        candidate = (root / rel).resolve()
        if candidate.is_relative_to(root) and candidate.is_file() and candidate.stat().st_size <= 16 << 20:
            return sha256(candidate.read_bytes()).hexdigest()
    except (OSError, RuntimeError, ValueError):
        return None


class SourceFiles:
    def __init__(self, dwarf, profile=None):
        self.profile = profile or {}
        self.dwarf = dwarf
        self.roots = tuple(dict.fromkeys(header_roots(profile or {})))
        self.tables = {}
        self.witness = lru_cache(maxsize=4096)(self._witness)
        self.standard_header = lru_cache(maxsize=4096)(self._standard_header)

    def file(self, die, index):
        if type(index) is not int:
            return None
        cu = die.cu
        if cu.cu_offset not in self.tables:
            self.tables[cu.cu_offset] = self.dwarf.line_program_for_CU(cu)
        program = self.tables[cu.cu_offset]
        if program is None:
            return None
        shift = int(cu["version"] < 5)
        entries = program["file_entry"]
        if not 0 <= index - shift < len(entries):
            return None
        entry = entries[index - shift]
        folder = text(attribute(cu.get_top_DIE(), "comp_dir"))
        directory = entry.dir_index - shift
        dirs = program["include_directory"]
        if 0 <= directory < len(dirs):
            folder = posixpath.join(folder, text(dirs[directory]))
        elif directory != -1:
            return None
        return posixpath.normpath(posixpath.join(folder, text(entry.name)))

    def _witness(self, path):
        if not path or "\0" in path:
            return None
        parts = PurePosixPath(path).parts
        # A producer can have a different build root. Require the target
        # include tree suffix (including the ABI version for C++ headers).
        for kind, root in self.roots:
            anchor = root.parts
            if "include" in anchor:
                n = len(anchor) - 1 - anchor[::-1].index("include")
                if n and anchor[n-1] == "usr" and kind != "cxxIncludes":
                    n -= 1
                if n == len(anchor) - 1:
                    # "include/foo.h" alone can just as well be a local project header.
                    n = 0
                anchor = anchor[n:]
            else:
                anchor = anchor[-2:]
            for i in range(len(parts) - len(anchor), -1, -1):
                if tuple(parts[i:i+len(anchor)]) != anchor:
                    continue
                rel = PurePosixPath(*parts[i+len(anchor):])
                if not rel.parts or rel.is_absolute() or ".." in rel.parts:
                    continue
                if digest := header_digest(self.profile, root, rel):
                    return dict(path=str(rel), root=kind, sha256=digest)
        return None

    def _standard_header(self, path):
        """A different installation version is only a candidate, never ABI proof.

        Retain the complete implementation-relative path and the target digest.
        Do not search arbitrary producer directories or match just a basename.
        """
        parts = PurePosixPath(path).parts
        candidates = []
        for kind, root in self.roots:
            if kind != "cxxIncludes" and "c++" not in root.parts:
                continue
            for i in range(len(parts) - 3):
                if parts[i:i+2] != ("include", "c++"):
                    continue
                rel = PurePosixPath(*parts[i+3:])
                if not rel.parts or ".." in rel.parts or rel.is_absolute():
                    continue
                if digest := header_digest(self.profile, root, rel):
                    candidates.append(dict(path=str(rel), root=kind, sha256=digest,
                                           match="target-relative", producerDirectory=parts[i+2]))
        if candidates and len({(c["path"], c["sha256"]) for c in candidates}) == 1:
            return candidates[0]

    def line_digest(self, die):
        """Optional DWARF 5 producer checksum. Never open a project path from debug info."""
        node = next((n for n in chain(die) if "DW_AT_decl_file" in n.attributes), None)
        if node is None or node.cu["version"] < 5:
            return
        index = attribute(node, "decl_file")
        if not self.file(node, index):
            return
        entries = self.tables[node.cu.cu_offset].header.get("file_names") or ()
        if 0 <= index < len(entries):
            values = entries[index].get("DW_LNCT_MD5")
            if values and len(values) == 16 and any(values):
                return bytes(values).hex()

    def declaration(self, die, *, project_path=False):
        history = list(chain(die))
        decl = history[-1]
        origin = next((d for d in history if "DW_AT_decl_file" in d.attributes), decl)
        filename = self.file(origin, attribute(origin, "decl_file"))
        witness = self.witness(filename)
        namespaces = [spelling(p) for p in scopes(decl) if p.tag == "DW_TAG_namespace"]
        standard = bool(namespaces and namespaces[0] in ("std", "__gnu_cxx"))
        if filename and not witness and "\0" not in filename:
            if standard:
                witness = self.standard_header(filename)
            elif decl.tag == "DW_TAG_subprogram" and attribute(decl, "inline"):
                # Static objects in public C++ headers can be initialized by
                # an internal TU procedure outside any namespace. Require a
                # unique target-relative public header and later a real depfile.
                from source_batches import compiler_init
                if compiler_init(spelling(decl)) and not linkage(decl):
                    candidate = self.standard_header(filename)
                    if candidate and candidate["path"].isascii() and candidate["path"].isidentifier():
                        witness = candidate
        path = "/" + (filename or "").lstrip("/")
        system = bool(witness or any(part in path for part in ("/usr/include/", "/include/c++/", "/lib/clang/")))
        if not filename:
            provenance = "unknown"
        elif system:
            provenance = "standard-library" if standard else "system"
        else:
            provenance = "project"
        result = dict(file=filename, line=attribute(origin, "decl_line"), namespace=namespaces,
                      origin=provenance, targetHeader=witness, declaration=ref(decl))
        if project_path and provenance == "project":
            # The declaration and the concrete instance can belong to different CUs.
            directory = text(attribute(origin.cu.get_top_DIE(), "comp_dir"))
            if path := relative_file(filename, directory):
                result["projectPath"] = path
        return result
