"""Read a method's canonical pointee declarations in an isolated CIndex process."""
import json
from pathlib import Path
import subprocess
import sys


def read(folder, tu, profile, target):
    data = json.dumps([tu, profile, target])
    try:
        out = subprocess.run([sys.executable, "-I", "-B", Path(__file__).resolve()], cwd=folder,
                             input=data, text=True, capture_output=True, check=True, timeout=90)
        return json.loads(out.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def inspect(tu, profile, target):
    from verifier import consumers
    from clang.cindex import CursorKind as C, TypeKind as T
    consumers.check_abi()
    unit = consumers._parse(tu, profile)
    modes = {T.POINTER: "pointer_type", T.LVALUEREFERENCE: "reference_type", T.RVALUEREFERENCE: "rvalue_reference_type"}
    matches = [n for n in unit.cursor.walk_preorder() if n.kind == C.CXX_METHOD and n.is_definition()
               and n.location.file and n.location.file.name == tu["source"] and n.mangled_name == target]
    if len(matches) != 1:
        return
    method, = matches
    params = []
    for param in method.get_arguments():
        typ = param.type.get_canonical()
        item = None
        if typ.kind in modes and typ.get_pointee().kind == T.RECORD:
            pointee = typ.get_pointee()
            decl = pointee.get_declaration()
            qualifiers = [kind for kind, test in (("const_type", pointee.is_const_qualified),
                          ("volatile_type", pointee.is_volatile_qualified), ("restrict_type", pointee.is_restrict_qualified))
                          if test()]
            item = dict(name=consumers.qualified(decl), mode=modes[typ.kind], qualifiers=qualifiers,
                        offset=decl.location.offset, file=decl.location.file.name if decl.location.file else None,
                        opaque=not decl.get_definition())
        params.append(item)
    return dict(qualified=consumers.qualified(method.semantic_parent) + "::" + method.spelling,
                parameters=params, offset=method.location.offset)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    print(json.dumps(inspect(*json.load(sys.stdin))))
