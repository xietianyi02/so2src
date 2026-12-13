"""Map editable C++ statements to symbols using their instantiated AST definitions."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import clang_frontend
from function_repair import fragment, source_map, splice
import project_layout


class CppMapping(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def draft(self, *examples):
        plan, units = [], []
        for i, (body, names) in enumerate(examples):
            addresses = []
            for name in names:
                addresses.append(len(units) + 1)
                units.append(dict(name=name, address=addresses[-1]))
            plan.append(
                dict(
                    language="c++",
                    addresses=addresses,
                    object=f"unit_{i:02}.o",
                    source=f"src/unit{i}.cpp",
                    header=f"include/unit{i}.h",
                    headerText="inline int header_only() { return 1; }\n",
                )
            )
        source = project_layout.snapshot(plan, (body for body, _ in examples))
        project_layout.materialize(self.root, source, plan)
        return source, units

    def test_members_overloads_and_templates_across_utf8_units(self):
        a = """// élève
namespace A {
struct C { int run(int); int run(long); int inner() { return 3; } };
}
int A::C::run(int x) { return x; }
int A::C::run(long x) { return x + 1; }
"""
        b = """#include "unit1.h"
// 第二个编译单元
template<class T> struct Box { static int value(T); };
template<class T>
int Box<T>::value(T v) { return v + 1; }
int use() { return Box<int>::value(5); }
"""
        names = ["_ZN1A1C3runEi", "_ZN1A1C3runEl", "_ZN1A1C5innerEv"]
        template = "_ZN3BoxIiE5valueEi"
        raw, units = self.draft((a, names), (b, [template, "_Z11header_onlyv"]))
        stale = dict(schema=2, sha256=project_layout.fingerprint(raw), files=project_layout.versions(raw), functions={}, frozen=names[:1])
        (self.root / "source-map.json").write_text(json.dumps(stale))
        mapped = source_map(self.root, units, "c++")
        self.assertEqual(mapped["frozen"], names[:1])
        self.assertEqual(set(mapped["functions"]), {*names, template})
        self.assertIn(names[2], mapped["pinned"])
        fragments = {name: fragment(raw, ref) for name, ref in mapped["functions"].items()}
        self.assertEqual(fragments[names[0]], b"int A::C::run(int x) { return x; }")
        self.assertEqual(fragments[names[1]], b"int A::C::run(long x) { return x + 1; }")
        self.assertEqual(fragments[names[2]], b"int inner() { return 3; }")
        self.assertEqual(fragments[template], b"template<class T>\nint Box<T>::value(T v) { return v + 1; }")
        changed, updated = splice(raw, mapped, {template: fragments[template].replace(b"+ 1", b"+ 10")})
        self.assertEqual(changed, {key: data.replace(b"v + 1", b"v + 10") for key, data in raw.items()})
        self.assertEqual(updated["pinned"], mapped["pinned"])

    def test_complete_and_base_constructor_identities_require_unique_file_span(self):
        code = """struct Box { Box(int); Box(long); ~Box(); };
typedef int Element;
Box::Box(Element renamed) { int extra; }
Box::Box(long different) {}
Box::~Box() {}
"""
        names = ["_ZN3BoxC2Ei", "_ZN3BoxC2El", "_ZN3BoxD2Ev"]
        files, units = self.draft((code, names))
        mapping = source_map(self.root, units, "c++")
        self.assertEqual(set(mapping["functions"]), set(names))
        first = mapping["functions"][names[0]]
        roots = clang_frontend.tree(self.root, {"source": first["file"], "language": "c++"}, {})
        raw = files[first["file"]]
        self.assertIn(b"renamed", fragment(files, first))
        self.assertIsNone(clang_frontend.locate_definition(roots, raw, first["span"], {names[1]}))
        self.assertIsNone(clang_frontend.locate_definition(roots, raw, (0, len(raw)), names))
        identity = clang_frontend.locate_definition(roots, raw, first["span"], {names[0], "Box::Box(int)"})
        self.assertEqual(identity.mangled, "_ZN3BoxC1Ei")
        self.assertNotIn("_ZN3BoxD0Ev", clang_frontend.locate_definition(
            roots, raw, mapping["functions"][names[2]]["span"], names).symbols)

    def test_shared_template_body_cannot_be_edited_per_instance(self):
        body = """template<class T> struct Box { static int value(T); };
template<class T>
int Box<T>::value(T v) { return v + 1; }
int use() { return Box<int>::value(3) + Box<long>::value(4); }
"""
        _, units = self.draft((body, ["_ZN3BoxIiE5valueEi", "_ZN3BoxIlE5valueEl", "_Z3usev"]))
        for group in (units, units[1:]):
            self.assertEqual(set(source_map(self.root, group, "c++")["functions"]), {"_Z3usev"})

    def test_file_local_ranges_and_stale_read_set(self):
        plan = [dict(source=f"src/{n}.cpp", header=f"include/tu_{i:02}.h", language="c++",
                     headerText=f"using T = {t};\n", addresses=[i + 1])
                for i, (n, t) in enumerate(zip("ab", ("int", "long")))]
        functions = [dict(name="_Z1ai", address=1), dict(name="_Z1bl", address=2)]
        before = project_layout.snapshot(plan, ["T a(T x){return x+1;}", "T b(T y){return y*2;}"])
        project_layout.materialize(self.root, before, plan)
        mapping = source_map(self.root, functions, "c++")
        self.assertEqual(mapping["schema"], 2)
        (self.root/"source-map.json").write_text(json.dumps(mapping))
        right = mapping["functions"]["_Z1bl"]
        self.assertEqual(right["file"], "src/b.cpp")
        self.assertEqual(right["sha256"], sha256(before[right["file"]]).hexdigest())
        self.assertEqual(fragment(before, right), b"T b(T y){return y*2;}")
        for file in ("src/a.cpp", "include/tu_00.h"):
            edited = {**before, file: "/* 变化 */\n".encode() + before[file]}
            project_layout.materialize(self.root, edited, plan)
            with self.assertRaisesRegex(ValueError, "过期"):
                splice(edited, mapping, {"_Z1ai": b""})
            refreshed = source_map(self.root, functions, "c++")
            self.assertEqual(refreshed["functions"]["_Z1bl"], right)
            self.assertNotEqual(refreshed["files"][file], mapping["files"][file])
        # An include change can also change the linkage identity of a consumer.
        edited = {**before, "include/tu_00.h": b"using T = long;\n"}
        project_layout.materialize(self.root, edited, plan)
        self.assertNotIn("_Z1ai", source_map(self.root, functions, "c++")["functions"])
        changed, remap = splice(before, mapping, {
            ("src/a.cpp", "_Z1ai"): b"T a(T x){return x+123;}",
            ("src/b.cpp", "_Z1bl"): b"T b(T y){return y*456;}"})
        self.assertIn(b"123", fragment(changed, remap["functions"]["_Z1ai"]))
        self.assertIn(b"456", fragment(changed, remap["functions"]["_Z1bl"]))
        with self.assertRaisesRegex(ValueError, "跨文件"):
            splice(before, mapping, {}, {"src/a.cpp": ["_Z1bl"]})
