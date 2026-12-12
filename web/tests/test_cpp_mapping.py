"""Map editable C++ statements to symbols using their instantiated AST definitions."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from function_repair import source_map, splice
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
        source = project_layout.SEPARATOR.join(body for body, _ in examples)
        project_layout.materialize(self.root, source, plan)
        return source.encode(), units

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
        stale = dict(sha256=sha256(raw).hexdigest(), functions={}, frozen=names[:1])
        (self.root / "source-map.json").write_text(json.dumps(stale))
        mapped = source_map(self.root, units, "c++")
        self.assertEqual(mapped["frozen"], names[:1])
        self.assertEqual(set(mapped["functions"]), {*names, template})
        self.assertIn(names[2], mapped["pinned"])
        fragments = {name: raw[lo:hi] for name, (lo, hi) in mapped["functions"].items()}
        self.assertEqual(fragments[names[0]], b"int A::C::run(int x) { return x; }")
        self.assertEqual(fragments[names[1]], b"int A::C::run(long x) { return x + 1; }")
        self.assertEqual(fragments[names[2]], b"int inner() { return 3; }")
        self.assertEqual(fragments[template], b"template<class T>\nint Box<T>::value(T v) { return v + 1; }")
        changed, updated = splice(raw, mapped, {template: fragments[template].replace(b"+ 1", b"+ 10")})
        self.assertEqual(changed, raw.replace(b"v + 1", b"v + 10"))
        self.assertEqual(updated["pinned"], mapped["pinned"])

    def test_shared_template_body_cannot_be_edited_per_instance(self):
        body = """template<class T> struct Box { static int value(T); };
template<class T>
int Box<T>::value(T v) { return v + 1; }
int use() { return Box<int>::value(3) + Box<long>::value(4); }
"""
        _, units = self.draft((body, ["_ZN3BoxIiE5valueEi", "_ZN3BoxIlE5valueEl", "_Z3usev"]))
        for group in (units, units[1:]):
            self.assertEqual(set(source_map(self.root, group, "c++")["functions"]), {"_Z3usev"})
