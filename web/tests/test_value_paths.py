"""Exercise the draft transformations against unrelated C++ translation units."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from iced_x86 import Decoder

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import clang_frontend
from permuter import call_layout, copy_paths, emission, initializer_records, loop_paths, pointer_paths, value_paths
from permuter.cxx_abi import nodes
from source_batches import descendants, parse
import toolchains
from verifier import isolate, record_bounds


class Transformations(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.tu = dict(source="fixture.cpp", language="c++", object="test.o")

    def load(self, code):
        self.raw = code.encode()
        (self.root / self.tu["source"]).write_bytes(self.raw)
        self.tree = parse(code, "c++")
        self.ast = clang_frontend.tree(self.root, self.tu, toolchains.HOST)
        self.assertTrue(self.ast, code)
        self.spans = {(*s, n["kind"]): n for n in reversed(list(nodes(self.ast)))
                      if n.get("kind") and (s := clang_frontend.extent(n, 0, len(self.raw)))}
        self.functions = list(descendants(self.tree, "function_definition"))
        if self.functions:
            self.fn = self.functions[-1]
            self.body = self.fn.child_by_field_name("body")

    def rewrite(self, edits):
        data = self.raw
        last = len(data)
        changes = sorted(edits, reverse=True)
        self.assertTrue(changes)
        for a, b, text in changes:
            self.assertLessEqual(b, last)
            last = a
            data = data[:a] + text + data[b:]
        self.load(data.decode())
        return data

    def test_nonreturning_call_contract_covers_all_uses(self):
        declaration = "namespace Log { __attribute__((noreturn)) void stop(int); }\n"
        body = "void work(int n) { if (n) { Log::stop(n); } Log::stop(1); }"

        def apply(code):
            self.load(declaration + code)
            name = next(n["mangledName"] for n in nodes(self.ast) if n.get("name") == "stop")
            return list(copy_paths.local_exit(name, self.ast, self.raw, self.tree, 0))

        result = self.rewrite(apply(body))
        self.assertEqual(result.count(b"__builtin_unreachable();"), 2)
        self.assertNotIn(b"noreturn", result)
        self.assertFalse(apply(body + "\nauto handler = &Log::stop;"))
        self.assertFalse(apply("void work(int n) { if (n) Log::stop(n); }"))
        self.assertFalse(apply("#define FINISH Log::stop(1)\nvoid work(){ FINISH; }"))

    def test_reversed_pair_is_checked_against_real_member_types(self):
        source = """struct Ticket {};
struct Basket { Ticket *in[6]; Ticket *out[4]; };
void load(Basket *b) {
    b->out[0] = b->in[5];
    b->out[1] = b->in[4];
}"""
        def apply(code):
            self.load(code)
            return list(copy_paths.exchange(self.body, self.spans, self.ast))
        text = self.rewrite(apply(source))
        self.assertIn(b"__builtin_shufflevector", text)
        self.assertIn(b"&b->in[4]", text)
        self.assertIn(b"&b->out[0]", text)
        for other in (source.replace("in[4]", "in[3]"), source.replace("struct Basket", "union Basket"),
                      source.replace("*in[6]", "*volatile in[6]"), source.replace("out[", "in[").replace("in[4];", "more[4];")):
            self.assertFalse(apply(other))

    def test_no_load_width_inference_from_a_different_slot(self):
        # MOVDQU, PSHUFD 0x4e, MOVDQU versus the same two pointer copies.
        def decode(s):
            return list(Decoder(64, bytes.fromhex(s)))
        old = decode("f30f6f4710 660f70c04e f30f7f4730")
        candidate = "488b4718 48894730 488b4710 48894738"
        self.assertTrue(copy_paths._paired(old, decode(candidate)))
        self.assertFalse(copy_paths._paired(old, decode(candidate.replace("4738", "4740"))))
        self.assertFalse(copy_paths._paired(old, decode(candidate.replace("4710", "4718"))))
        for clobber in ("48894710", "48894734", "488b3f", "c7471000000000"):
            self.assertFalse(copy_paths._paired(old, decode(candidate.replace("488b4710", clobber+" 488b4710"))))

    def test_unsigned_guard_preserves_insertions_in_moved_failure_arm(self):
        self.load("""__attribute__((noreturn)) void stop(unsigned);
void send(unsigned id) {
    if (id < 17U) { return; }
    stop(id);
}""")
        name = next(n["mangledName"] for n in nodes(self.ast) if n.get("name") == "stop")
        exits = list(copy_paths.local_exit(name, self.ast, self.raw, self.tree, 0))
        self.assertFalse(list(value_paths._reverse_guard(self.body, 18, self.spans, self.raw, exits)))
        rev = list(value_paths._reverse_guard(self.body, 17, self.spans, self.raw, exits))
        result = self.rewrite(exits + rev)
        self.assertIn(b"if (!(id < 17U))", result)
        self.assertLess(result.index(b"__builtin_unreachable"), result.index(b"else"))
        self.assertEqual(result.count(b"stop(id)"), 1)

    def test_shift_and_product_only_materialize_verified_integral_conversions(self):
        self.load("""extern unsigned long extent;
void save(unsigned long);
void f(unsigned long x) {
    const auto part = static_cast<unsigned int>(x >> 12);
    save(part);
}""")
        self.assertFalse(list(value_paths._widen(self.body, {13}, self.spans, self.raw)))
        self.assertIn(b"save(so2src_wide)", self.rewrite(value_paths._widen(self.body, {12}, self.spans, self.raw)))
        code = """extern unsigned long extent;
unsigned long make(unsigned long width, unsigned int count) {
    const unsigned long a = extent;
    const unsigned long n = width * count;
    return n + a;
}"""
        self.load(code)
        self.assertIn(b"so2src_product = width * count", self.rewrite(value_paths._product(self.body, self.spans, self.raw)))
        self.load(code.replace("width * count", "extent * count"))
        self.assertFalse(list(value_paths._product(self.body, self.spans, self.raw)))

    def test_distinct_exception_and_assignment_paths(self):
        src = """struct Link { Link *next; };
struct Item { Link *next; };
struct List { Link root; };
void rebuild(List *list, Item *item) {
    Link &root = list->root;
    try {
        try {
            auto **slots = static_cast<Link **>(::operator new(80));
            for (unsigned i=0; i<10; ++i) slots[i] = nullptr;
            auto *cursor = root.next;
            unsigned last = 0;
            while (cursor) {
                auto *next = cursor->next;
                unsigned i = 0;
                if (slots[i]) { cursor->next = slots[i]->next; slots[i]->next = cursor; }
                else {
                    cursor->next = root.next;
                    root.next = cursor;
                    slots[i] = &root;
                    if (cursor->next) slots[last] = cursor;
                    last = i;
                }
                cursor = next;
            }
        } catch (...) { throw; }
        auto *base = reinterpret_cast<Link *>(item);
        item->next = root.next;
        root.next = base;
        if (item->next) item->next = nullptr;
    } catch (...) { throw; }
}"""
        src = src.replace("for (unsigned i=0; i<10; ++i) slots[i] = nullptr;", "::memset(slots, 0, 80);")
        src = 'extern "C" void *memset(void *,int,unsigned long);\n' + src
        self.load(src)
        result = self.rewrite(pointer_paths.edits(self.body, "stores", self.spans))
        self.assertIn(b"if (!slots[i])", result)
        self.assertIn(b"slots[last] = root.next;", result)
        self.assertEqual(result.count(b"always_inline"), 2)
        for text in (src.replace("slots[i] = &root;", "slots[i] = cursor;"),
                     src.replace("::operator new(80)", "static_cast<void *>(item)"),
                     src.replace("catch (...) { throw;", "catch (...) { return;")):
            self.load(text)
            self.assertFalse(list(pointer_paths.edits(self.body, "stores", self.spans)))

    def test_paired_guards_and_terminal_call_preserve_scopes(self):
        src = """void tick(); void ping();
void f(bool off, bool enabled, bool cold, bool ok) {
    if (off) return;
    if (enabled) tick();
    if (!cold) { if (ok) ping(); else ping(); }
    if (enabled) return tick();
}"""
        self.load(src)
        neg = next(descendants(self.body, "unary_expression"))
        self.assertFalse(list(call_layout._early_paths(self.fn, set(), set())))
        edits = call_layout._early_paths(self.fn, {(neg.start_byte, neg.end_byte)}, set())
        self.assertEqual(self.rewrite(edits).count(b"__builtin_expect"), 4)
        src = """void emit(); bool again();
void f(int x) {
    if (x > 0) { emit(); }
    else { if (again()) return; emit(); }
    emit();
}"""
        self.load(src)
        self.assertEqual(self.rewrite(call_layout._terminal_call(self.fn)).count(b"emit();"), 5)
        self.load(src.replace("    emit();\n}", "    [] { emit(); }();\n}"))
        self.assertFalse(list(call_layout._terminal_call(self.fn)))

    def test_marker_recovery_requires_matching_width_and_real_pod(self):
        self.load("""unsigned long limit = 777;
const unsigned long frozen = 777;
unsigned long dynamic = limit;""")
        found = {}
        for n in nodes(self.ast):
            if n.get("kind") == "VarDecl":
                n["sourceShift"] = 0
                found[n["name"]] = initializer_records._zero_literal(self.raw, n, 8)
        self.assertEqual(found["limit"][-1], b"0")
        self.assertIsNone(found["frozen"])
        self.assertIsNone(found["dynamic"])
        self.load("""struct Pair {unsigned long a,b;}; struct Key { Key(const Pair *, int); };
const Key id(&static_cast<const Pair&>(Pair{44, 55}), 8);""")
        record = next(n for n in nodes(self.ast) if n.get("kind") == "CXXRecordDecl" and n.get("name") == "Pair")
        var = next(n for n in nodes(self.ast) if n.get("kind") == "VarDecl" and n.get("name") == "id")
        args = next(descendants(self.tree, "argument_list"))
        def trial(pair):
            return initializer_records._aligned_temporary(args, var, {"Pair": record}, (None, 8, None, pair))
        self.assertIn(b"alignas(16)", trial((44, 55)))
        self.assertIsNone(trial((55, 44)))
        record["definitionData"]["isPOD"] = False
        self.assertIsNone(trial((44, 55)))

    def test_walk_does_not_capture_a_later_use_of_local_state(self):
        code = """struct Entry { Entry *next; unsigned tag; };
unsigned find(Entry *head, unsigned id) {
    if (head == nullptr) return id;
    auto *node = head->next;
    auto *prev = node;
    unsigned int value = node->tag;
    while (value != id) {
        prev = node;
        node = node->next;
        if (node == nullptr) return id;
        value = node->tag;
        if (value > id) return id;
    }
    if (prev == nullptr) return id;
    { auto *node = head; if (node->tag) return 1; }
    return 0;
}"""
        def edits(src):
            self.load(src)
            loop = next(descendants(self.body, "while_statement"))
            return list(loop_paths._walk(loop, False, self.spans))
        self.assertIn(b"if (!so2src_found)", self.rewrite(edits(code)))
        self.assertFalse(edits(code.replace("return 0;", "return prev->tag;")))
        self.assertFalse(edits(code.replace("unsigned tag;", "volatile unsigned tag;")))
        self.assertFalse(edits(code.replace("if (value > id) return id;", "if (value > id) return 4;")))

    def test_shared_loop_result_needs_terminal_call(self):
        code = """__attribute__((noreturn)) void fail();
bool check(unsigned *values, unsigned id, unsigned seen) {
    if (values) {
        do {
            const unsigned int key = *values++;
            if (!key) goto missing;
            if (key == id) break;
        } while (true);
        goto found;
    }
missing:
    if (!seen) return seen != 0;
    goto invalid;
found:
    if (seen) return seen != 0;
invalid:
    ++seen;
    fail();
}"""
        def edits(src):
            self.load(src)
            loop = next(descendants(self.body, "do_statement"))
            return list(loop_paths._latch(self.body, loop, self.spans))
        self.assertEqual(self.rewrite(edits(code)).count(b"return seen != 0;"), 1)
        self.assertFalse(edits(code.replace("__attribute__((noreturn)) ", "")))
        self.assertFalse(edits(code.replace("if (seen) return", "if (unsigned seen = id) return")))
        self.assertFalse(edits(code.replace("goto missing;", "continue;")))

    def test_deferred_calls_do_not_cross_unwind_groups(self):
        rows = [dict(name=n, cie=cie) for n, cie in [("early", 0), ("strong", 0), ("late", 0), ("other", 1)]]
        order = {u["name"]: i for i, u in enumerate(rows)}
        bindings = dict.fromkeys(order, "STB_WEAK")
        bindings["strong"] = "STB_GLOBAL"
        self.assertEqual(emission._late_calls(rows, order, bindings), {"late": 0})

    def test_record_bounds_require_compiler_and_debug_agreement(self):
        self.load("namespace N { struct Table { unsigned a; unsigned b; int query() const; }; }")
        item = record_bounds._measure(self.root, self.tu, toolchains.HOST, {"N::Table": ["a", "b"]})["N::Table"]
        self.assertEqual(item, (1, 8, [("a", 0, 4), ("b", 4, 4)]))
        slots = (16, [(0, "a"), (4, "b"), (8, "c")])
        tail, checks = record_bounds._checks("Table", slots, item, 12)
        self.assertIn(b"tail[8]", tail)
        self.assertIn(b"__builtin_offsetof", checks)
        for bad in [(0, 8, item[2]), (1, 8, [("b", 0, 4)]), (1, 8, [("a", 0, 5)])]:
            self.assertIsNone(record_bounds._checks("Table", slots, bad, 4))
        self.assertIsNone(record_bounds._checks("Table", slots, item, 20))

    def test_recovered_parser_ranges_need_clang_bijection(self):
        self.load("int get(){return 3;}\nint put(int v){return v*2;}")
        defs = clang_frontend.definitions(self.ast, 0, self.raw)
        def same(functions, definitions):
            return isolate._confirmed_bodies(self.ast, self.raw, functions, definitions)
        self.assertTrue(same(self.functions, defs))
        self.assertFalse(same(self.functions, defs[:1]))
        moved = [(n, a+1, b, pinned) for n, a, b, pinned in defs]
        self.assertFalse(same(self.functions, moved))
        self.assertFalse(same(self.functions, [defs[0], defs[0]]))

    def test_preincluded_literal_pool_preserves_navigation_ranges(self):
        source = b"const char* title() { return pool.text; }"
        (self.root / self.tu["source"]).write_bytes(source)
        header = "struct Labels { char text[4]; }; extern const Labels pool;\n"
        path = self.root / "layout-pool.h"
        path.write_text(header)
        profile = dict(toolchains.HOST, layout=dict(pool=header))
        roots = clang_frontend.tree(self.root, self.tu, profile)
        fn, = clang_frontend.definitions(roots, 0, source)
        self.assertEqual(fn[1:3], (0, len(source)))
        path.write_text(header + "// stale\n")
        self.assertFalse(clang_frontend.tree(self.root, self.tu, profile))


if __name__ == "__main__":
    unittest.main()
