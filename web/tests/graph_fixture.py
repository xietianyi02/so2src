"""Local HTTP fixture with a pinned target profile. No calls to an outside provider."""
from hashlib import sha256
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_m6_p1_graph as p1
from stage_runtime import write_json
import toolchains


class Loopback:
    setUp = p1.Graph.setUp
    serve = p1.Graph.serve
    execute = p1.Graph.execute

    def compile(self, source, *, cflags=(), **kwargs):
        # Fixture identities must not depend on the temporary directory in DW_AT_comp_dir.
        p1.Graph.compile(self, source, cflags=["-fdebug-compilation-dir=.", *cflags], **kwargs)

    def pin(self, flags=("-O2", "-fPIC")):
        original = sha256(self.path.read_bytes()).hexdigest()
        catalog = self.root / "catalog.json"
        write_json(catalog, dict(inputs={original: dict(profile=toolchains.HOST["name"], cflags=list(flags))}))
        os.environ["SO2SRC_TOOLCHAINS"] = str(catalog)


class InterfaceFixture(Loopback):
    """The first candidate reads only the first field and folds the wrong size to the right value."""
    def interface_job(self, *, adapt=False, invalid=False, variation="", reject=""):
        good = "struct Packet { int head; int unused; int tail; };"
        wrong = "struct Packet { int head; int tail; };"
        key = "item" if variation == "rename" else "p"
        typ = "Alias" if variation == "alias" else "struct Packet"
        alias = "typedef struct Packet Alias;\n" if variation == "alias" else ""
        signatures = {k: f"int {k}(const {typ} *{key})" for k in ("first", "second", "third")}
        if reject == "outside":
            signatures["first"] = '__attribute__((visibility("hidden"))) ' + signatures["first"]
            signatures["unrelated"] = "int unrelated(const void *value)"
        if reject == "functions-only":
            signatures["first"] = '__attribute__((visibility("hidden"), noinline)) ' + signatures["first"]
            signatures["client"] = "int client(const struct Packet *p)"
        prefix = alias + ";\n".join(signatures.values()) + ";\n"
        def body(name, expr):
            addition = "int local;" if variation == "declaration" else ""
            return signatures[name] + " {" + addition + "return " + expr + ";}"
        real = dict(first=body("first", key + "->head + 8"),
                    second=body("second", key + "->tail + 1"),
                    third=body("third", key + "->tail * 7"))
        draft = dict(real, first=body("first", f"{key}->head + sizeof(*{key})"))
        if reject == "outside":
            real["unrelated"] = body("unrelated", "((const int *)value)[0] + 8")
            draft["unrelated"] = body("unrelated", "first(value)")
        if reject == "bytes-only":
            real["second"] = draft["second"] = body("second", f"({key}->tail * 11) ^ 13")
            real["third"] = body("third", f"{key}->tail + 5")
            draft["third"] = body("third", f"{key}->tail + 7")
        if reject == "functions-only":
            def long_first(step):
                return (signatures["first"] + " { volatile int v = p->head; " + f"v += {step}; " * 7 + "return v; }")
            real["first"] = long_first("8")
            draft["first"] = long_first("sizeof(*p)")
            real["client"] = draft["client"] = body("client", "first(p) + 1")
        storage = "const int bytes_used = sizeof(struct Packet);\n" if reject == "storage" else ""
        self.compile(good + "\n" + prefix + storage.replace("sizeof(struct Packet)", "8") +
                     "\n".join(real.values()), language="c", debug="lines")
        self.pin()

        def reply(request):
            action = request["action"]
            if action == "interface":
                return dict(source=wrong + "\n" + prefix + storage)
            if action == "repair-interface":
                return dict(source="struct Packet { int head; short extra; short tail; };" if invalid else good)
            name = request["functions"][0]["name"]
            if action == "definitions":
                return dict(definitions=[dict(symbol=name, source=draft[name])])
            if action in ("co-repair", "repair-functions"):
                if action == "co-repair" and adapt == "ineffective":
                    return dict(hypothesis="try another adjustment", source=body(name, key + "->head + 59"),
                                alternatives=[])
                updated = (draft if invalid or reject or action == "co-repair" and not adapt else real)
                return dict(hypothesis="restore the observed adjustment", source=updated[name], alternatives=[])
            raise ValueError(action)

        self.serve(reply)
        return self.execute(passed=not invalid and not reject)


class SubtreeFixture(Loopback):
    def subtree_job(self, *, variant="", bad="boundary", count=250):
        key = "long_path"
        name = "acc" if variant == "rename" else "x"
        typ = "Word" if variant == "alias" else "unsigned"
        header = "typedef unsigned Word;\n" if variant == "alias" else ""
        helper_decl = '__attribute__((noinline,visibility("hidden"))) unsigned step(unsigned n)'
        helper = helper_decl + " {return n*3u+5u;}\n" if variant == "calls" else ""
        if helper:
            header += helper_decl + ";\n"
        signature = f"{typ} {key}({typ} {name}, volatile {typ} *out)"
        body = [signature + " {", f"if (!{name}) return 7u;"]
        for n in range(count):
            operand = f"step({name} + {n}u)" if helper else name
            body.append(f"out[{n}] = {operand} ^ {n + 19}u;")
        body.append(f"if ({name} & 2u) {{")
        if variant == "local":
            body.append("unsigned unrelated;")
        good = f"out[{count}] = {name} + 37u;"
        wrong = f"out[{count}] = {name} + 43u;"
        body.extend([good, "}", f"if ({name} & 4u) out[1] = {name} + 29u;",
                     f"return out[0] + {name};", "}"])
        original = "\n".join(body)
        draft = original.replace(good, wrong)
        self.compile(header + helper + original, language="c", debug="lines")
        self.pin()
        def reply(request):
            action = request["action"]
            if action == "interface":
                return dict(source=header + signature + ";")
            if action == "definitions":
                return dict(definitions=[dict(symbol=fn["name"], source=helper if fn["name"] == "step" else draft)
                                         for fn in request["functions"]])
            if action == "repair-subtree":
                binding = request["editableSubtree"]
                answer = dict(binding, source=request["previous"].replace(wrong, good))
                if bad and not request.get("feedback"):
                    if bad == "boundary":
                        answer.update(byteSpan=[0, binding["byteSpan"][1]])
                    elif bad == "version":
                        answer.update(fileSha256="0" * 64)
                    elif bad == "escape":
                        answer.update(source=good + " out[0] = 1;")
                return answer
            if action == "repair-functions":
                return dict(source=original, hypothesis="whole-function fallback", alternatives=[])
            raise ValueError(action)
        self.serve(reply)
        return self.execute()

    def regression_job(self):
        signature = "unsigned f(unsigned x, volatile unsigned *out, unsigned s, unsigned t)"

        def block(phase):
            lines = []
            for i in range(260):
                operand = "t" if i == 0 and phase == "regress" else "x"
                operator = "*" if i == 9 and phase == "draft" else "+"
                offset = i + (370 if phase == "draft" else 329)
                lines.append(f"out[{i+1}]={operand}{operator}{offset}u;")
            return "{\n" + "\n".join(lines) + "\n}"

        def definition(phase):
            return (signature + "{\nif(!x) return 7u;\nout[0]=x^49u;\nif(x&2u)" + block(phase) +
                    "\nif(x&4u) out[1]=x+29u;\nreturn out[0]+x;\n}")

        self.compile(definition("goal"), language="c", debug="lines")
        self.pin()

        def reply(request):
            if request["action"] == "interface":
                return dict(source=signature + ";")
            if request["action"] == "definitions":
                return dict(definitions=[dict(symbol="f", source=definition("draft"))])
            if request["action"] == "repair-subtree":
                if not request["atlasResults"] and request.get("previousTable"):
                    return dict(request["editableSubtree"], source="",
                                queries=[dict(table=request["previousTable"], offset=0, limit=12)])
                stage = "goal" if request.get("feedback") else "regress"
                return dict(request["editableSubtree"], source=block(stage))
            return dict(source=definition("goal"), hypothesis="whole-function fallback", alternatives=[])

        self.serve(reply)
        return self.execute()


class JointFixture(Loopback):
    def joint_job(self, *, variation="", bad="", startup=False, calls=False, align=False):
        typ = "Word" if variation == "alias" else "unsigned"
        name = "value" if variation == "rename" else "x"
        alias = "using Word=unsigned;\n" if variation == "alias" else ""
        other = "unsigned unused;" if variation == "local" else ""
        header = alias + ('extern "C" unsigned invoke(unsigned);\n' if calls else "")
        sig = {k: f'extern "C" {typ} {k}({typ} {name})' for k in ("alpha", "beta")}
        if startup:
            edit = 'adjust(13u)'
            helper = 'extern "C" unsigned adjust(unsigned);\nunsigned state = ' + edit + ";\n"
        else:
            edit = "{" + other + "return " + name + "*7u+13u;}"
            helper = f"static inline {typ} adjust({typ} {name}) " + edit + "\n"
            if variation == "template":
                helper = ("template<class T> static inline T adjust(T x) " + edit
                          + "\ntemplate unsigned adjust<unsigned>(unsigned);\n")
            if variation == "combined":
                helper = ('extern "C" unsigned external(unsigned);\n' + helper
                          + 'unsigned state = adjust(external(17u));\n')
        bodies = {}
        for k, bias in (("alpha", 11), ("beta", 29)):
            expr = "state" if startup else f"adjust({name})"
            value = f"{expr} ^ {bias}u"
            if calls:
                value = f"invoke({value}) + 1u"
            bodies[k] = sig[k] + " {return " + value + ";}"
        if bad == "regression":
            sig["stable"] = 'extern "C" unsigned stable(unsigned x)'
            bodies["stable"] = sig["stable"] + "{return x*7u+15u;}"
        link = [] if align or bad == "regression" else ["--hash-style=sysv"]
        self.compile(header + helper + "\n".join(bodies.values()), ldflags=link,
                     cflags=["-falign-functions=32"] if align else [])
        self.pin()
        if bad == "regression":
            bodies["stable"] = sig["stable"] + "{return adjust(x);}"

        def reply(request):
            action = request["action"]
            if action == "interface":
                draft = helper.replace("13u", "15u").replace("17u", "19u")
                return dict(source=header + draft + ";\n".join(sig.values()) + ";")
            if action == "definitions":
                return dict(definitions=[dict(symbol=r["name"], source=bodies[r["name"]])
                                         for r in request["functions"]])
            if action == "repair-cluster":
                if variation == "combined":
                    return dict(edits=[dict(id=d["id"], source=edit if d["kind"] == "body"
                                            else "adjust(external(17u))") for d in request["editableDefinitions"]])
                definition, = request["editableDefinitions"]
                identity = definition["id"] if bad != "version" else "obsolete"
                source = edit + ("; int escaped;" if bad == "scope" else "")
                return dict(edits=[dict(id=identity, source=source)])
            if action == "repair-functions":
                return dict(source=bodies[request["functions"][0]["name"]], hypothesis="unchanged", alternatives=[])
            raise ValueError(action)
        self.serve(reply)
        return self.execute(passed=not bad)

    def coupled_job(self):
        """An unused import first becomes a direct callee in the proposed implementation."""
        signatures = {n: 'extern "C" unsigned ' + n + '(unsigned x)' for n in ("alpha", "beta", "stable")}
        bodies = {name: signatures[name] + f" {{return adjust(x) ^ {bias}u;}}"
                  for name, bias in (("alpha", 11), ("beta", 29))}
        bodies["stable"] = signatures["stable"] + " {return other(x) + 3u;}"
        imports = 'extern "C" unsigned (*other)(unsigned);\nextern "C" unsigned calc(unsigned);\n'
        helper = 'static inline unsigned adjust(unsigned x) {return calc(x)+13u;}\n'
        self.compile(imports + helper + "\n".join(bodies.values()), cflags=["-fno-plt"])
        self.pin()
        def reply(request):
            if request["action"] == "interface":
                return dict(source=imports + helper.replace("calc", "other") + ";\n".join(signatures.values()) + ";")
            if request["action"] == "definitions":
                return dict(definitions=[dict(symbol=f["name"], source=bodies[f["name"]]) for f in request["functions"]])
            self.assertEqual(request["action"], "repair-cluster")
            return dict(edits=[dict(id=f["id"], source="{return calc(x)+13u;}") for f in request["editableDefinitions"]])
        self.serve(reply)
        return self.execute()

    def cross_job(self):
        import subprocess
        helper = "namespace util { inline int bump(unsigned *p){*p+=41u;return *p ^ 19u;} }"
        (self.root / "common.h").write_text(helper + "\n")
        signatures, bodies = {}, {}
        for name, delta in (("low", 5), ("high", 9)):
            signatures[name] = f'extern "C" int {name}(unsigned *x)'
            bodies[name] = signatures[name] + f"{{return util::bump(x)*{delta};}}"
            (self.root / (name + ".cpp")).write_text('#include "common.h"\n' + bodies[name] + "\n")
            subprocess.run([toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-O2",
                            "-g", "-gdwarf-5", "-fstandalone-debug", "-fdebug-compilation-dir=.",
                            "-c", name + ".cpp"],
                           cwd=self.root, check=True)
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "--hash-style=sysv", "low.o", "high.o",
                        "-o", self.path], cwd=self.root, check=True)
        self.pin()

        def reply(request):
            if request["action"] == "repair-cluster":
                edit, = request["editableDefinitions"]
                return dict(edits=[dict(id=edit["id"], source="{*p+=41u;return *p ^ 19u;}")])
            row, = request["functions"]
            name = row["name"]
            if request["phase"] == "interface":
                return dict(source="namespace util { inline int bump(unsigned *); }\n" + signatures[name] + ";")
            if request["action"] == "shared-inline":
                return dict(definitions=[dict(symbol=name, source=helper.replace("41u", "43u"))])
            if request["action"] == "definitions":
                return dict(definitions=[dict(symbol=name, source=bodies[name])])
            return dict(source=bodies[name], hypothesis="unchanged", alternatives=[])

        self.serve(reply)
        return self.execute()
