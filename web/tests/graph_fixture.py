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
    compile = p1.Graph.compile
    serve = p1.Graph.serve
    execute = p1.Graph.execute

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
