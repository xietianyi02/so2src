"""M5 integration tests. HTTP responses are fixtures served exclusively on loopback."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from iced_x86 import Decoder

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB))
import block_diff
import elf_verify
from executor import Runner
from forensics import constraints, ir
import function_evidence
import independent_verify
import local_search
import model_agent
import model_context
import run_metrics
import target_paths
import toolchains
from toolchains import fingerprint
from workbench import Workspace


class Offline(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(
            patch.dict(
                os.environ,
                SO2SRC_TOOL_FIRST="1",
                SO2SRC_LOCAL_TRIALS="4",
                SO2SRC_TOOLCHAINS="",
                SO2SRC_TOOLCHAIN_DIR=str(self.root / "profiles"),
            )
        )

    def tiny(self, source, name="tiny.so"):
        work = self.root / "target"
        work.mkdir()
        (work / "candidate.c").write_text(source)
        runner = Runner.__new__(Runner)
        result = runner.build_files(work, name, "-O2")
        self.assertEqual(result[-1]["code"], 0, result)
        path = self.root / "inputs" / name
        path.parent.mkdir()
        shutil.copyfile(work / "candidate.so", path)
        return path


class Evidence(Offline):
    def test_dataflow_meets_clobbers_widths_and_slots(self):
        def facts(code):
            return constraints.analyze(bytes.fromhex(code), 0x1000)[0]

        (layout,) = facts("4889f84883c0048b4004c3")["layouts"]
        self.assertEqual((layout["argument"], layout["fields"][0]["offset"]), (0, 8))
        self.assertIn("gap_0[8]", layout["skeleton"])
        # rax can point to either argument at the merge, so the load cannot establish a field.
        self.assertFalse(facts("4889f885d274034889f08b4008c3")["layouts"])
        self.assertFalse(facts("e8000000008b4708c3")["layouts"])
        self.assertFalse(facts("89ff8b4708c3")["layouts"])
        (overlap,) = facts("8b07488b07c3")["layouts"]
        self.assertTrue(overlap["fields"][0]["ambiguous"])
        self.assertIn("bytes_0[8]", overlap["skeleton"])
        for code in ["488b07ff5008c3", "488b07488b4008ffd0c3"]:
            (slot,) = facts(code)["possibleVtableSlots"]
            self.assertEqual((slot["argument"], slot["pointerOffset"], slot["slot"]), (0, 0, 1))
        self.assertTrue(facts("90ff")["truncated"])

    def test_stripped_real_elf_and_pcode_cross_check(self):
        path = self.tiny("""struct S {int (**ops)(int); long field;};
            int call(struct S *p) {return p->ops[1](p->field);}
            long load(struct S *p) {return p->field;}
            int other(int x) {return x+7;}""")
        info = elf_verify.inspect(path)
        hints = {"call": "int call(void *p) {return 0;}", "load": "long load(void){return 0;}", "other": ""}
        entries = [dict(address=hex(u["address"]), code=hints[u["name"]]) for u in info["units"]]
        report = ir.collect(path, info, entries)
        self.assertFalse(report["notes"])
        evidence = {u["name"]: report["functions"][hex(u["address"])] for u in info["units"]}
        self.assertIn("missingKuna", evidence["other"]["triggers"])
        self.assertIn("signatureConflict", evidence["load"]["triggers"])
        call = evidence["call"]
        self.assertIn("indirectFlow", call["triggers"])
        self.assertTrue(call["withoutDebugTypes"])
        self.assertEqual(call["possibleVtableSlots"][0]["slot"], 1)
        self.assertGreater(call["independentIR"]["fieldChecks"], 0)
        for row in evidence.values():
            checks = row["independentIR"]
            self.assertTrue(checks["complete"])
            self.assertFalse(checks["indirectDifferences"])
            self.assertFalse(checks["unconfirmedWidths"])
        call["independentIR"]["pcode"] *= 25
        req, lookup = model_context.prepare(dict(functions=[dict(address="0x1", typeEvidence=call)]), None)
        summary = req["functions"][0]["typeEvidence"]
        self.assertIn("table", summary)
        self.assertIn("layouts", lookup(summary["table"], 0, 1)["text"])

    def test_scope_groups_only_share_proven_suffixes(self):
        raw = bytes.fromhex("e800000000e800000000e800000000c3")
        insns = {i.ip: i for i in Decoder(64, raw, ip=0x100)}
        calls = {0x100: "inner", 0x105: "outer", 0x10A: "_Unwind_Resume"}
        pads = {
            hex(start): dict(function_evidence._cleanup(start, insns, calls), callSiteIndices=indices)
            for start, indices in ((0x100, [0, 2]), (0x105, [1]))
        }
        tree = function_evidence.scope_tree(pads)
        self.assertEqual(tree["groups"][0]["callSiteIndices"], [0, 2])
        inner, outer = [g["cleanup"] for g in tree["groups"]]
        self.assertEqual(tree["nodes"][inner]["parent"], outer)
        self.assertEqual(tree["nodes"][outer]["target"], "outer")
        self.assertEqual(len(tree["nodes"]), 2)
        insns[0x100] = next(iter(Decoder(64, bytes.fromhex("7403"), ip=0x100)))
        branched = function_evidence._cleanup(0x100, insns, {0x105: "outer"})
        self.assertFalse(branched["linear"])
        self.assertFalse(branched["trace"])

    def test_scalar_rewrites_compile(self):
        row = dict(object=dict(alignment=dict(eligibleOperators=dict.fromkeys(block_diff.OPERATORS, True))))
        runner = Runner.__new__(Runner)
        for code, expected in (
            (b"if (x && x+1) {return 1;} else {return 0;}", [b"? 1 : 0)", b"return (x && x+1) ?"]),
            (b"if (x || x+1) {return 1;} else {return 0;}", [b"? 1 : (("]),
            (b"return x?1:0;", [b"if (x)"]),
            (b"int t=x+1; return t;", [b"return (int)(x+1)"]),
        ):
            source = b"int f(int x){" + code + b"}"
            variants = [v for _, v in local_search.candidates(source, "c", row)]
            for needle in expected:
                self.assertTrue(any(needle in v for v in variants), variants)
            for v in variants:
                (self.root / "candidate.c").write_bytes(v)
                logs = runner.build_files(self.root, "", "-O2", stage="object")
                self.assertEqual(logs[-1]["code"], 0, logs)

    def test_path_selection_and_locked_package(self):
        root = self.root / "sdk"
        (root / "usr/lib64").mkdir(parents=True)
        (root / "vast/lib").mkdir(parents=True)
        for name in ("SO2SRC_SYSROOT", "SO2SRC_LIBRARY_DIR"):
            os.environ.pop(name, None)
        with patch.object(target_paths, "WEB", self.root / "web"):
            self.assertEqual(target_paths.library_dir(), root / "vast/lib")
            os.environ["SO2SRC_LIBRARY_DIR"] = str(self.root)
            self.assertEqual(target_paths.library_dir(), self.root)
        facts = fingerprint.identify(
            dict(
                comments=["GCC: (GNU) 7.5.0"],
                producers=[],
                elfFingerprint=dict(sections=[".gnu.hash"], linker="gold"),
            )
        )
        wanted = dict(family="gcc", version="7.5.0", sections=[".gnu.hash"], linker="gold")
        self.assertTrue(fingerprint.matches(facts, wanted))
        self.assertFalse(fingerprint.matches(facts, dict(wanted, version="7.5.1")))
        p = self.root / "gcc7.json"
        profile = dict(fingerprint=wanted, kind="oci", image="gcc7")
        p.write_text(json.dumps(profile))
        with self.assertRaises(ValueError):
            list(fingerprint.packages(self.root))
        profile["imageId"] = "sha256:" + "f" * 64
        p.write_text(json.dumps(profile))
        self.assertEqual(list(fingerprint.packages(self.root)), [("gcc7", profile)])

    @unittest.skipUnless(shutil.which("x86_64-linux-gnu-gcc"), "requires Linux cross GCC")
    def test_discovered_gcc_driver_uses_checked_bfd(self):
        cc = shutil.which("x86_64-linux-gnu-gcc")
        version = toolchains.version([cc, "-dumpfullversion"])
        target = self.root / "sample.so"
        source = "int add(int x){return x+3;}"
        subprocess.run(
            [
                cc,
                "-x",
                "c",
                "-",
                "-O2",
                "-fPIC",
                "-shared",
                "-fuse-ld=bfd",
                "-Wl,--hash-style=gnu",
                "-Wl,-z,now",
                "-Wl,--build-id=sha1",
                "-o",
                target,
            ],
            text=True,
            input=source,
            check=True,
        )
        info = elf_verify.inspect(target)
        folder = self.root / "profiles"
        folder.mkdir()
        system = subprocess.check_output([cc, "-print-sysroot"], text=True).strip() or "/"
        os.environ["SO2SRC_SYSROOT"] = system
        package = dict(
            fingerprint=dict(family="gcc", version=version, sections=[".gnu.hash"]),
            kind="sysroot",
            cc=cc,
            gnuLinker="bfd",
            sysroot=system,
        )
        (folder / "installed.json").write_text(json.dumps(package))
        profile = toolchains.select(info)
        self.assertEqual(profile["name"], "installed")
        self.assertIn("-fuse-ld=bfd", profile["ldflags"])
        self.assertIn("-Wl,--hash-style=gnu", profile["ldflags"])
        self.assertIn("-Wl,now", profile["ldflags"])
        self.assertTrue(Path(profile["linkerBinary"]).is_file())
        (self.root / "candidate.c").write_text(source)
        logs = Runner.__new__(Runner).build_files(self.root, "", "-O2", profile=profile)
        self.assertEqual(logs[-1]["code"], 0, logs)
        self.assertTrue(elf_verify.compare(target, self.root / "candidate.so")["exact"])
        package.update(binutilsVersion="0.0.0")
        (folder / "installed.json").write_text(json.dumps(package))
        with self.assertRaisesRegex(ValueError, "链接器版本"):
            toolchains.select(info)

    @unittest.skipUnless(os.environ.get("SO2SRC_TEST_OCI_IMAGE"), "requires OCI cross GCC with gold")
    def test_automatic_oci_gold_and_pinned_digest(self):
        image = os.environ["SO2SRC_TEST_OCI_IMAGE"]
        ident = toolchains.version(["docker", "image", "inspect", "-f", "{{.Id}}", image])
        command = ["docker", "run", "--rm", "--network=none", "--pull=never", "-i", ident]
        cc = "x86_64-linux-gnu-gcc"
        source = b"int add(int x){return x+3;}"
        target = self.root / "sample.so"
        with target.open("wb") as output:
            subprocess.run(
                [
                    *command,
                    "sh",
                    "-ec",
                    cc + " -x c - -O2 -fPIC -shared -s -fuse-ld=gold -o /tmp/sample.so && cat /tmp/sample.so",
                ],
                input=source,
                stdout=output,
                check=True,
            )
        info = elf_verify.inspect(target)
        facts = fingerprint.identify(info)
        self.assertEqual(facts["linker"], "gold")
        folder = self.root / "profiles"
        folder.mkdir()
        package = dict(
            kind="oci",
            image=image,
            cc=cc,
            imageId=ident,
            fingerprint=dict(
                family="gcc", version=facts["version"], linker="gold", sections=[".note.gnu.gold-version"]
            ),
        )
        (folder / "legacy.json").write_text(json.dumps(package))
        profile = toolchains.select(info)
        self.assertEqual(profile["imageId"], ident)
        self.assertIn(facts["goldVersion"], profile["linkerVersion"])
        self.assertIn("-fuse-ld=gold", profile["ldflags"])
        (self.root / "candidate.c").write_bytes(source)
        logs = Runner.__new__(Runner).build_files(self.root, "", "-O2", profile=profile)
        self.assertEqual(logs[-1]["code"], 0, logs)
        self.assertTrue(elf_verify.compare(target, self.root / "candidate.so")["exact"])

        rebuilt = self.root / "candidate.so"
        audit = independent_verify.verify(target, rebuilt, self.root / "ledger")
        self.assertTrue(audit["exact"], audit)
        self.assertEqual(audit["undecoded"], 0)
        changed = bytearray(rebuilt.read_bytes())
        changed[9] ^= 1  # EI_PAD remains a compared byte even though it is not code.
        rebuilt.write_bytes(changed)
        self.assertFalse(elf_verify.compare(target, rebuilt)["exact"])
        self.assertFalse(independent_verify.verify(target, rebuilt, self.root / "changed")["exact"])


class Http(Offline):
    def setUp(self):
        super().setUp()
        self.sent, self.replies = [], []
        sent, replies = self.sent, self.replies

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["content-length"])))
                sent.append((self.path, self.headers.get("Authorization"), data))
                status, reply = replies.pop(0) if replies else (503, "no extra requests")
                answer = dict(
                    choices=[dict(message=dict(content=json.dumps(reply)))],
                    usage=dict(
                        prompt_tokens=30, completion_tokens=7, prompt_tokens_details=dict(cached_tokens=10)
                    ),
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(answer).encode())

        host = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        thread = Thread(target=host.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(host.shutdown)
        os.environ.update(
            SO2SRC_MODEL_PROVIDER="http",
            SO2SRC_MODEL_NAME="fixture",
            SO2SRC_MODEL_BASE_URL=f"http://127.0.0.1:{host.server_port}/v1",
            SO2SRC_MODEL_API_KEY="fixture-private-key",
            SO2SRC_SOURCE_MODE="",
        )
        self.log = self.root / "model-calls.jsonl"
        run_metrics.begin(self.root)

    def test_atlas_definitions_repair_and_accounting(self):
        query = dict(table="t", offset=0, limit=1)
        body = "int f(){return 17;}"
        self.replies.extend(
            [
                (200, dict(definitions=[], queries=[query])),
                (200, dict(definitions=[dict(symbol="f", source=body)], queries=[])),
                (200, dict(source=body, queries=[], hypothesis="test", alternatives=[])),
            ]
        )
        functions = [dict(address="0x4000")]
        data, meta = model_agent.generate(
            dict(phase="definitions", functions=functions), lambda *args: "evidence", log_path=self.log
        )
        self.assertEqual(data[0]["source"], body)
        self.assertEqual(meta["evidenceQueries"], [query])
        _, meta = model_agent.generate(dict(phase="repair", functions=functions), log_path=self.log)
        self.assertEqual(meta["hypothesis"], "test")
        for path, auth, data in self.sent:
            self.assertEqual(path, "/v1/chat/completions")
            self.assertEqual(auth, "Bearer fixture-private-key")
            self.assertTrue(data["response_format"]["json_schema"]["strict"])
        history = json.loads(self.sent[1][2]["messages"][1]["content"])["atlasResults"]
        self.assertEqual(history[0]["result"], "evidence")
        metrics = run_metrics.snapshot(self.root)
        self.assertEqual(
            (metrics["modelCalls"], metrics["totalTokens"], metrics["cachedInputTokens"]), (3, 111, 30)
        )
        for secret in ["fixture-private-key", body]:
            self.assertNotIn(secret, self.log.read_text())

    def test_invalid_response_schema_still_counts_usage(self):
        self.replies.append((200, dict(source=17, queries=[])))
        with self.assertRaisesRegex(model_agent.ModelUnavailable, "字段"):
            model_agent.generate({}, log_path=self.log)
        self.assertEqual(run_metrics.snapshot(self.root)["totalTokens"], 37)

    def test_http_error_has_no_provider_fallback(self):
        self.replies.append((429, "secret response"))
        with patch.object(model_agent, "codex_session", side_effect=AssertionError):
            with self.assertRaisesRegex(model_agent.ModelUnavailable, "429"):
                model_agent.generate({}, log_path=self.log)
        self.assertNotIn("secret response", self.log.read_text())
        self.assertIsNone(run_metrics.snapshot(self.root)["totalTokens"])
        os.environ["SO2SRC_MODEL_BASE_URL"] = "http://example.org/v1"
        with self.assertRaises(model_agent.ModelUnavailable):
            model_agent.generate({})
        self.assertEqual(len(self.sent), 1)

    def test_tiny_real_so_to_http_to_clean_verifier(self):
        source = "int addition(int a, int b){return a+b;}"
        path = self.tiny(source)
        ws = Workspace(path.parent, self.root / "workspace")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="tiny", start=True, libs=list(ws.library.paths)))
        self.replies.append((200, dict(source=source, queries=[])))
        with patch("forensics.stages.KUNA", self.root / "missing-kuna"):
            runner.work(until_empty=True)
        (job,) = ws.store.summaries()
        self.assertEqual(job["state"], "passed", job["reason"])
        work = runner.root / job["id"]
        audit = json.loads((work / "clean/independent.json").read_text())
        self.assertTrue(audit["exact"])
        self.assertEqual(len(self.sent), 1)
        payload = json.loads(self.sent[0][2]["messages"][1]["content"])
        self.assertIn("missingKuna", payload["functions"][0]["typeEvidence"]["triggers"])
        metrics = run_metrics.read(work)
        self.assertEqual((metrics["modelCalls"], metrics["totalTokens"]), (1, 37))
