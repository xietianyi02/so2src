"""Workbench credentials, local Codex and the Responses wire protocol, with no external requests."""
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Thread
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import model_agent
import run_metrics
import stage_runtime
from synthesis import model_settings as settings
from synthesis.providers import ModelUnavailable
import test_m5_completion as m5
from workbench import Handler, Runner, Workspace


class MemoryKeys:
    def __init__(self):
        self.keys = {}

    def set_password(self, service, name, password):
        self.keys[service, name] = password

    def get_password(self, service, name):
        return self.keys.get((service, name))

    def delete_password(self, service, name):
        del self.keys[service, name]


def response(value, *, status="completed", cached=3, refusal=False):
    part = dict(type="refusal", refusal="private") if refusal else dict(type="output_text", text=json.dumps(value))
    message = dict(type="message", role="assistant", status="completed", content=[part])
    usage = dict(input_tokens=19, input_tokens_details=dict(cached_tokens=cached), output_tokens=7,
                 output_tokens_details=dict(reasoning_tokens=4), total_tokens=26)
    return httpx.Response(200, json=dict(status=status, output=[dict(type="reasoning"), message], usage=usage))


class Models(m5.Offline):
    def setUp(self):
        super().setUp()
        for name in ("SO2SRC_MODEL_PROVIDER", "SO2SRC_MODEL_BASE_URL", "SO2SRC_MODEL_NAME", "SO2SRC_CODEX_MODEL"):
            os.environ.pop(name, None)
        os.environ.update(SO2SRC_SOURCE_MODE="", SO2SRC_SCHEDULER="legacy", SO2SRC_CODEX_RETRIES="1",
                          OPENAI_API_KEY="ambient-openai", SO2SRC_MODEL_API_KEY="ambient-gateway")
        self.vault = MemoryKeys()
        self.enterContext(patch.object(settings, "_keyring", return_value=self.vault))
        self.store = settings.WorkbenchModels(self.root)
        self.enterContext(patch.object(settings, "workbench", self.store))
        self.sent, self.replies = [], []
        self.log = self.root / "model-calls.jsonl"
        run_metrics.begin(self.root)

        def exchange(request):
            self.sent.append(request)
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        client = self.client = httpx.Client
        self.enterContext(patch("httpx.Client",
            side_effect=lambda **kw: client(transport=httpx.MockTransport(exchange), **kw)))

    def update(self, provider="openai", *, model="gpt-sample", action="save", busy=False, **options):
        return self.store.change(dict(provider=provider, model=model, action=action,
                                      revision=self.store.revision, **options), lambda: busy)

    def test_switch_restart_and_delete_are_scoped_to_service(self):
        self.assertEqual(model_agent.provider(), "codex")
        self.update(apiKey="private-key", effort="medium")
        self.update("http", model="local/model:1", baseUrl="http://localhost:9000/v1/", apiKey="private-gateway")
        self.update("codex")
        self.assertEqual(len(self.vault.keys), 2)
        for secret in ("private-key", "private-gateway"):
            self.assertNotIn(secret, self.store.path.read_text())
            self.assertNotIn(secret, json.dumps(self.store.public()))
        self.store = settings.workbench = settings.WorkbenchModels(self.root)
        self.assertEqual(model_agent.provider(), "codex")
        self.assertTrue(self.store.public()["profiles"]["http"]["hasKey"])
        self.update(useSaved=True, effort="low")
        self.assertEqual(settings.api_key(settings.current()), "private-key")
        self.assertEqual(model_agent.reasoning_effort(), "low")
        self.update("http", action="forget")
        self.assertEqual(list(self.vault.keys.values()), ["private-key"])
        self.assertEqual(model_agent.provider(), "openai")
        self.assertFalse(settings.WorkbenchModels(self.root).public()["profiles"]["http"]["hasKey"])
        self.assertFalse(self.sent)

    def test_no_cross_origin_key_reuse_or_implicit_environment_key(self):
        self.update("http", baseUrl="https://one.invalid/v1", apiKey="private-gateway")
        for base in ("https://two.invalid/v1", "https://one.invalid/v2"):
            with self.assertRaises(ModelUnavailable):
                self.update("http", action="test", baseUrl=base, useSaved=True)
        with self.assertRaises(ModelUnavailable):
            self.update(baseUrl="https://two.invalid/v1", apiKey="private")
        with self.assertRaises(ModelUnavailable):
            self.update()
        with self.assertRaises(ModelUnavailable):
            self.update("http", baseUrl="https://some:secret@test.invalid/v1")
        data = json.loads(self.store.path.read_text())
        data["profiles"]["http"]["base"] = "https://two.invalid/v1"
        self.store.path.write_text(json.dumps(data))
        settings.workbench = settings.WorkbenchModels(self.root)
        with self.assertRaisesRegex(ModelUnavailable, "钥匙串"):
            model_agent.generate({})
        self.assertFalse(self.sent)

    def test_probe_is_bounded_and_does_not_activate_or_persist(self):
        self.replies.append(response(dict(status="ok")))
        result = self.update(action="test", apiKey="private-key")
        self.assertEqual(result["usage"]["cachedInputTokens"], 3)
        request, = self.sent
        self.assertEqual(str(request.url), "https://api.openai.com/v1/responses")
        self.assertEqual(request.headers["Authorization"], "Bearer private-key")
        body = json.loads(request.content)
        self.assertEqual(body["max_output_tokens"], 512)
        self.assertNotIn("functions", body["input"])
        self.assertFalse(self.vault.keys or self.store.path.exists())
        self.assertEqual(model_agent.provider(), "codex")
        self.replies.append(httpx.ReadTimeout("private-key"))
        with self.assertRaisesRegex(ModelUnavailable, "1 次"):
            self.update(action="test", apiKey="private-key")
        self.assertEqual(len(self.sent), 2)

    def test_codex_probe_does_not_infer_or_inherit_keys(self):
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "Logged in using ChatGPT", "")) as run:
            self.update("codex", action="test")
        self.assertEqual([c.args[0][1:] for c in run.call_args_list], [["login", "status"], ["--version"]])
        for c in run.call_args_list:
            self.assertFalse(set(c.kwargs["env"]) & {"OPENAI_API_KEY", "SO2SRC_MODEL_API_KEY"})
        check = 'import os; print(any(n in os.environ for n in ("OPENAI_API_KEY","SO2SRC_MODEL_API_KEY")))'
        self.assertEqual(stage_runtime.execute([sys.executable, "-c", check], self.root)["stdout"].strip(), "False")

    def test_saved_codex_model_and_effort_reach_the_cli_without_keys(self):
        self.update(apiKey="private-key")
        self.update("codex", model="gpt-chosen", effort="low")

        def cli(command, **options):
            self.assertFalse(set(options["env"]) & {"OPENAI_API_KEY", "SO2SRC_MODEL_API_KEY"})
            if "exec" in command:
                self.assertEqual(command[command.index("--model") + 1], "gpt-chosen")
                self.assertIn('model_reasoning_effort="low"', command)
                Path(command[command.index("--output-last-message") + 1]).write_text('{"source":"ok","queries":[]}')
            return subprocess.CompletedProcess(command, 0, "Logged in using ChatGPT", "")

        with patch("subprocess.run", side_effect=cli):
            answer, metadata = model_agent.generate({})
        self.assertEqual((answer, metadata["reasoningEffort"]), ("ok", "low"))
        self.assertFalse(self.sent)

    def test_locked_keychain_cannot_replace_active_provider_or_expose_the_secret(self):
        self.update("codex")
        before = self.store.path.read_bytes()
        with patch.object(self.vault, "set_password", side_effect=ValueError("private-key")):
            with self.assertRaisesRegex(ModelUnavailable, "钥匙串") as error:
                self.update(apiKey="private-key")
        self.assertNotIn("private-key", str(error.exception))
        self.assertEqual(before, self.store.path.read_bytes())
        self.assertEqual(model_agent.provider(), "codex")
        self.assertFalse(self.sent)

    def test_explicit_environment_direct_and_generic_keys_are_separate(self):
        os.environ.update(SO2SRC_MODEL_PROVIDER="openai", SO2SRC_MODEL_NAME="gpt-test",
                          SO2SRC_MODEL_BASE_URL="https://gateway.invalid/v1", OPENAI_BASE_URL="https://wrong.invalid")
        self.replies.append(response(dict(source="x", queries=[])))
        model_agent.generate({})
        self.assertEqual(self.sent[0].url.host, "api.openai.com")
        self.assertEqual(self.sent[0].headers["Authorization"], "Bearer ambient-openai")
        del os.environ["OPENAI_API_KEY"]
        with self.assertRaises(ModelUnavailable):
            model_agent.generate({})
        self.assertEqual(len(self.sent), 1)

    def test_responses_atlas_retry_and_usage(self):
        self.update(apiKey="private-key", effort="medium")
        query = dict(table="t", offset=1, limit=1)
        body = "int f(void){return 9;}"
        self.replies.extend([response(dict(queries=[query], definitions=[])), httpx.ReadTimeout("private-key"),
                             response(dict(definitions=[dict(symbol="f", source=body)], queries=[]))])
        result, meta = model_agent.generate(dict(phase="definitions"), lambda *a: "evidence", log_path=self.log)
        self.assertEqual(result[0]["source"], body)
        self.assertEqual(meta["reasoningEffort"], "medium")
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(self.sent[1].content, self.sent[2].content)
        packet = json.loads(self.sent[2].content)
        self.assertEqual(json.loads(packet["input"])["atlasResults"][0]["result"], "evidence")
        self.assertFalse(packet["store"])
        self.assertEqual(packet["reasoning"], {"effort": "medium"})
        self.assertTrue(packet["text"]["format"]["strict"])
        self.assertNotIn("max_output_tokens", packet)
        rows = list(run_metrics._rows(self.log))
        self.assertEqual([r["lookupRound"] for r in rows], [1, 2, 2])
        self.assertEqual(len({r["requestId"] for r in rows}), 3)
        self.assertTrue(all(r["provider"] == "openai" for r in rows))
        self.assertEqual(rows[0]["usage"], dict(inputTokens=19, outputTokens=7, cachedInputTokens=3))
        self.assertIsNone(run_metrics.snapshot(self.root)["totalTokens"])
        for text in ("private-key", "evidence", body):
            self.assertNotIn(text, self.log.read_text())

    def test_refusal_incomplete_bad_schema_and_missing_usage(self):
        self.update(apiKey="private-key")
        value = dict(source="x", queries=[])
        for res in (response(value, refusal=True), response(value, status="incomplete"),
                    response(dict(source=4, queries=[]))):
            self.replies.append(res)
            with self.assertRaises(ModelUnavailable) as error:
                model_agent.generate({}, log_path=self.log)
            self.assertEqual(error.exception.requests[0]["usage"]["outputTokens"], 7)
        self.assertEqual(run_metrics.snapshot(self.root)["totalTokens"], 78)
        self.replies.append(response(value, cached=None))
        model_agent.generate({}, log_path=self.log)
        self.assertIsNone(run_metrics.snapshot(self.root)["totalTokens"])

    def test_api_errors_are_redacted_and_never_redirect_or_fall_back(self):
        self.update(apiKey="private-key")
        for code in (301, 401, 403, 429, 500):
            res = httpx.Response(code, headers={"location":"https://wrong.invalid/"},
                                 json={"error":{"message":"private-key", "code":"credit_balance_exhausted"}})
            self.replies.append(res)
            with patch.object(model_agent, "codex_session", side_effect=AssertionError):
                with self.assertRaisesRegex(ModelUnavailable, str(code)) as err:
                    model_agent.generate({}, log_path=self.log)
            self.assertNotIn("private-key", str(err.exception))
        self.assertNotIn("private-key", self.log.read_text())
        self.assertEqual(len(self.sent), 5)

    def test_busy_offline_and_stale_tabs_do_not_change_settings(self):
        old = self.store.revision
        with self.assertRaises(ModelUnavailable):
            self.update(apiKey="private", busy=True)
        with patch.dict(os.environ, SO2SRC_SOURCE_MODE="evidence"):
            with self.assertRaises(ModelUnavailable):
                self.update(apiKey="private", action="test")
        self.update("codex")
        with self.assertRaises(ModelUnavailable):
            self.store.change(dict(provider="openai", action="save", revision=old), lambda: False)
        self.assertEqual(model_agent.provider(), "codex")
        self.assertFalse(self.sent or self.vault.keys)

    def test_local_endpoint_requires_origin_and_never_returns_a_secret(self):
        class Quiet(Handler):
            def log_message(self, *args):
                pass

        server = self.enterContext(ThreadingHTTPServer(("127.0.0.1", 0), Quiet))
        server.models = self.store
        lib = self.root / "lib"
        lib.mkdir()
        server.workspace = Workspace(lib, self.root / "data")
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        base = f"http://127.0.0.1:{server.server_port}"
        url = base + "/api/model"
        fields = dict(action="save", provider="openai", apiKey="private-key", model="gpt-fixture",
                      revision=self.store.revision)
        # The loopback server is real. Only the upstream Responses traffic uses the mock transport.
        with self.client(trust_env=False) as client:
            self.assertEqual(client.post(url, json=fields).status_code, 403)
            self.assertEqual(client.post(url, headers={"Origin":"https://other.invalid"}, json=fields).status_code, 403)
            self.assertEqual(client.post(url, headers={"Origin":base}, content=b"private-key").status_code, 400)
            valid = client.post(url, headers={"Origin":base}, json=fields)
            self.assertEqual(valid.status_code, 200)
            self.assertTrue(valid.json()["settings"]["profiles"]["openai"]["hasKey"])
            for res in (valid, client.get(url)):
                self.assertNotIn("private-key", res.text)
                self.assertEqual(res.headers["Cache-Control"], "no-store")

    def test_real_elf_to_responses_to_independent_verification(self):
        self.update(apiKey="private-key")
        source = "int addition(int a, int b){return a+b;}"
        path = self.tiny(source)
        ws = Workspace(path.parent, self.root / "workspace")
        runner = Runner(ws)
        self.addCleanup(runner.lock.close)
        ws.create_batch(dict(name="tiny", start=True, libs=list(ws.library.paths)))
        self.replies.append(response(dict(source=source, queries=[])))
        with patch("forensics.stages.KUNA", self.root / "missing-kuna"):
            runner.work(until_empty=True)
        job, = ws.store.summaries()
        self.assertEqual(job["state"], "passed", job["reason"])
        work = runner.root / job["id"]
        self.assertTrue(json.loads((work / "clean/independent.json").read_text())["exact"])
        self.assertEqual(len(self.sent), 1)
        metrics = run_metrics.read(work)
        self.assertEqual((metrics["modelCalls"], metrics["totalTokens"], metrics["W"]), (1, 26, 44))
        self.assertNotIn("private-key", (work/"model-calls.jsonl").read_text())
