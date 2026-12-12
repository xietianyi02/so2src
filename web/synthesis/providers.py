"""Transport sessions for structured generation. Model inputs never enter the activity logs."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic
from urllib.parse import urlsplit

import run_metrics


class ModelUnavailable(RuntimeError):
    def __init__(self, message, requests=None):
        super().__init__(message)
        self.requests = requests or []


def cli_error(stdout):
    # A timed-out process can have produced useful JSON events before it hung.
    # Never persist the full stream, which can also include generated code.
    for line in reversed((stdout or "").splitlines()):
        try:
            event = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            continue
        if not isinstance(event, dict):
            continue
        if event.get("type") == "turn.failed":
            event = event.get("error") or {}
        elif event.get("type") != "error":
            continue
        if isinstance(event, dict) and event.get("message"):
            return event["message"]
    return ""


def _start(provider, model, request, step, retry, payload, timeout, attempts, log_path):
    phase = request.get("phase", "source")
    entry = dict(
        started=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        provider=provider,
        model=model,
        phase=phase,
        lookupRound=step + 1,
        attempt=retry + 1,
        file=request.get("translationUnit", {}).get("file", request.get("file")),
        addresses=[u["address"] for u in request.get("functions", []) if "address" in u],
        inputBytes=len(payload.encode()),
        timeoutSeconds=timeout,
    )
    graph = {}
    if request.get("graphVersion"):
        graph = dict(inputVersion=request["inputVersion"], budget=request.get("budget"),
                     action=request.get("action", phase), anchors=[
                         dict(key=a["key"], proofSha256=a["proofSha256"]) for a in request.get("provenIdiomAnchors", ())])
        graph["anchors"].extend(dict(proofSha256=proof, via="atlas") for proof in request.get("pagedAnchors", ()))
        entry.update(graph)
    entry["requestId"] = run_metrics.request_id(
        log_path, provider=provider, model=model, phase=phase, file=entry["file"],
        lookupRound=step + 1, attempt=retry + 1, timeoutSeconds=timeout,
        functions=len(entry["addresses"]), **graph,
    )
    if graph and log_path:
        work = log_path.parent
        run_metrics.schedule(work, "request", phase=phase, requestId=entry["requestId"],
                             revision=request["graphRevision"], lookupRound=step+1, attempt=retry+1,
                             inputBytes=entry["inputBytes"], file=entry["file"], addresses=entry["addresses"], **graph)
        if graph["anchors"]:
            run_metrics.schedule(work, "anchors-used", requestId=entry["requestId"], **graph)
    attempts.append(entry)
    return entry


def _finish(entry, started, log_path):
    entry["elapsedSeconds"] = round(monotonic() - started, 3)
    if log_path:
        try:
            run_metrics.append(log_path, entry)
        except OSError:
            logging.exception("无法写入模型调用记录 %s", log_path)


def invoke(command, opts, payload, request, step, attempts, timeout, retries, log_path):
    """Retry only a timed-out exec, retaining all preceding Atlas replies."""
    phase = request.get("phase", "source")
    model = command[command.index("--model") + 1]
    answer = Path(command[command.index("--output-last-message") + 1])
    for retry in range(retries + 1):
        answer.unlink(missing_ok=True)
        entry = _start("codex", model, request, step, retry, payload, timeout, attempts, log_path)
        started = monotonic()
        try:
            run = subprocess.run(command, input=payload, timeout=timeout, **opts)
            entry["exitCode"] = run.returncode
            entry["usage"] = run_metrics.usage(run.stdout)
            if run.returncode or not answer.is_file():
                error = cli_error(run.stdout) or next(
                    (s for s in reversed(run.stderr.splitlines()) if s.strip()), "缺少模型响应"
                )
                entry["error"] = error
                raise ModelUnavailable(f"Codex {model} 调用失败 · {error}")
            return run
        except subprocess.TimeoutExpired as exc:
            entry["error"] = "TimeoutExpired"
            entry["usage"] = run_metrics.usage(exc.stdout)
            detail = cli_error(exc.stdout)
            if detail:
                entry["cliError"] = detail
            if retry == retries:
                raise ModelUnavailable(
                    f"Codex {model} · {phase} 第 {step + 1} 次取证请求超时（TimeoutExpired）"
                    f" · 单次上限 {timeout} 秒 · 已尝试 {retry + 1} 次 · 输入 {entry['inputBytes']} 字节"
                    + (f" · {detail}" if detail else "")
                ) from None
        except OSError as exc:
            entry["error"] = str(exc)
            raise
        finally:
            _finish(entry, started, log_path)


@contextmanager
def codex_session(cli, model, instructions, effort):
    # Keep the login location and network settings, excluding API keys and provider overrides.
    keys = (
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "TMPDIR",
        "LANG",
        "CODEX_HOME",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "https_proxy",
        "http_proxy",
        "all_proxy",
        "no_proxy",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    )
    env = {k: os.environ[k] for k in keys if k in os.environ}
    try:
        with TemporaryDirectory(prefix="so2src-codex-") as tmp:
            opts = dict(cwd=tmp, env=env, text=True, capture_output=True, errors="replace")
            login = subprocess.run([cli, "login", "status"], timeout=15, **opts)
            if login.returncode or "logged in using chatgpt" not in (login.stdout + login.stderr).lower():
                raise ModelUnavailable("Codex 需要 ChatGPT 登录。请运行 codex login 并选择 ChatGPT。")
            version = subprocess.run([cli, "--version"], timeout=15, check=True, **opts).stdout.strip()
            schema = Path(tmp, "schema.json")
            answer = Path(tmp, "answer.json")
            command = [
                cli,
                "--no-daemon",
                "-a",
                "never",
                "exec",
                "--ignore-user-config",
                "-c",
                f'model_reasoning_effort="{effort}"',
                "-c",
                'model_provider="openai"',
                "-c",
                'forced_login_method="chatgpt"',
                "-c",
                'web_search="disabled"',
                "--ephemeral",
                "--skip-git-repo-check",
                "--sandbox",
                "read-only",
                "--disable",
                "apps",
                "--disable",
                "plugins",
                "--disable",
                "shell_tool",
                "--disable",
                "unified_exec",
                "--disable",
                "multi_agent",
                "--model",
                model,
                "--output-schema",
                str(schema),
                "--output-last-message",
                str(answer),
                "--json",
                instructions,
            ]

            def send(spec, payload, request, step, attempts, timeout, retries, log_path):
                schema.write_text(json.dumps(spec))
                invoke(command, opts, payload, request, step, attempts, timeout, retries, log_path)
                return json.loads(answer.read_text())

            yield (
                send,
                dict(
                    provider="OpenAI Codex", model=model, reasoningEffort=effort, auth="ChatGPT", cli=version
                ),
            )
    except subprocess.TimeoutExpired as exc:
        raise ModelUnavailable(f"Codex {model} 登录或版本检查超时 · 上限 {exc.timeout} 秒") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise ModelUnavailable(f"Codex {model} 无法完成调用 · {type(exc).__name__}: {exc}") from None


def http_config():
    base = os.environ.get("SO2SRC_MODEL_BASE_URL", "").rstrip("/")
    model = os.environ.get("SO2SRC_MODEL_NAME", "").strip()
    try:
        url = urlsplit(base)
        _ = url.port
    except ValueError:
        raise ModelUnavailable("SO2SRC_MODEL_BASE_URL 格式不正确") from None
    loopback = url.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        any(c.isspace() or c == chr(92) for c in base)
        or not url.hostname
        or url.username is not None
        or url.query
        or url.fragment
        or not (url.scheme == "https" or (loopback and url.scheme == "http"))
    ):
        raise ModelUnavailable("SO2SRC_MODEL_BASE_URL 需要 HTTPS 或本机 HTTP 地址，不能包含密钥")
    if not model:
        raise ModelUnavailable("请设置 SO2SRC_MODEL_NAME")
    return base, model


@contextmanager
def http_session(base, model, instructions, effort):
    """Explicit endpoint only. No credentials from the desktop login, redirects or silent fallback."""
    import httpx

    token = os.environ.get("SO2SRC_MODEL_API_KEY")
    headers = {"Authorization": "Bearer " + token} if token else {}
    with httpx.Client(headers=headers, follow_redirects=False, trust_env=False) as client:

        def send(spec, payload, request, step, attempts, timeout, retries, log_path):
            body = dict(
                model=model,
                messages=[dict(role="system", content=instructions), dict(role="user", content=payload)],
                response_format=dict(
                    type="json_schema", json_schema=dict(name="restoration", strict=True, schema=spec)
                ),
            )
            for retry in range(retries + 1):
                entry = _start("http", model, request, step, retry, payload, timeout, attempts, log_path)
                started = monotonic()
                try:
                    response = client.post(base + "/chat/completions", json=body, timeout=timeout)
                    entry["httpStatus"] = response.status_code
                    if not response.is_success:
                        entry["error"] = f"HTTP {response.status_code}"
                        raise ModelUnavailable("模型服务返回 " + entry["error"])
                    result = response.json()
                    usage = result.get("usage")
                    if isinstance(usage, dict):
                        details = usage.get("prompt_tokens_details") or {}
                        entry["usage"] = run_metrics.token_counts(
                            usage.get("prompt_tokens"),
                            usage.get("completion_tokens"),
                            details.get("cached_tokens", 0) if isinstance(details, dict) else 0,
                        )
                    return json.loads(result["choices"][0]["message"]["content"])
                except httpx.TimeoutException:
                    entry["error"] = "TimeoutExpired"
                    if retry == retries:
                        raise ModelUnavailable(f"HTTP 模型请求超时，已尝试 {retry + 1} 次") from None
                except (
                    httpx.HTTPError,
                    httpx.InvalidURL,
                    ValueError,
                    KeyError,
                    IndexError,
                    TypeError,
                    AttributeError,
                ) as exc:
                    entry["error"] = type(exc).__name__
                    raise ModelUnavailable("模型连接或响应格式异常 · " + entry["error"]) from None
                finally:
                    _finish(entry, started, log_path)

        yield send, dict(provider="OpenAI-compatible HTTP", model=model, auth="Bearer" if token else "无密钥")
