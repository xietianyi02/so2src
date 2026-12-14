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
from synthesis import model_budget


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


def _start(provider, model, request, step, retry, payload, timeout, attempts, log_path, *, envelope=None):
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
    reserved = None
    if model_budget.enabled(log_path):
        joint = provider == "codex"
        reserved = model_budget.reserve(
            log_path.parent, input_bound=envelope, joint=joint,
            output_bound=model_budget.CLI_OUTPUT if joint else model_budget.HTTP_OUTPUT,
            window=model_budget.cli_ceiling(model) if joint else None,
        )
    entry["requestId"] = run_metrics.request_id(
        log_path, reserved_id=reserved, provider=provider, model=model, phase=phase, file=entry["file"],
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
            if model_budget.enabled(log_path):
                raise model_budget.Stop("missing-receipt") from None
        if model_budget.enabled(log_path):
            model_budget.settle(log_path.parent, entry)


def invoke(command, opts, payload, request, step, attempts, timeout, retries, log_path):
    """Retry only a timed-out exec, retaining all preceding Atlas replies."""
    phase = request.get("phase", "source")
    model = command[command.index("--model") + 1]
    answer = Path(command[command.index("--output-last-message") + 1])
    for retry in range(retries + 1):
        answer.unlink(missing_ok=True)
        # CLI usage includes provider framing and may bill additional
        # context within a turn. Reserve room for a second presentation
        # of the context up front. Keep both the job ceiling and the
        # post-call usage checks unchanged.
        envelope = 2 * (model_budget.http_envelope(payload) + 16_384
                        + sum(len(os.fsencode(arg)) for arg in command))
        if "--output-schema" in command:
            envelope += Path(command[command.index("--output-schema") + 1]).stat().st_size
        entry = _start("codex", model, request, step, retry, payload, timeout, attempts, log_path,
                       envelope=envelope)
        started = monotonic()
        try:
            run = subprocess.run(command, input=payload, timeout=timeout, **opts)
            entry["exitCode"] = run.returncode
            entry["usage"] = run_metrics.usage(run.stdout, single_turn=model_budget.enabled(log_path))
            if run.returncode or not answer.is_file():
                error = cli_error(run.stdout) or next(
                    (s for s in reversed(run.stderr.splitlines()) if s.strip()), "缺少模型响应"
                )
                entry["error"] = error
                raise ModelUnavailable(f"Codex {model} 调用失败 · {error}")
            return run
        except subprocess.TimeoutExpired as exc:
            entry["error"] = "TimeoutExpired"
            entry["usage"] = run_metrics.usage(exc.stdout, single_turn=model_budget.enabled(log_path))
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


OPENAI_BASE = "https://api.openai.com/v1"


def http_config(base, model):
    base = base.rstrip("/")
    try:
        url = urlsplit(base)
        _ = url.port
    except ValueError:
        raise ModelUnavailable("SO2SRC_MODEL_BASE_URL 格式不正确") from None
    loopback = url.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        any(c.isspace() or not c.isprintable() or c in "\\?#" for c in base)
        or not url.hostname
        or url.username is not None
        or "sk-" in url.path
        or not (url.scheme == "https" or (loopback and url.scheme == "http"))
    ):
        raise ModelUnavailable("SO2SRC_MODEL_BASE_URL 需要 HTTPS 或本机 HTTP 地址，不能包含密钥")
    if not model:
        raise ModelUnavailable("请设置 SO2SRC_MODEL_NAME")
    return base, model


def _api_failure(response):
    """Only return known diagnostics. Remote errors can echo credentials or prompts."""
    status = response.status_code
    try:
        error = response.json()["error"]
        code = error.get("code") or error.get("type")
    except (ValueError, KeyError, AttributeError, TypeError):
        code = None
    if code in ("credit_balance_exhausted", "insufficient_quota"):
        detail = "请检查项目所属组织的余额和用量限额"
    elif code == "model_not_found":
        detail = "模型不存在或当前项目没有使用权限"
    else:
        detail = {
            400: "请检查模型、推理强度和结构化输出支持",
            401: "密钥无效或已过期",
            403: "请检查项目权限和模型访问权限",
            404: "请检查接口地址和模型名称",
            429: "请求受限，请检查速率限制和可用额度",
        }.get(status, "服务拒绝请求或暂不可用")
    return f"HTTP {status} · {detail}"


def _read_response(result, entry, official):
    usage = result.get("usage")
    if isinstance(usage, dict):
        if official:
            details = usage.get("input_tokens_details") or {}
            entry["usage"] = run_metrics.token_counts(
                usage.get("input_tokens"), usage.get("output_tokens"),
                details.get("cached_tokens") if isinstance(details, dict) else None,
            )
        else:
            details = usage.get("prompt_tokens_details") or {}
            entry["usage"] = run_metrics.token_counts(
                usage.get("prompt_tokens"), usage.get("completion_tokens"),
                details.get("cached_tokens", 0) if isinstance(details, dict) else 0,
            )
        counts = entry["usage"]
        if counts and "total_tokens" in usage and (
                type(usage["total_tokens"]) is not int or
                usage["total_tokens"] != counts["inputTokens"] + counts["outputTokens"]):
            entry["usage"] = None
    if not official:
        return json.loads(result["choices"][0]["message"]["content"])

    if result.get("status") != "completed" or result.get("error"):
        raise ModelUnavailable("OpenAI 未完成响应，请检查模型或输出上限")
    texts = []
    for item in result["output"]:
        if item["type"] == "reasoning":
            continue
        if item["type"] != "message" or item.get("role") != "assistant" or item.get("status") != "completed":
            raise ModelUnavailable("OpenAI 返回意外的消息类型或未完成的消息")
        for part in item["content"]:
            if part["type"] == "refusal":
                raise ModelUnavailable("OpenAI 拒绝了本次请求")
            if part["type"] != "output_text":
                raise ModelUnavailable("OpenAI 返回了非文本内容")
            texts.append(part["text"])
    if len(texts) != 1:
        raise ModelUnavailable("OpenAI 未返回唯一的结构化结果")
    return json.loads(texts[0])


@contextmanager
def http_session(base, model, instructions, effort, *, token, official=False, probe=False):
    """The official key can only be sent to OpenAI. No redirects or provider fallback."""
    import httpx

    if official and (base != OPENAI_BASE or not token):
        raise ModelUnavailable("OpenAI 直连需要项目 API Key，请在模型设置中填写或设置 OPENAI_API_KEY")
    if token and (not token.isascii() or not token.isprintable() or any(c.isspace() for c in token)):
        raise ModelUnavailable("API Key 格式无效，请检查空格或换行")
    provider = "openai" if official else "http"
    endpoint = base + ("/responses" if official else "/chat/completions")
    headers = {"Authorization": "Bearer " + token} if token else {}
    with httpx.Client(headers=headers, follow_redirects=False, trust_env=False) as client:

        def send(spec, payload, request, step, attempts, timeout, retries, log_path):
            schema = dict(name="restoration", strict=True, schema=spec)
            if official:
                body = dict(model=model, instructions=instructions, input=payload, store=False,
                            reasoning=dict(effort=effort), text=dict(format=dict(type="json_schema", **schema)))
                if probe:
                    body["max_output_tokens"] = 512
            else:
                body = dict(model=model, messages=[dict(role="system", content=instructions),
                                                   dict(role="user", content=payload)],
                            response_format=dict(type="json_schema", json_schema=schema))
                if probe:
                    body["max_tokens"] = 512
            if model_budget.enabled(log_path):
                body["max_output_tokens" if official else "max_tokens"] = model_budget.HTTP_OUTPUT
            for retry in range(retries + 1):
                entry = _start(provider, model, request, step, retry, payload, timeout, attempts, log_path,
                               envelope=model_budget.http_envelope(body))
                if official:
                    entry["reasoningEffort"] = effort
                started = monotonic()
                try:
                    response = client.post(endpoint, json=body, timeout=timeout)
                    entry["httpStatus"] = response.status_code
                    if not response.is_success:
                        raise ModelUnavailable(_api_failure(response))
                    return _read_response(response.json(), entry, official)
                except ModelUnavailable as exc:
                    entry["error"] = str(exc)
                    raise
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

        metadata = dict(provider="OpenAI Responses" if official else "OpenAI-compatible HTTP",
                        model=model, auth="Bearer" if token else "无密钥")
        if official:
            metadata["reasoningEffort"] = effort
        yield send, metadata
