"""Local workbench selection. CLI and harness processes only see their own environment."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import NamedTemporaryFile
from threading import RLock
from uuid import uuid4

from synthesis.providers import OPENAI_BASE, ModelUnavailable, codex_session, http_config, http_session

DEFAULT_MODEL = "gpt-6.2-sol"
PROVIDERS = ("codex", "openai", "http")
BUNDLED = Path("/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")
workbench = None


@dataclass(frozen=True)
class Profile:
    provider: str
    model: str
    base: str = ""
    effort: str = "high"
    # A random reference, never the credential.
    reference: str = ""

    def validate(self):
        if self.provider not in PROVIDERS:
            raise ModelUnavailable("SO2SRC_MODEL_PROVIDER 仅支持 codex、openai 或 http")
        if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:/-]{0,159}", self.model)
                or self.model.startswith("sk-") or self.provider == "codex" and not self.model.startswith("gpt-")):
            raise ModelUnavailable("请填写有效模型名，本机 Codex 需使用 gpt- 开头的模型")
        if self.effort not in ("low", "medium", "high", "xhigh"):
            raise ModelUnavailable("不支持的推理强度")
        if self.provider == "http":
            http_config(self.base, self.model)
        elif self.base or self.provider == "codex" and self.reference:
            raise ModelUnavailable("请勿覆盖内置服务的地址或登录方式")
        return self

    def address(self):
        if self.provider == "codex":
            return os.environ.get("SO2SRC_CODEX") or shutil.which("codex") or str(BUNDLED)
        return OPENAI_BASE if self.provider == "openai" else self.base


def environment(provider):
    if provider == "codex":
        return Profile(provider, os.environ.get("SO2SRC_CODEX_MODEL") or DEFAULT_MODEL)
    name = os.environ.get("SO2SRC_MODEL_NAME", "").strip()
    if provider == "openai":
        return Profile(provider, name or DEFAULT_MODEL)
    return Profile(provider, name, os.environ.get("SO2SRC_MODEL_BASE_URL", "").rstrip("/"))


def current():
    if workbench is not None and workbench.active:
        return workbench.profiles[workbench.active]
    return environment(os.environ.get("SO2SRC_MODEL_PROVIDER", "codex"))


def api_key(profile):
    if workbench is not None and workbench.active:
        return workbench.read_key(profile)
    return os.environ.get("OPENAI_API_KEY" if profile.provider == "openai" else "SO2SRC_MODEL_API_KEY", "")


def _keyring():
    # Never allow a plaintext backend or a third-party fallback selected by an environment override.
    if sys.platform == "darwin":
        from keyring.backends.macOS import Keyring
    elif sys.platform.startswith("linux"):
        from keyring.backends.SecretService import Keyring
    else:
        raise ModelUnavailable("该系统不支持工作台密钥存储")
    return Keyring()


def probe(profile, token):
    """One small, explicit API request. Codex checks only the local login and version."""
    if profile.provider == "codex":
        with codex_session(profile.address(), profile.model, "", profile.effort) as (_, metadata):
            return dict(message=f"已登录 ChatGPT · {metadata['cli']}。未发起推理，未检查所填模型的权限。")
    schema = dict(type="object", properties=dict(status=dict(type="string", enum=["ok"])),
                  required=["status"], additionalProperties=False)
    attempts = []
    with http_session(profile.address(), profile.model, "Return only the requested JSON.",
                      profile.effort, token=token, official=profile.provider == "openai", probe=True) as (send, _):
        answer = send(schema, 'Return {"status":"ok"}.', dict(phase="probe"), 0, attempts, 60, 0, None)
    if answer != {"status": "ok"}:
        raise ModelUnavailable("接口可达，但结构化结果未通过校验")
    return dict(message="模型已返回有效的结构化响应", usage=attempts[0].get("usage"))


class WorkbenchModels:
    """One selection per workbench. Only the worker process installs this store."""

    def __init__(self, directory):
        self.path = directory / "model-settings.json"
        self.lock = RLock()
        self.revision = uuid4().hex
        self.profiles = {key: Profile(key, DEFAULT_MODEL if key != "http" else "") for key in PROVIDERS}
        self.active = ""
        if self.path.exists():
            saved = json.loads(self.path.read_text())
            for key, entry in saved["profiles"].items():
                profile = Profile(**entry)
                if key != profile.provider or key not in PROVIDERS:
                    raise ValueError("无效的模型设置")
                if profile.model or profile.reference or profile.base:
                    profile.validate()
                self.profiles[key] = profile
            self.active = self.profiles[saved["active"]].validate().provider

    def _secret(self, profile, operation, *values):
        # Bind retrieval to the precise provider, workspace and origin, even if the file is edited.
        namespace = json.dumps([str(self.path.resolve()), profile.provider, profile.base])
        service = "so2src." + profile.provider + "." + sha256(namespace.encode()).hexdigest()[:24]
        try:
            return getattr(_keyring(), operation)(service, profile.reference, *values)
        except Exception:
            raise ModelUnavailable("无法访问系统钥匙串，请确认已解锁并安装 keyring") from None

    def read_key(self, profile):
        if not profile.reference:
            return ""
        value = self._secret(profile, "get_password")
        if not value:
            raise ModelUnavailable("系统钥匙串中找不到对应密钥，请重新填写")
        return value

    def public(self):
        with self.lock:
            offline = os.environ.get("SO2SRC_SOURCE_MODE") == "evidence"
            selected = self.active or os.environ.get("SO2SRC_MODEL_PROVIDER", "codex")
            profiles = dict(self.profiles)
            if not self.active and selected in profiles:
                try:
                    profiles[selected] = environment(selected).validate()
                except ModelUnavailable:
                    pass  # Never expose a rejected URL or model field to the page.
            return dict(active=selected, offline=offline, configured=bool(self.active), revision=self.revision,
                        profiles={k: dict(model=v.model, baseUrl=v.base, effort=v.effort, hasKey=bool(v.reference))
                                  for k, v in profiles.items()})

    def _save(self, profile, token, *, forget=False):
        old = self.profiles[profile.provider]
        if token:
            profile = replace(profile, reference=uuid4().hex)
            self._secret(profile, "set_password", token)
        profiles = {**self.profiles, profile.provider: profile}
        active = self.active if forget else profile.provider
        pending = None
        try:
            data = dict(active=active, profiles={k: asdict(v) for k, v in profiles.items()})
            with NamedTemporaryFile("w", dir=self.path.parent, delete=False) as f:
                pending = Path(f.name)
                json.dump(data, f)
            pending.replace(self.path)
        except Exception:
            if pending:
                pending.unlink(missing_ok=True)
            if token:
                self._secret(profile, "delete_password")
            raise
        self.profiles, self.active, self.revision = profiles, active, uuid4().hex
        if old.reference and old.reference != profile.reference:
            try:
                self._secret(old, "delete_password")
            except ModelUnavailable:
                raise ModelUnavailable("设置已更新，旧密钥未能从系统钥匙串删除，请手动清理") from None

    def change(self, fields, busy):
        if os.environ.get("SO2SRC_SOURCE_MODE") == "evidence":
            raise ModelUnavailable("本机证据模式已禁用在线模型")
        action, provider = fields.get("action"), fields.get("provider")
        if provider not in PROVIDERS or action not in ("test", "save", "forget"):
            raise ModelUnavailable("请选择模型服务和操作")
        with self.lock:
            if fields.get("revision") != self.revision:
                raise ModelUnavailable("设置已在其他页面更新，请刷新后重试")
            old = self.profiles[provider]
            if action != "test" and busy():
                raise ModelUnavailable("请等待队列和运行中的任务结束再修改模型设置")
            if action == "forget":
                if not old.reference:
                    raise ModelUnavailable("这个服务没有保存在工作台的密钥")
                if self.active == provider:
                    raise ModelUnavailable("请先切换到其他服务，再删除此密钥")
                self._save(replace(old, reference=""), "", forget=True)
                return dict(message="已删除本机保存的密钥")
            profile = Profile(provider, fields["model"].strip(), fields.get("baseUrl", "").strip().rstrip("/"),
                              fields.get("effort", "high")).validate()
            token = fields.get("apiKey", "").strip()
            if token and (provider == "codex" or not token.isascii() or not token.isprintable()
                          or any(c.isspace() for c in token)):
                raise ModelUnavailable("密钥格式无效，请勿在 Codex 模式下填写 API Key")
            if fields.get("useSaved") is True:
                if token or not old.reference or old.base != profile.base:
                    raise ModelUnavailable("更换服务地址需重新填写密钥")
                profile = replace(profile, reference=old.reference)
            elif old.reference and not token:
                raise ModelUnavailable("请重新填写密钥，或先删除此服务已保存的密钥")
            if provider == "openai" and not (token or profile.reference):
                raise ModelUnavailable("请填写 OpenAI 项目 API Key")
            if action == "save":
                self._save(profile, token)
                return dict(message="已保存并启用，新任务将使用此设置")
            secret = token or self.read_key(profile)
        return probe(profile, secret)
