"""配置加载。

凭证只从环境变量或 .env 读取,绝不写进代码或提交到版本库。
任何一项缺失都不影响系统运行 —— 模式库与样例归纳两条路径本就不需要凭证。
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_ENV_LOADED = False


def load_env(path: str = ".env") -> None:
    """极简 .env 加载,不引入 python-dotenv 依赖。已存在的环境变量优先。"""
    global _ENV_LOADED
    if _ENV_LOADED:
        return
    f = Path(path)
    if f.is_file():
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip('"').strip("'")
            if v:
                os.environ.setdefault(k, v)
    _ENV_LOADED = True


@dataclass
class Settings:
    scm_client_id: str = ""
    scm_client_secret: str = ""
    scm_tsg_id: str = ""
    scm_region: str = ""
    scm_data_pattern_path: str = ""
    scm_live: bool = False
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_region: str = ""
    bedrock_model_id: str = ""
    llm_provider: str = "portkey"
    portkey_api_key: str = ""
    portkey_base_url: str = "https://aigw.portkey.ai/v1"
    portkey_model: str = "@openrouter/qwen/qwen3-coder-next"
    portkey_virtual_key: str = ""

    @property
    def scm_configured(self) -> bool:
        return bool(self.scm_client_id and self.scm_client_secret and self.scm_tsg_id)

    @property
    def llm_configured(self) -> bool:
        if self.llm_provider == "portkey":
            return bool(self.portkey_api_key and self.portkey_base_url and self.portkey_model)
        if self.llm_provider == "bedrock":
            return bool(self.aws_access_key_id and self.aws_secret_access_key)
        return False

    def redacted(self) -> dict:
        """供 /api/status 展示 —— 只暴露是否配置,绝不回显密钥。"""
        def tail(s: str) -> str:
            return f"…{s[-4:]}" if len(s) > 4 else ("(已配置)" if s else "")
        return {
            "scm_configured": self.scm_configured,
            "scm_client_id": self.scm_client_id.split("@")[0] if self.scm_client_id else "",
            "scm_tsg_id": self.scm_tsg_id,
            "scm_region": self.scm_region or "(未设置)",
            "scm_mode": "live" if self.scm_live else "mock",
            "llm_configured": self.llm_configured,
            "llm_provider": self.llm_provider,
            "llm_model": (
                (self.portkey_model if self.llm_provider == "portkey" else self.bedrock_model_id)
                if self.llm_configured else ""
            ),
            "llm_region": self.aws_region if self.llm_configured and self.llm_provider == "bedrock" else "",
            "aws_key_hint": tail(self.aws_access_key_id) if self.llm_provider == "bedrock" else "",
        }


def _llm_provider() -> str:
    """未显式设置时保持旧行为:只配了 AWS 凭证的部署继续用 Bedrock。"""
    value = os.environ.get("LLM_PROVIDER", "").strip().lower()
    if value:
        return value
    if os.environ.get("AWS_ACCESS_KEY_ID") and not os.environ.get("PORTKEY_API_KEY"):
        return "bedrock"
    return "portkey"


def get_settings(env_path: str = ".env") -> Settings:
    load_env(env_path)
    return Settings(
        scm_client_id=os.environ.get("SCM_CLIENT_ID", ""),
        scm_client_secret=os.environ.get("SCM_CLIENT_SECRET", ""),
        scm_tsg_id=os.environ.get("SCM_TSG_ID", ""),
        scm_region=os.environ.get("SCM_REGION", ""),
        scm_data_pattern_path=os.environ.get("SCM_DATA_PATTERN_PATH", ""),
        scm_live=os.environ.get("SCM_LIVE", "").lower() in ("1", "true", "yes"),
        aws_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID", ""),
        aws_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY", ""),
        aws_region=os.environ.get("AWS_REGION", "us-west-2"),
        bedrock_model_id=os.environ.get("BEDROCK_MODEL_ID", "moonshotai.kimi-k2.5"),
        llm_provider=_llm_provider(),
        portkey_api_key=os.environ.get("PORTKEY_API_KEY", "").strip(),
        portkey_base_url=os.environ.get("PORTKEY_BASE_URL", "https://aigw.portkey.ai/v1").strip(),
        portkey_model=os.environ.get("PORTKEY_MODEL", "@openrouter/qwen/qwen3-coder-next").strip(),
        portkey_virtual_key=os.environ.get("PORTKEY_VIRTUAL_KEY", "").strip(),
    )
