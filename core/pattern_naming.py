"""生成可读的展示名和稳定、符合 SCM 约束的下发名。"""

from __future__ import annotations

import hashlib
import re

from core.scm_schema import derive_scm_name


def display_name(name: str = "", requirement: str = "") -> str:
    """模型漏返名称时用需求兜底,不让通用占位名盖住业务含义。"""
    name = " ".join(name.split()) if isinstance(name, str) else ""
    if name and name not in {"模型生成", "未命名规则", "自定义模式", "LLM-Generated"}:
        return name[:48]
    summary = re.split(r"[\n。！？!?；;]", (requirement or "").strip(), maxsplit=1)[0]
    return " ".join(summary.split())[:48] or "自定义数据模式"


def generated_scm_name(name: str, regex: str, suggested_name: str = "") -> str:
    """自定义候选加内容摘要,避免不同规则复用同一占位名而误走更新。

    模式库的固定 ID 不经过这里。摘要只用于区分名称,不代表租户内唯一性。
    """
    suggestion = suggested_name.strip() if isinstance(suggested_name, str) else ""
    base = derive_scm_name(suggestion or name, fallback="Custom-Pattern")
    base = base[:40].rstrip(" .-_")
    digest = hashlib.sha256(f"{name}\n{regex}".encode()).hexdigest()[:8]
    return f"DLP-{base}-{digest}"
