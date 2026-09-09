"""把提案渲染成"照着填"的 SCM UI 操作清单。

存在的理由很实际:API 授权没打通时,这套系统的价值不该归零。
正则、邻近关键词、profile 阈值这些真正费脑子的部分已经算好了,
剩下的只是把它们敲进 SCM 界面 —— 那是几十秒的事。

字段顺序严格对齐 SCM UI 的实际排布(依据 2026-09-08 客户截图),
让人可以从上到下照抄,不必在两个界面之间来回找对应关系。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from core.scm_schema import (
    CONFIDENCE_HIGH, OCCURRENCE_ANY, DataProfile, ProfileCriterion,
    derive_scm_name, validate_pattern_name,
)


@dataclass
class Field:
    """一个待填字段。copyable 的会在 UI 上带复制按钮。"""

    label: str
    value: str
    copyable: bool = True
    note: str = ""


@dataclass
class Step:
    title: str
    path: str          # SCM 里的导航路径
    fields: List[Field] = field(default_factory=list)
    note: str = ""


def build_steps(
    display_name: str,
    regex: str,
    proximity_keywords: List[str],
    description: str = "",
    scm_name: str = "",
    confidence: str = CONFIDENCE_HIGH,
    occurrence: str = OCCURRENCE_ANY,
    match_scope: List[str] = None,
    local_detection: bool = True,
) -> Dict[str, Any]:
    """生成两步操作清单:先建 Data Pattern,再建引用它的 Data Profile。"""
    name = scm_name or derive_scm_name(display_name)
    scope = match_scope or ["Content"]
    profile = DataProfile(
        name=f"{name}-Profile",
        local_detection=local_detection,
        primary_criteria=[
            ProfileCriterion(name, occurrence=occurrence, confidence=confidence)
        ],
        match_scope=scope,
    )

    warnings: List[str] = []
    problems = validate_pattern_name(name)
    if problems:
        warnings.extend(problems)
    if name != display_name:
        warnings.append(
            f"SCM 不接受该展示名,已转换为 {name!r} —— 请在 SCM 里用转换后的名称,"
            "否则之后按原名找不到这条规则。"
        )
    if not proximity_keywords:
        warnings.append(
            "没有邻近关键词。宽泛规则缺少它会导致误报率失控,建议补 2-5 个再配置。"
        )

    steps = [
        Step(
            title="第 1 步 · 创建 Data Pattern",
            path="Configuration → Data Loss Prevention → Detection Methods → Data Patterns → Add",
            fields=[
                Field("Data Pattern Name", name,
                      note="只能用字母/数字/下划线/连字符/句点/空格"),
                Field("Description", description or "(留空)", copyable=bool(description)),
                Field("Regular Expression", "Basic", copyable=False,
                      note="选 Basic 单选项"),
                Field("正则内容(每行一条)", regex),
                Field("Proximity Keywords", ", ".join(proximity_keywords) or "(无)",
                      copyable=bool(proximity_keywords),
                      note="逐个添加,用于压制误报"),
            ],
            note="填完点 Save。此时规则还不会生效 —— 必须继续做第 2 步。",
        ),
        Step(
            title="第 2 步 · 创建 Data Profile 引用它",
            path="Configuration → Data Loss Prevention → Data Profiles → New Data Profile → Custom Data Profile",
            fields=[
                Field("Data Profile name", profile.name),
                Field("Local Detection", "开启" if local_detection else "关闭",
                      copyable=False),
                Field("Primary Rule → Add → Data Pattern", name,
                      note="在下拉里选第 1 步创建的 pattern"),
                Field("Occurrence", occurrence, copyable=False),
                Field("Confidence", confidence, copyable=False),
                Field("Match Scope", ", ".join(scope), copyable=False,
                      note="勾选对应复选框"),
            ],
            note="Save 之前可先点 Test Run 验证。保存后 DLP Rule 会自动创建。",
        ),
    ]

    return {
        "scm_name": name,
        "display_name": display_name,
        "preview_expression": profile.to_expression(),
        "warnings": warnings,
        "steps": [
            {
                "title": s.title, "path": s.path, "note": s.note,
                "fields": [
                    {"label": f.label, "value": f.value,
                     "copyable": f.copyable, "note": f.note}
                    for f in s.fields
                ],
            }
            for s in steps
        ],
    }
