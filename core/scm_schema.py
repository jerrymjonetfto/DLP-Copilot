"""SCM DLP 配置对象模型与校验。

规格来源:客户提供的 SCM UI 截图(2026-09)。
公开文档未覆盖这些细节,以下均以 UI 实际呈现为准。

层级关系(这一点很关键):

    Data Pattern ──被引用──> Data Profile ──自动生成──> DLP Rule
    (正则+邻近词)          (组合+阈值+范围)          (动作)

**单独创建 Data Pattern 不产生任何检测效果** —— 它必须被某个 Data Profile
引用才会生效。只推 pattern 就以为规则上线了,是这套系统最容易犯的错。

但第三层不需要我们配:UI 明确提示 "Saved data profiles are automatically
created in DLP Rules" —— profile 存盘后 DLP Rule 自动生成。因此下发链路
到 Data Profile 为止,动作(alert/block)由客户在 DLP Rules 页调整。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# --- Data Pattern 层 ----------------------------------------------------

# UI 原文:"You can use letters, numbers, underscores, hyphens, periods,
# spaces, and '_archived_' is not allowed."
PATTERN_NAME_ALLOWED = re.compile(r"^[A-Za-z0-9_\-. ]+$")
PATTERN_NAME_FORBIDDEN_SUBSTR = "_archived_"

PATTERN_TYPE_BASIC = "Basic"
PATTERN_TYPE_WEIGHTED = "Weighted"
PATTERN_TYPES = (PATTERN_TYPE_BASIC, PATTERN_TYPE_WEIGHTED)


def validate_pattern_name(name: str) -> List[str]:
    """校验 data pattern 名称。返回问题列表,空列表表示通过。"""
    problems: List[str] = []
    if not name or not name.strip():
        problems.append("名称不能为空")
        return problems
    if not PATTERN_NAME_ALLOWED.match(name):
        bad = sorted({c for c in name if not PATTERN_NAME_ALLOWED.match(c)})
        problems.append(
            f"名称含不允许的字符 {bad}。"
            "SCM 只接受字母、数字、下划线、连字符、句点和空格 —— "
            "中文名称会被拒绝。"
        )
    if PATTERN_NAME_FORBIDDEN_SUBSTR in name:
        problems.append(f"名称不能包含保留字 '{PATTERN_NAME_FORBIDDEN_SUBSTR}'")
    return problems


# --- Data Profile 层 ----------------------------------------------------

CONFIDENCE_HIGH = "High"
CONFIDENCE_LOW = "Low"
CONFIDENCE_LEVELS = (CONFIDENCE_HIGH, CONFIDENCE_LOW)

# UI 的 occurrence 下拉在 Preview 里渲染为比较式:"Any" 对应 "> 0"。
# 即 occurrence 不是枚举而是阈值,Any 意为"出现至少一次"。
OCCURRENCE_ANY = "Any"
OCCURRENCE_ANY_THRESHOLD = 0

# 预定义 profile(UI 实测共 31 个,以下为已确认的部分及其 pattern 数)。
# 客户的需求若已被预定义 profile 覆盖,复用它远比自建更省事、更可靠。
PREDEFINED_PROFILES = {
    "PII": 143, "PIPEDA": 42, "Sensitive Content": 25, "PHIPA": 18,
    "PII - Basic": 15, "PII Basic Block All Data": 15, "Profanity": 7,
    "PHI": 6, "SOX": 4, "POPIA": 4, "Secrets and Credentials": 4,
    "U.K. PIOCP": 2, "Self Harm": 1,
}

MATCH_SCOPES = ("Content", "File Name", "Metadata", "URL")
RULE_OPERATORS = ("AND", "OR")


@dataclass
class ProfileCriterion:
    """Profile 中对单条 data pattern 的引用及其阈值。

    occurrence 与 confidence 属于**这一层**,不属于 data pattern 本身 ——
    同一条 pattern 可以在不同 profile 里用不同的阈值。
    """

    pattern_name: str
    occurrence: str = OCCURRENCE_ANY
    confidence: str = CONFIDENCE_HIGH

    def validate(self) -> List[str]:
        problems = []
        if not self.pattern_name:
            problems.append("criterion 缺少 pattern_name")
        if self.confidence not in CONFIDENCE_LEVELS:
            problems.append(
                f"confidence 必须是 {CONFIDENCE_LEVELS} 之一,收到 {self.confidence!r}"
            )
        if self.occurrence != OCCURRENCE_ANY:
            try:
                if int(self.occurrence) < 1:
                    problems.append("occurrence 数值必须 >= 1")
            except (TypeError, ValueError):
                problems.append(
                    f"occurrence 必须是 'Any' 或正整数,收到 {self.occurrence!r}"
                )
        return problems


@dataclass
class DataProfile:
    """Data Profile —— data pattern 只有被它引用才会真正生效。"""

    name: str
    local_detection: bool = False
    primary_operator: str = "AND"
    primary_criteria: List[ProfileCriterion] = field(default_factory=list)
    secondary_operator: str = "AND"
    secondary_criteria: List[ProfileCriterion] = field(default_factory=list)
    match_scope: List[str] = field(default_factory=lambda: ["Content"])
    description: str = ""

    def validate(self) -> List[str]:
        problems = validate_pattern_name(self.name)
        if not self.primary_criteria:
            problems.append(
                "Primary Rule 至少需要一个 criterion,否则该 profile 不会匹配任何内容。"
            )
        for op, label in ((self.primary_operator, "primary"),
                          (self.secondary_operator, "secondary")):
            if op not in RULE_OPERATORS:
                problems.append(f"{label}_operator 必须是 {RULE_OPERATORS} 之一")
        bad_scope = [s for s in self.match_scope if s not in MATCH_SCOPES]
        if bad_scope:
            problems.append(f"match_scope 含无效值 {bad_scope},可选:{MATCH_SCOPES}")
        if not self.match_scope:
            problems.append("match_scope 不能为空,至少选一项(通常是 Content)")
        for i, c in enumerate(self.primary_criteria + self.secondary_criteria):
            problems.extend(f"criterion[{i}]: {p}" for p in c.validate())
        return problems

    def to_expression(self) -> str:
        """渲染成 SCM Preview 使用的表达式语法。

        实测样本:(PaloAlto > 0; High)
        让我们的 diff 预览与客户在 SCM UI 里看到的形式一致 ——
        核对变更时不必在两套写法之间做心算翻译。
        """
        def crit(c: ProfileCriterion) -> str:
            if c.occurrence == OCCURRENCE_ANY:
                threshold = OCCURRENCE_ANY_THRESHOLD
            else:
                try:
                    # "至少出现 N 次" 在表达式里是 "> N-1"
                    threshold = max(int(c.occurrence) - 1, 0)
                except (TypeError, ValueError):
                    threshold = OCCURRENCE_ANY_THRESHOLD
            return f"({c.pattern_name} > {threshold}; {c.confidence})"

        if not self.primary_criteria:
            return "No criteria defined"
        return f" {self.primary_operator} ".join(
            crit(c) for c in self.primary_criteria
        )

    def secondary_expression(self) -> str:
        if not self.secondary_criteria:
            return "No criteria defined"
        def crit(c: ProfileCriterion) -> str:
            t = OCCURRENCE_ANY_THRESHOLD if c.occurrence == OCCURRENCE_ANY else max(int(c.occurrence) - 1, 0)
            return f"({c.pattern_name} > {t}; {c.confidence})"
        return f" {self.secondary_operator} ".join(
            crit(c) for c in self.secondary_criteria
        )

    def render_preview(self) -> str:
        """完整预览,与 SCM UI 右侧 Preview 面板对齐。"""
        return "\n".join([
            f"Primary Rule",
            f"  {self.to_expression()}",
            f"Secondary Rule",
            f"  {self.secondary_expression()}",
            f"Match Scope",
            f"  {', '.join(self.match_scope)}",
            f"Local Detection: {'on' if self.local_detection else 'off'}",
        ])

    def referenced_patterns(self) -> List[str]:
        return [c.pattern_name for c in self.primary_criteria + self.secondary_criteria]

    def to_scm_payload(self) -> Dict[str, Any]:
        def crit(c: ProfileCriterion) -> Dict[str, Any]:
            return {
                "pattern_name": c.pattern_name,
                "occurrence": c.occurrence,
                "confidence": c.confidence,
            }

        payload: Dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "local_detection": self.local_detection,
            "match_scope": list(self.match_scope),
            "primary_rule": {
                "operator": self.primary_operator,
                "criteria": [crit(c) for c in self.primary_criteria],
            },
        }
        if self.secondary_criteria:
            payload["secondary_rule"] = {
                "operator": self.secondary_operator,
                "criteria": [crit(c) for c in self.secondary_criteria],
            }
        return payload


def profile_for_pattern(
    pattern_name: str,
    profile_name: Optional[str] = None,
    confidence: str = CONFIDENCE_HIGH,
    local_detection: bool = True,
) -> DataProfile:
    """为单条 pattern 生成最小可用 profile —— 让它真正生效所需的最少配置。"""
    return DataProfile(
        name=profile_name or f"{pattern_name}-Profile",
        local_detection=local_detection,
        primary_criteria=[
            ProfileCriterion(pattern_name=pattern_name, confidence=confidence)
        ],
        match_scope=["Content"],
        description=f"Auto-generated profile wrapping data pattern {pattern_name}",
    )


def derive_scm_name(display_name: str, pattern_id: str = "", fallback: str = "") -> str:
    """把展示用名称转成 SCM 可接受的名称。

    模式库的展示名是中文(便于客户阅读),但 SCM 只接受
    字母/数字/下划线/连字符/句点/空格。二者必须分开:
    展示名给人看,scm_name 才是下发到 SCM 的标识。
    """
    if pattern_id and not validate_pattern_name(pattern_id):
        return pattern_id
    cleaned = "".join(c for c in (display_name or "") if PATTERN_NAME_ALLOWED.match(c))
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .-_")
    cleaned = cleaned.replace(PATTERN_NAME_FORBIDDEN_SUBSTR, "")
    if len(cleaned) >= 3 and not validate_pattern_name(cleaned):
        return cleaned
    if fallback and not validate_pattern_name(fallback):
        return fallback
    import hashlib

    digest = hashlib.sha1((display_name or "pattern").encode()).hexdigest()[:8]
    return f"DLP-Pattern-{digest}"
