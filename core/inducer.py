"""从样例归纳 SCM 方言正则。

设计动机:客户说"我们的合同编号长这样:HT-2024-00891",与其让 LLM 猜,
不如让他贴几个样例直接归纳 —— 确定性、可解释、零成本、无需任何 API key,
准确率通常还高于 LLM 猜测。

算法:
  1. 把每个样例切成 run(连续同类字符段)
  2. 按结构签名分组(结构不同的样例走 | 分支,SCM 支持 |)
  3. 逐 run 位置合并:所有样例该位置完全相同 → 保留为字面量;
     否则按字符类泛化,长度合并为 {n} 或 {n,m}
  4. 输出前用 scm_dialect 自校验
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from core.scm_dialect import validate_regex

# 字符类种别。顺序即泛化优先级。
DIGIT = "digit"
UPPER = "upper"
LOWER = "lower"
LITERAL = "literal"

_CLASS_EXPR = {
    DIGIT: r"\d",
    UPPER: r"[A-Z]",
    LOWER: r"[a-z]",
}

# 合并两种字符类时的提升规则
_MERGE = {
    frozenset({UPPER, LOWER}): r"[A-Za-z]",
    frozenset({UPPER, DIGIT}): r"[A-Z0-9]",
    frozenset({LOWER, DIGIT}): r"[a-z0-9]",
}
_MERGE_ALL = r"[A-Za-z0-9]"


@dataclass
class InductionResult:
    regex: str
    confidence: str  # high / medium / low
    notes: List[str] = field(default_factory=list)
    branches: int = 1
    uncovered: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.regex) and not self.uncovered


# 正则元字符 —— 只有这些需要转义。re.escape 会把 '-' 也转义成 '\\-',
# 在字符类外纯属噪音,还会让客户人工审核时看不懂。
_METACHARS = set(r".^$*+?()[]{}|\\")


def _escape_literal(text: str) -> str:
    return "".join("\\" + c if c in _METACHARS else c for c in text)


def _kind(ch: str) -> str:
    if ch.isdigit():
        return DIGIT
    if "A" <= ch <= "Z":
        return UPPER
    if "a" <= ch <= "z":
        return LOWER
    return LITERAL


def _runs(s: str) -> List[Tuple[str, str]]:
    """切成连续同类字符段。字面符号逐字符成段,避免把 '-/' 粘成一段。"""
    out: List[Tuple[str, str]] = []
    for ch in s:
        k = _kind(ch)
        if out and out[-1][0] == k and k != LITERAL:
            out[-1] = (k, out[-1][1] + ch)
        elif out and k == LITERAL and out[-1][0] == LITERAL and out[-1][1][-1] == ch:
            out[-1] = (k, out[-1][1] + ch)
        else:
            out.append((k, ch))
    return out


def _signature(runs: Sequence[Tuple[str, str]]) -> Tuple:
    """结构签名:字面段带上具体字符,其余只看类别。"""
    return tuple((k, v if k == LITERAL else None) for k, v in runs)


def _class_expr(kinds: set) -> str:
    if len(kinds) == 1:
        return _CLASS_EXPR[next(iter(kinds))]
    key = frozenset(kinds)
    return _MERGE.get(key, _MERGE_ALL)


def _quantify(lengths: List[int]) -> str:
    lo, hi = min(lengths), max(lengths)
    if lo == hi:
        return "" if lo == 1 else "{%d}" % lo
    return "{%d,%d}" % (lo, hi)


def _induce_branch(samples: List[str]) -> Tuple[str, List[str]]:
    """对一组同结构样例归纳单个分支表达式。"""
    notes: List[str] = []
    all_runs = [_runs(s) for s in samples]
    n_runs = len(all_runs[0])
    parts: List[str] = []

    for i in range(n_runs):
        cell = [r[i] for r in all_runs]
        kinds = {k for k, _ in cell}
        values = [v for _, v in cell]

        if LITERAL in kinds:
            parts.append(_escape_literal(values[0]))
            continue

        # 该位置所有样例取值完全一致 → 保留字面量,比泛化更精确
        if len(set(values)) == 1 and len(samples) > 1:
            parts.append(_escape_literal(values[0]))
            notes.append(f"第 {i + 1} 段在所有样例中恒为 {values[0]!r},保留为字面量")
            continue

        parts.append(_class_expr(kinds) + _quantify([len(v) for v in values]))

    return "".join(parts), notes


def induce(samples: Sequence[str]) -> InductionResult:
    """从样例归纳一条 SCM 方言正则。"""
    cleaned = [s.strip() for s in samples if s and s.strip()]
    if not cleaned:
        return InductionResult("", "low", ["未提供有效样例。"])

    notes: List[str] = []

    # 按结构分组,结构不同的走 | 分支
    groups: Dict[Tuple, List[str]] = {}
    for s in cleaned:
        groups.setdefault(_signature(_runs(s)), []).append(s)

    branches: List[str] = []
    for sig, members in groups.items():
        expr, br_notes = _induce_branch(members)
        branches.append(expr)
        notes.extend(br_notes)

    if len(branches) == 1:
        body = branches[0]
    else:
        body = "(" + "|".join(branches) + ")"
        notes.append(
            f"样例呈现 {len(branches)} 种不同结构,已用 | 合并为多分支。"
            "若这些结构其实不该属于同一条规则,建议拆成多条 data pattern。"
        )

    # 首尾是字母/数字时加单词边界,避免截断匹配
    regex = body
    if cleaned and cleaned[0][:1].isalnum():
        regex = r"\b" + regex
    if cleaned and cleaned[0][-1:].isalnum():
        regex = regex + r"\b"

    # 置信度:样例越多越可信;结构越杂越不可信
    if len(cleaned) >= 4 and len(branches) == 1:
        confidence = "high"
    elif len(cleaned) >= 2:
        confidence = "medium"
    else:
        confidence = "low"
        notes.append(
            "仅 1 个样例,归纳结果极易过拟合或过宽。请至少提供 3-5 个样例。"
        )
        notes.append(
            "单样例下字母/数字段一律按字符类泛化;若某段其实是固定前缀"
            "(如 ACC),补充样例后会自动识别为字面量。"
        )
    if len(branches) > 2:
        confidence = "low"

    # 自校验:归纳出的正则必须回匹所有样例
    uncovered: List[str] = []
    try:
        rx = re.compile(regex)
        uncovered = [s for s in cleaned if not rx.fullmatch(s) and not rx.search(s)]
    except re.error as exc:  # pragma: no cover - 归纳产物理论上恒合法
        return InductionResult("", "low", [f"归纳出的正则不合法:{exc}"])

    # 方言校验:产物必须能下发到 SCM
    dialect = validate_regex(regex)
    if not dialect.ok:
        notes.append("归纳结果违反 SCM 方言:" + dialect.report())
        confidence = "low"
    notes.extend(f.message for f in dialect.warnings)

    return InductionResult(
        regex=regex,
        confidence=confidence,
        notes=notes,
        branches=len(branches),
        uncovered=uncovered,
    )
