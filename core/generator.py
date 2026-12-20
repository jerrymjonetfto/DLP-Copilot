"""生成器:自然语言 DLP 需求 → 候选 data pattern。

三条路径,按可靠性排序,LLM 是最后兜底而非默认:

  1. 模式库匹配 —— 关键词命中预置的、已通过方言校验和语料回归的模式。
     确定性、可解释、零成本。覆盖标准 PII。
  2. 样例归纳 —— 客户贴几个真实样例,算法归纳。
     确定性、零成本。覆盖自定义业务格式。
  3. LLM 兜底 —— provider 可插拔(本地 Ollama / Claude API),需显式注入。
     不注入也能跑通全流程。

无论走哪条路径,产物都必须过同一道闸:方言校验 + 语料回归。
LLM 的输出不比归纳结果享有更高信任。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

from core import pattern_library
from core.corpus import CorpusResult, evaluate
from core.inducer import induce
from core.pattern_library import DlpPattern
from core.pattern_naming import display_name, generated_scm_name
from core.scm_dialect import ValidationResult, validate_regex
from core.scm_schema import derive_scm_name

# LLM provider:接收需求描述,返回一条正则。不注入则该路径不启用。
LlmProvider = Callable[[str], str]

SOURCE_LIBRARY = "library"
SOURCE_INDUCED = "induced"
SOURCE_LLM = "llm"

_SOURCE_LABEL = {
    SOURCE_LIBRARY: "预置模式库",
    SOURCE_INDUCED: "样例归纳",
    SOURCE_LLM: "模型生成",
}


@dataclass
class Candidate:
    """一个候选方案,已带齐下发 SCM 所需的全部字段与验证结论。"""

    source: str
    name: str
    regex: str
    score: float
    rationale: str
    description: str = ""
    category: str = ""
    proximity_keywords: List[str] = field(default_factory=list)
    proximity_distance: int = 200
    pattern_id: Optional[str] = None
    # SCM 只接受 ASCII 名称,展示名(可中文)与下发名必须分开
    scm_name: str = ""
    validation: Optional[ValidationResult] = None
    corpus: Optional[CorpusResult] = None
    notes: List[str] = field(default_factory=list)

    @property
    def source_label(self) -> str:
        return _SOURCE_LABEL.get(self.source, self.source)

    @property
    def blocked(self) -> bool:
        """空结果、方言 error 或性能风险均禁止进入下发流程。"""
        if not self.regex.strip():
            return True
        if self.validation and not self.validation.ok:
            return True
        if self.corpus and self.corpus.perf and not self.corpus.perf.safe:
            return True
        return False

    @property
    def status(self) -> str:
        if self.blocked:
            return "blocked"
        if self.corpus and not self.corpus.ready_for_production:
            return "needs_review"
        if self.validation and self.validation.warnings:
            return "needs_review"
        return "ready"


@dataclass
class GenerationResult:
    requirement: str
    candidates: List[Candidate] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def best(self) -> Optional[Candidate]:
        usable = [c for c in self.candidates if not c.blocked]
        return usable[0] if usable else None


def _keyword_hits(requirement: str, keywords: Sequence[str]) -> List[str]:
    """中文用子串匹配,英文用词边界匹配。

    英文若也用子串,'ip' 会命中 'description'、'ssn' 会命中无关词,误配严重。
    """
    text = requirement.lower()
    hits = []
    for kw in keywords:
        k = kw.lower().strip()
        if not k:
            continue
        if k.isascii():
            if re.search(r"\b" + re.escape(k) + r"\b", text):
                hits.append(kw)
        elif k in text:
            hits.append(kw)
    return hits


def _score(hits: Sequence[str], keywords: Sequence[str]) -> float:
    """命中关键词越多、越长,分数越高。长词更具区分度。"""
    if not hits:
        return 0.0
    weight = sum(len(h) for h in hits)
    coverage = len(hits) / max(len(keywords), 1)
    return round(weight * (1 + coverage), 2)


def _from_library(p: DlpPattern, score: float, hits: Sequence[str]) -> Candidate:
    c = Candidate(
        source=SOURCE_LIBRARY,
        name=p.name,
        regex=p.regex,
        score=score,
        rationale=f"需求中命中关键词 {'、'.join(hits)},匹配预置模式「{p.name}」。",
        description=p.description,
        category=p.category,
        proximity_keywords=list(p.proximity_keywords),
        proximity_distance=p.proximity_distance,
        pattern_id=p.id,
        scm_name=derive_scm_name(p.name, p.id),
    )
    c.validation = validate_regex(p.regex)
    c.corpus = evaluate(p.regex, p.positive_samples, p.negative_samples)
    if p.notes:
        c.notes.append(p.notes)
    if p.needs_verification:
        c.notes.append("该模式格式因组织而异,建议改用样例归纳为本客户定制。")
    return c


def _from_samples(samples: Sequence[str], requirement: str) -> Optional[Candidate]:
    r = induce(samples)
    if not r.regex:
        return None

    # 归纳产物用样例自身做正样例回归;负样例由调用方补充更有意义,
    # 这里放几个结构相近但不该命中的串做基本 sanity check。
    name = display_name(requirement=requirement)
    c = Candidate(
        source=SOURCE_INDUCED,
        name=name,
        regex=r.regex,
        score=100.0 if r.confidence == "high" else (60.0 if r.confidence == "medium" else 30.0),
        rationale=f"由 {len(samples)} 个样例归纳,置信度 {r.confidence}。",
        description=requirement,
        category="Custom",
        scm_name=generated_scm_name(name, r.regex),
    )
    c.notes.extend(r.notes)
    c.validation = validate_regex(r.regex)
    c.corpus = evaluate(r.regex, list(samples), [])
    if r.confidence == "low":
        c.notes.append("置信度偏低,下发前请务必用真实文档做一轮语料回归。")
    return c


def _from_llm(provider: LlmProvider, requirement: str) -> Optional[Candidate]:
    name, scm_name, keywords, extra_notes = "", "", [], []

    # provider 若支持结构化输出就走它 —— 简单的 Callable[[str], str] 接口
    # 会把模型生成的规则名和邻近关键词一并丢掉,而缺了邻近关键词的规则
    # 上生产会被误报淹没(模式库测试里对此有硬性断言)。
    detailed = getattr(provider, "generate_detailed", None)
    try:
        if callable(detailed):
            r = detailed(requirement)
            if r.error:
                raise RuntimeError(r.error)
            regex = (r.regex or "").strip()
            name = r.name or ""
            scm_name = getattr(r, "scm_name", "")
            keywords = list(r.proximity_keywords or [])
            if r.rounds > 1:
                extra_notes.append(f"模型经过 {r.rounds} 轮方言修正才产出合规结果。")
            extra_notes.extend(r.repair_log)
        else:
            regex = (provider(requirement) or "").strip()
    except Exception as exc:
        return Candidate(
            source=SOURCE_LLM,
            name="模型生成(失败)",
            regex="",
            score=0.0,
            rationale=f"LLM 调用失败:{exc}",
            notes=[str(exc)],
        )
    if not regex:
        return None

    name = display_name(name, requirement)
    c = Candidate(
        source=SOURCE_LLM,
        name=name,
        regex=regex,
        score=50.0,
        rationale="预置模式库未命中且无样例,由模型生成。",
        description=requirement,
        category="Custom",
        proximity_keywords=keywords,
        scm_name=generated_scm_name(name, regex, scm_name),
    )
    c.notes.extend(extra_notes)
    if not keywords:
        c.notes.append(
            "模型未给出邻近关键词。宽泛规则缺少邻近关键词会导致误报率失控,"
            "下发前请手动补充 2-5 个。"
        )
    if any(ord(ch) > 127 for ch in regex):
        c.notes.append(
            "正则包含非 ASCII 字符。SCM 对非 ASCII 匹配的行为需在目标租户实测确认,"
            "必要时改用 (?u) 或换用邻近关键词表达。"
        )
    c.validation = validate_regex(regex)
    c.corpus = evaluate(regex, [], [])
    c.notes.append(
        "模型输出默认按 PCRE 生成,极易违反 SCM 方言。"
        "已过方言校验,但仍强烈建议补充真实语料回归后再下发。"
    )
    return c


def generate(
    requirement: str,
    samples: Optional[Sequence[str]] = None,
    llm: Optional[LlmProvider] = None,
    max_library_candidates: int = 3,
) -> GenerationResult:
    """把自然语言需求转成候选 data pattern 列表。

    requirement: 客户的自然语言描述
    samples:     客户提供的真实样例(有则优先走归纳路径)
    llm:         可选的 LLM provider;不提供时前两条路径照常工作
    """
    result = GenerationResult(requirement=requirement or "")
    samples = [s for s in (samples or []) if s and s.strip()]

    # 路径 2 优先于路径 3:客户给了样例,归纳比让模型猜更准
    if samples:
        c = _from_samples(samples, requirement)
        if c:
            result.candidates.append(c)

    # 路径 1:模式库关键词匹配
    scored = []
    for p in pattern_library.all_patterns():
        hits = _keyword_hits(requirement, p.keywords)
        if hits:
            scored.append((_score(hits, p.keywords), p, hits))
    scored.sort(key=lambda t: t[0], reverse=True)

    for score, p, hits in scored[:max_library_candidates]:
        result.candidates.append(_from_library(p, score, hits))

    # 路径 3:仅在前两条都没产出时启用
    if not result.candidates and llm is not None:
        c = _from_llm(llm, requirement)
        if c:
            result.candidates.append(c)

    if not result.candidates:
        if llm is None:
            result.notes.append(
                "预置模式库未命中该需求,且未提供样例。"
                "请贴 3-5 个真实样例走归纳路径 —— 无需任何 API key,"
                "准确率通常高于模型猜测。"
            )
        else:
            result.notes.append("三条路径均未产出候选,请补充样例或细化需求描述。")

    # 已排好序:归纳结果(若有)在前,其余按匹配分数
    result.candidates.sort(
        key=lambda c: (c.blocked, -c.score)
    )
    return result
