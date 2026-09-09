"""生成器测试:三条路径的编排与闸门。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.generator import SOURCE_INDUCED, SOURCE_LIBRARY, SOURCE_LLM, generate  # noqa: E402


def test_library_path_matches_chinese_requirement():
    r = generate("检测文件里的身份证号")
    assert r.candidates
    assert r.candidates[0].source == SOURCE_LIBRARY
    assert r.candidates[0].pattern_id == "cn_id_card"


def test_library_path_matches_english_requirement():
    r = generate("block files containing AWS access key")
    assert any(c.pattern_id == "aws_access_key_id" for c in r.candidates)


def test_multiple_patterns_matched_and_ranked():
    r = generate("检测身份证号和手机号")
    ids = [c.pattern_id for c in r.candidates]
    assert "cn_id_card" in ids and "cn_mobile" in ids


def test_english_keywords_use_word_boundary():
    """'ip' 用子串匹配会命中 'description' 等无关词,必须用词边界。"""
    r = generate("please describe the encryption requirements")
    assert not any(c.pattern_id == "ipv4" for c in r.candidates)


def test_sample_path_takes_priority():
    r = generate(
        "合同编号不能外发",
        samples=["HT-2024-00891", "HT-2024-00123", "HT-2025-01847"],
    )
    assert r.candidates[0].source == SOURCE_INDUCED
    assert r.candidates[0].regex.startswith(r"\bHT-")


def test_no_match_without_llm_gives_actionable_note():
    r = generate("检测那个内部的东西")
    assert not r.candidates
    assert any("样例" in n for n in r.notes)


def test_llm_only_used_as_last_resort():
    calls = []

    def fake_llm(req):
        calls.append(req)
        return r"\d{4}-\d{4}"

    # 模式库命中时不应调用 LLM
    generate("检测身份证号", llm=fake_llm)
    assert not calls

    # 未命中时才调用
    r = generate("检测那个内部的东西", llm=fake_llm)
    assert calls
    assert r.candidates[0].source == SOURCE_LLM


def test_llm_output_is_still_gated_by_dialect():
    """LLM 输出不享有更高信任,同样要过方言闸门。"""
    r = generate("检测那个内部的东西", llm=lambda req: r"(?<=X)\w+")
    c = r.candidates[0]
    assert c.blocked
    assert not c.validation.ok


def test_llm_failure_is_contained():
    def broken(req):
        raise RuntimeError("ollama 未启动")

    r = generate("检测那个内部的东西", llm=broken)
    assert r.candidates[0].blocked or not r.candidates[0].regex


def test_candidates_carry_proximity_keywords():
    """只给正则不给邻近关键词,客户上生产会被误报淹没。"""
    r = generate("检测银行卡号")
    assert r.candidates[0].proximity_keywords


def test_blocked_candidates_sort_last():
    r = generate("检测那个内部的东西", llm=lambda req: r"(?=.*a)\w+")
    assert all(
        not c.blocked for c in r.candidates[: len([x for x in r.candidates if not x.blocked])]
    )


def test_best_skips_blocked():
    r = generate("检测那个内部的东西", llm=lambda req: r"(?<=X)\w+")
    assert r.best is None


def test_empty_requirement_does_not_crash():
    assert generate("").candidates == []


# --- 回归:LLM 路径不得丢失结构化字段 ------------------------------------

class _DetailedResult:
    def __init__(self, regex, name, kws, rounds=1, repair_log=None):
        self.regex, self.name = regex, name
        self.proximity_keywords, self.rounds = kws, rounds
        self.repair_log, self.error = repair_log or [], None


class _DetailedProvider:
    """模拟 BedrockProvider:同时提供简单接口与结构化接口。"""

    def __init__(self, regex, name, kws, rounds=1):
        self._r = _DetailedResult(regex, name, kws, rounds)

    def generate_detailed(self, requirement):
        return self._r

    def __call__(self, requirement):
        return self._r.regex


def test_llm_candidate_keeps_proximity_keywords():
    """曾经的真实缺陷:Callable[[str],str] 接口把模型生成的邻近关键词丢了,
    产出的候选 proximity_keywords 为空 —— 这样的规则上生产会被误报淹没。"""
    p = _DetailedProvider(r"EMP\d{5}", "公司工号", ["工号", "员工编号"])
    c = generate("检测那个内部的东西", llm=p).candidates[0]
    assert c.source == SOURCE_LLM
    assert c.proximity_keywords == ["工号", "员工编号"]
    assert c.name == "公司工号"


def test_llm_candidate_warns_when_keywords_missing():
    p = _DetailedProvider(r"\d{6}", "编号", [])
    c = generate("检测那个内部的东西", llm=p).candidates[0]
    assert any("邻近关键词" in n for n in c.notes)


def test_llm_candidate_warns_on_non_ascii():
    p = _DetailedProvider(r"[零壹贰]+元", "金额", ["金额"])
    c = generate("检测那个内部的东西", llm=p).candidates[0]
    assert any("非 ASCII" in n for n in c.notes)


def test_llm_repair_rounds_surfaced():
    p = _DetailedProvider(r"EMP\d{5}", "工号", ["工号"], rounds=2)
    c = generate("检测那个内部的东西", llm=p).candidates[0]
    assert any("2 轮" in n for n in c.notes)


def test_plain_callable_provider_still_works():
    """向后兼容:只实现 Callable 接口的 provider 仍应可用。"""
    c = generate("检测那个内部的东西", llm=lambda r: r"\bABC\d{4}\b").candidates[0]
    assert c.regex == r"\bABC\d{4}\b"
