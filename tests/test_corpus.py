"""语料回归与性能守卫测试。

这里的用例大多来自开发过程中真实踩到的坑,每一条都对应一次线上事故的可能:
挂死的 worker、被语料掩盖的回溯风险、看起来安全实则致命的 "linear" 结论。
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.corpus import check_performance, evaluate, scan_text  # noqa: E402
from core.pattern_library import LIBRARY  # noqa: E402

EVIL = r"(a+)+b"


# --- 隔离:绝不允许挂死 --------------------------------------------------

def test_catastrophic_regex_does_not_hang_check_performance():
    """Python 的 re 在 C 层阻塞,必须靠子进程 kill 才能返回。"""
    t0 = time.time()
    r = check_performance(EVIL)
    assert time.time() - t0 < 20, "性能探测本身挂死了"
    assert r.scaling == "catastrophic"
    assert not r.safe


def test_catastrophic_regex_does_not_hang_evaluate():
    """evaluate 的语料匹配循环同样会被恶性正则挂死,必须一并隔离。"""
    t0 = time.time()
    r = evaluate(EVIL, ["aaab"], ["aaac"])
    assert time.time() - t0 < 20
    assert not r.ready_for_production


def test_catastrophic_regex_does_not_hang_scan_text():
    t0 = time.time()
    scan_text(EVIL, "a" * 40)
    assert time.time() - t0 < 20


# --- 回归:语料不得掩盖回溯风险 -----------------------------------------

def test_matching_corpus_does_not_mask_backtracking():
    """曾经的真实 bug:用能匹配成功的语料做性能种子,
    (a+)+b 被测成 linear 且判为可下发 —— 致命的安全假象。
    灾难性回溯只在匹配失败时爆发,病理种子必须恒定参与。"""
    r = evaluate(EVIL, ["aaab"], ["aaac"])
    assert r.perf is not None
    assert r.perf.scaling == "catastrophic", "语料再次掩盖了回溯风险"
    assert not r.ready_for_production


def test_nested_quantifier_variants_are_caught():
    for evil in (r"(a+)+b", r"(a*)*c", r"(\d+)+X"):
        r = check_performance(evil)
        assert r.scaling == "catastrophic", f"{evil} 未被识别为回溯风险"


# --- 正常正则不应被误判 --------------------------------------------------

@pytest.mark.parametrize("p", LIBRARY, ids=[p.id for p in LIBRARY])
def test_library_patterns_are_performance_safe(p):
    """病理种子不能把正常模式误判为慢 —— 否则守卫会挡住一切。"""
    r = check_performance(p.regex)
    assert r.safe, f"{p.id} 被判为 {r.scaling}: {r.detail}"


@pytest.mark.parametrize("p", LIBRARY, ids=[p.id for p in LIBRARY])
def test_library_patterns_pass_own_corpus(p):
    r = evaluate(p.regex, p.positive_samples, p.negative_samples)
    assert r.ready_for_production, f"{p.id}: {r.summary()}"


# --- 指标正确性 ---------------------------------------------------------

def test_recall_and_false_positive_rate():
    r = evaluate(r"\d{3}", ["123", "456", "abc"], ["xyz", "789"])
    assert r.matched_positive == 2
    assert r.missed == ["abc"]
    assert r.recall == pytest.approx(2 / 3)
    assert r.false_positives == 1
    assert r.false_matched == ["789"]
    assert r.false_positive_rate == pytest.approx(0.5)


def test_precision():
    r = evaluate(r"\d+", ["1", "2"], ["3"])
    assert r.precision == pytest.approx(2 / 3)


def test_production_gate_blocks_low_recall():
    r = evaluate(r"\d{5}", ["12345", "abc", "def"], [])
    assert r.recall < 0.95
    assert not r.ready_for_production


def test_production_gate_blocks_high_false_positives():
    r = evaluate(r"\d", ["1"], ["2", "3", "4"])
    assert r.false_positive_rate > 0.05
    assert not r.ready_for_production


def test_invalid_regex_reports_error():
    r = evaluate(r"[a-z", ["abc"])
    assert r.error is not None
    assert not r.ready_for_production


def test_empty_corpus_does_not_divide_by_zero():
    r = evaluate(r"\d+", [], [])
    assert r.recall == 0.0
    assert r.false_positive_rate == 0.0
    assert r.precision == 0.0


# --- 文本扫描(Web UI 高亮预览)-----------------------------------------

def test_scan_text_returns_positions():
    text = "身份证 110101199003077758 和手机 13800138000"
    ms = scan_text(r"\b1[3-9]\d{9}\b", text)
    assert len(ms) == 1
    assert ms[0].text == "13800138000"
    assert text[ms[0].start : ms[0].end] == "13800138000"


def test_scan_text_respects_limit():
    assert len(scan_text(r"\d", "1234567890", limit=3)) == 3


def test_scan_text_on_invalid_regex_returns_empty():
    assert scan_text(r"[a-z", "abc") == []


# --- 回归:增长倍率在微秒量级上是噪声 ------------------------------------

def test_microsecond_timings_are_not_flagged_superlinear():
    """曾经的真实 bug:JWT 模式最坏耗时 0.003ms,却因"增长 25 倍"被判
    superlinear 而拦下。微秒量级的倍率是调度噪声,不是性能信号。"""
    r = check_performance(
        r"\beyJ[a-zA-Z0-9_-]{8,}\.eyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}"
    )
    assert r.safe, f"正常模式被误判为 {r.scaling}: {r.detail}"


def test_absolute_threshold_still_catches_real_backtracking():
    """加了噪声门槛后,真实的回溯仍必须被拦下。"""
    assert check_performance(r"(a+)+b").scaling == "catastrophic"
