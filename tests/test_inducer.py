"""样例归纳器测试。

归纳器是"零 API key 覆盖自定义格式"的关键路径,
产物会直接进入 SCM,因此必须保证:能回匹样例、符合方言、不过度转义。
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.inducer import induce  # noqa: E402
from core.scm_dialect import validate_regex  # noqa: E402


def test_fixed_prefix_is_kept_literal():
    """所有样例前缀相同时,保留字面量比泛化成 [A-Z]{2} 更精确。"""
    r = induce(["HT-2024-00891", "HT-2024-00123", "HT-2025-01847"])
    assert r.regex.startswith(r"\bHT-")
    assert "[A-Z]" not in r.regex


def test_varying_segment_is_generalized():
    r = induce(["ZY202400012345", "MZ202400098765"])
    assert "[A-Z]{2}" in r.regex


def test_length_range_becomes_range_quantifier():
    r = induce(["AB-123", "AB-4567"])
    assert "{3,4}" in r.regex


def test_hyphen_is_not_over_escaped():
    """re.escape 会把 - 转义成 \\-,在字符类外是噪音,客户审核时看不懂。"""
    r = induce(["HT-2024-001", "HT-2025-002"])
    assert r"\-" not in r.regex
    assert "-" in r.regex


def test_dot_is_still_escaped():
    """真正的元字符必须转义,否则 . 会变成通配符导致误报。"""
    r = induce(["a.b", "c.d"])
    assert r"\." in r.regex
    assert not re.compile(r.regex).search("axb")


def test_mixed_structures_become_alternation():
    r = induce(["INV-2024-A-001", "INV2024B002"])
    assert r.branches == 2
    assert "|" in r.regex


def test_result_always_matches_all_samples():
    for samples in (
        ["HT-2024-00891", "HT-2025-01847"],
        ["EMP00123", "EMP04567", "EMP99012"],
        ["INV-2024-A-001", "INV2024B002"],
        ["a.b_1@x", "c.d_2@y"],
    ):
        r = induce(samples)
        rx = re.compile(r.regex)
        for s in samples:
            assert rx.search(s), f"{r.regex} 未能回匹样例 {s!r}"
        assert not r.uncovered


def test_result_passes_scm_dialect():
    """归纳产物要直接下发 SCM,必须符合方言。"""
    for samples in (
        ["HT-2024-00891", "HT-2025-01847", "HT-2023-00042"],
        ["INV-2024-A-001", "INV2024B002"],
        ["ZY202400012345", "MZ202400098765"],
    ):
        r = induce(samples)
        assert validate_regex(r.regex).ok, validate_regex(r.regex).report()


def test_single_sample_is_low_confidence():
    r = induce(["ACC-9931"])
    assert r.confidence == "low"
    assert any("样例" in n for n in r.notes)


def test_confidence_rises_with_sample_count():
    assert induce(["AB-1234", "AB-5678"]).confidence == "medium"
    assert induce(
        ["AB-1234", "AB-5678", "AB-9012", "AB-3456"]
    ).confidence == "high"


def test_too_many_structures_lowers_confidence():
    r = induce(["A-1", "AB22", "A_3_X", "9-Z"])
    assert r.confidence == "low"


def test_empty_input_is_handled():
    r = induce([])
    assert not r.ok
    assert r.regex == ""


def test_whitespace_only_input_is_handled():
    assert not induce(["  ", ""]).ok


def test_word_boundary_added_for_alnum_edges():
    assert induce(["ABC123", "DEF456"]).regex.startswith(r"\b")
    assert induce(["ABC123", "DEF456"]).regex.endswith(r"\b")
