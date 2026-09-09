"""模式库自洽性测试。

模式库是要直接下发到客户生产环境的,三条红线:
  1. 每条正则本身必须通过 SCM 方言校验(否则库在自打嘴巴)
  2. 每条正样例必须被匹配到(否则规则漏检)
  3. 每条负样例必须不被匹配(否则规则误报)
"""

import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.pattern_library import LIBRARY  # noqa: E402
from core.scm_dialect import validate_regex  # noqa: E402

IDS = [p.id for p in LIBRARY]


@pytest.mark.parametrize("p", LIBRARY, ids=IDS)
def test_pattern_passes_scm_dialect(p):
    """模式库自身不能违反它要执行的方言规则。"""
    r = validate_regex(p.regex)
    assert r.ok, f"{p.id} 违反 SCM 方言:\n{r.report()}"


@pytest.mark.parametrize("p", LIBRARY, ids=IDS)
def test_positive_samples_match(p):
    assert p.positive_samples, f"{p.id} 缺少正样例"
    rx = re.compile(p.regex)
    for s in p.positive_samples:
        assert rx.search(s), f"{p.id} 漏检正样例:{s!r}"


@pytest.mark.parametrize("p", LIBRARY, ids=IDS)
def test_negative_samples_do_not_match(p):
    rx = re.compile(p.regex)
    for s in p.negative_samples:
        assert not rx.search(s), f"{p.id} 误报负样例:{s!r}"


@pytest.mark.parametrize("p", LIBRARY, ids=IDS)
def test_pattern_has_proximity_keywords(p):
    """只给正则不给邻近关键词,客户上生产会被误报淹没。"""
    assert p.proximity_keywords, f"{p.id} 未提供 proximity keywords"


@pytest.mark.parametrize("p", LIBRARY, ids=IDS)
def test_proximity_distance_is_valid(p):
    """SCM 约束:distance 必须 >= 最长邻近关键词长度 + 1,且在 1..1000。"""
    longest = max((len(k) for k in p.proximity_keywords), default=0)
    assert 1 <= p.proximity_distance <= 1000, f"{p.id} distance 越界"
    assert p.proximity_distance >= longest + 1, (
        f"{p.id} distance={p.proximity_distance} 小于最长关键词长度+1={longest + 1}"
    )


def test_ids_are_unique():
    assert len(IDS) == len(set(IDS))


def test_keywords_present_for_matching():
    for p in LIBRARY:
        assert p.keywords, f"{p.id} 缺少匹配触发词"
