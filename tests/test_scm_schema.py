"""SCM 配置对象模型测试。规格来自客户提供的 SCM UI 截图。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.scm_schema import (  # noqa: E402
    DataProfile, ProfileCriterion, profile_for_pattern, validate_pattern_name,
)


# --- 名称校验(UI 明确写出的规则)---------------------------------------

def test_valid_names_pass():
    for n in ("PaloAlto", "China-ID", "cn_id_card", "Pattern 1", "a.b-c_d"):
        assert validate_pattern_name(n) == [], n


def test_chinese_name_is_rejected():
    """UI 只允许字母数字下划线连字符句点空格 —— 中文名会被 SCM 拒绝。
    这条很容易踩:我们的模式库里全是中文名。"""
    problems = validate_pattern_name("中国居民身份证号")
    assert problems and "中文" in problems[0]


def test_archived_reserved_word_is_rejected():
    assert any("_archived_" in p for p in validate_pattern_name("my_archived_pattern"))


def test_empty_name_is_rejected():
    assert validate_pattern_name("") != []


# --- Profile 校验 -------------------------------------------------------

def test_profile_requires_primary_criteria():
    """没有 primary criterion 的 profile 不会匹配任何内容。"""
    p = DataProfile(name="Empty")
    assert any("Primary Rule" in x for x in p.validate())


def test_valid_profile_passes():
    p = DataProfile(name="CN-PII", primary_criteria=[ProfileCriterion("cn-id-card")])
    assert p.validate() == []


def test_invalid_confidence_rejected():
    p = DataProfile(name="X", primary_criteria=[
        ProfileCriterion("p", confidence="Medium")])
    assert any("confidence" in x for x in p.validate())


def test_occurrence_any_or_positive_int():
    ok = DataProfile(name="X", primary_criteria=[ProfileCriterion("p", occurrence="3")])
    assert ok.validate() == []
    bad = DataProfile(name="X", primary_criteria=[ProfileCriterion("p", occurrence="0")])
    assert any("occurrence" in x for x in bad.validate())


def test_invalid_match_scope_rejected():
    p = DataProfile(name="X", primary_criteria=[ProfileCriterion("p")],
                    match_scope=["Body"])
    assert any("match_scope" in x for x in p.validate())


def test_empty_match_scope_rejected():
    p = DataProfile(name="X", primary_criteria=[ProfileCriterion("p")], match_scope=[])
    assert any("match_scope" in x for x in p.validate())


# --- 自动包装 -----------------------------------------------------------

def test_profile_for_pattern_is_valid_and_references_it():
    p = profile_for_pattern("cn-id-card")
    assert p.validate() == []
    assert p.referenced_patterns() == ["cn-id-card"]


def test_payload_shape():
    p = profile_for_pattern("cn-id-card")
    d = p.to_scm_payload()
    assert d["primary_rule"]["criteria"][0]["pattern_name"] == "cn-id-card"
    assert "secondary_rule" not in d
    assert d["match_scope"] == ["Content"]


# --- SCM Preview 表达式语法(实测样本:(PaloAlto > 0; High))-------------

def test_expression_matches_scm_preview_syntax():
    from core.scm_schema import profile_for_pattern
    p = profile_for_pattern("PaloAlto")
    assert p.to_expression() == "(PaloAlto > 0; High)"


def test_any_occurrence_renders_as_greater_than_zero():
    p = DataProfile(name="X", primary_criteria=[
        ProfileCriterion("Pat", occurrence="Any", confidence="High")])
    assert p.to_expression() == "(Pat > 0; High)"


def test_numeric_occurrence_renders_as_threshold():
    """『至少出现 3 次』在表达式里是 > 2。"""
    p = DataProfile(name="X", primary_criteria=[
        ProfileCriterion("Pat", occurrence="3", confidence="Low")])
    assert p.to_expression() == "(Pat > 2; Low)"


def test_multiple_criteria_joined_by_operator():
    p = DataProfile(name="X", primary_operator="OR", primary_criteria=[
        ProfileCriterion("A"), ProfileCriterion("B", confidence="Low")])
    assert p.to_expression() == "(A > 0; High) OR (B > 0; Low)"


def test_empty_secondary_matches_ui_wording():
    from core.scm_schema import profile_for_pattern
    assert profile_for_pattern("X").secondary_expression() == "No criteria defined"


def test_render_preview_contains_all_sections():
    from core.scm_schema import profile_for_pattern
    out = profile_for_pattern("PaloAlto").render_preview()
    assert "(PaloAlto > 0; High)" in out
    assert "No criteria defined" in out
    assert "Content" in out


# --- diff 语义:未指定 ≠ 删除 -------------------------------------------

def test_unspecified_field_is_not_a_deletion():
    """原样回填的 payload 不该报出任何变更 —— 假阳性会淹没真正的改动。"""
    from core.scm_client import diff_pattern
    current = {"name": "CEO", "regex": r"\d+", "proximity_keywords": ["a"],
               "proximity_distance": 200, "pattern_type": "Basic"}
    proposed = {"name": "CEO", "regex": r"\d+", "proximity_keywords": ["a"],
                "proximity_distance": 200}  # 没写 pattern_type
    assert not diff_pattern(current, proposed).has_changes


def test_real_change_still_detected():
    from core.scm_client import diff_pattern
    d = diff_pattern({"name": "X", "regex": "a"}, {"name": "X", "regex": "b"})
    assert d.change == "modified"
    assert d.fields[0].field == "regex"


def test_normalize_flattens_dlp_structure():
    """DLP API 把正则藏在 matching_rules.regexes[],不拍平 diff 会全错。"""
    from core.scm_client import normalize_dlp_pattern
    n = normalize_dlp_pattern({
        "name": "CEO", "id": "abc", "version": 4, "type": "custom",
        "matching_rules": {
            "regexes": [{"regex": "(?i)CEO", "weight": 1}],
            "proximity_keywords": ["ceo"], "proximity_distance": 1000},
    })
    assert n["regex"] == "(?i)CEO"
    assert n["proximity_keywords"] == ["ceo"]
    assert n["proximity_distance"] == 1000
    assert n["pattern_type"] == "Basic"
    assert n["_id"] == "abc"


def test_normalize_detects_weighted():
    from core.scm_client import normalize_dlp_pattern
    n = normalize_dlp_pattern({"name": "W", "matching_rules": {
        "regexes": [{"regex": "a", "weight": 5}]}})
    assert n["pattern_type"] == "Weighted"


def test_normalize_handles_none():
    from core.scm_client import normalize_dlp_pattern
    assert normalize_dlp_pattern(None) is None


# --- 软删除:已归档对象不得污染配置决策 ---------------------------------

def test_archived_marker_is_reserved_in_names():
    """DELETE 会把对象改名为 <name>_archived_<时间戳>,
    所以用户自己起的名字里不能含这个标记。"""
    assert validate_pattern_name("my_archived_pattern") != []


class _FakeClient:
    """只验证过滤逻辑,不触碰网络。"""

    def __init__(self, patterns):
        self._p = patterns

    def list_data_patterns(self, limit=500):
        return self._p


def test_deleted_patterns_are_filtered_out():
    from core.scm_client import LiveScmClient
    rows = [
        {"name": "CEO", "type": "custom", "status": "active"},
        {"name": "old_archived_20260909", "type": "custom", "status": "deleted"},
        {"name": "Predef", "type": "predefined", "status": "active"},
    ]
    c = LiveScmClient.__new__(LiveScmClient)
    c.list_data_patterns = lambda limit=500: rows
    assert [p["name"] for p in c.list_custom_patterns()] == ["CEO"]
    assert len(c.list_custom_patterns(include_deleted=True)) == 2


def test_get_pattern_ignores_deleted():
    """匹配到已归档对象会让 push 误走 PUT 去更新一个已删除的 pattern。"""
    from core.scm_client import LiveScmClient
    c = LiveScmClient.__new__(LiveScmClient)
    c.list_data_patterns = lambda: [
        {"name": "X", "id": "1", "status": "deleted"},
    ]
    assert c.get_data_pattern("X") is None
