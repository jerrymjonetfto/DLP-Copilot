"""SCM 方言校验器测试。

用例围绕一个核心事实:LLM 默认生成 PCRE,而 SCM 只支持 PCRE 的一个小子集。
这些测试就是在钉死"哪些 LLM 常见输出必须被拦下"。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.scm_dialect import (  # noqa: E402
    autofix,
    validate_expression_set,
    validate_regex,
)


def codes(result):
    return {f.code for f in result.findings}


# --- LLM 典型翻车场景 ---------------------------------------------------

def test_lowercase_w_is_rejected():
    """LLM 写 API key 检测几乎必然用 \\w —— SCM 不支持。"""
    r = validate_regex(r"sk-[a-zA-Z0-9]{20}\w+")
    assert not r.ok
    assert "E_LOWERCASE_W" in codes(r)


def test_lookahead_is_rejected():
    """密码强度/上下文约束场景 LLM 爱用前瞻断言。"""
    r = validate_regex(r"(?=.*[A-Z])(?=.*\d)[A-Za-z\d]{8,}")
    assert not r.ok
    assert "E_LOOKAHEAD" in codes(r)


def test_lookbehind_is_rejected():
    r = validate_regex(r"(?<=Bearer )[A-Za-z0-9._-]+")
    assert not r.ok
    assert "E_LOOKBEHIND" in codes(r)


def test_lazy_quantifier_is_rejected():
    """LLM 提取引号内内容时常写 .*? """
    r = validate_regex(r'"password"\s*:\s*".*?"')
    assert not r.ok
    assert "E_LAZY_QUANTIFIER" in codes(r)


def test_backreference_is_rejected():
    r = validate_regex(r"(\d{4})-\1")
    assert not r.ok
    assert "E_BACKREFERENCE" in codes(r)


def test_named_group_is_rejected():
    r = validate_regex(r"(?P<area>\d{3})-(?P<num>\d{4})")
    assert not r.ok
    assert "E_NAMED_GROUP" in codes(r)


def test_unsupported_inline_flag_is_rejected():
    r = validate_regex(r"(?im)confidential")
    assert not r.ok
    assert "E_UNSUPPORTED_FLAG" in codes(r)


def test_posix_class_is_rejected():
    r = validate_regex(r"[[:alpha:]]{5,}")
    assert not r.ok
    assert "E_POSIX_CLASS" in codes(r)


def test_unicode_property_is_rejected():
    r = validate_regex(r"\p{Han}{2,4}")
    assert not r.ok
    assert "E_UNICODE_PROPERTY" in codes(r)


# --- 合法的 SCM 方言应当通过 -------------------------------------------

def test_china_id_card_passes():
    """中国身份证号:纯粹用支持的构造写成,应当无 error。"""
    r = validate_regex(r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]")
    assert r.ok, r.report()


def test_bank_card_passes():
    r = validate_regex(r"\b[456]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b")
    assert r.ok, r.report()


def test_case_insensitive_flag_is_accepted():
    r = validate_regex(r"(?i)internal use only")
    assert r.ok, r.report()
    assert "W_CASE_SENSITIVE" not in codes(r)


# --- 方言语义陷阱 -------------------------------------------------------

def test_uppercase_W_warns_about_inverted_semantics():
    """SCM 文档把 \\W 定义为 word character,与 PCRE 相反,必须提示。"""
    r = validate_regex(r"\W{6,}")
    assert r.ok  # 是支持的构造,不报 error
    assert "W_UPPERCASE_W_SEMANTICS" in codes(r)


def test_case_sensitivity_is_warned():
    """默认大小写敏感,含字面字母又没写 (?i) 的必须提醒。"""
    r = validate_regex(r"Confidential")
    assert r.ok
    assert "W_CASE_SENSITIVE" in codes(r)


def test_escape_only_pattern_does_not_trigger_case_warning():
    """\\d 里的 d 不能被误判成字面字母。"""
    r = validate_regex(r"\d{3}-\d{4}")
    assert "W_CASE_SENSITIVE" not in codes(r)


# --- 性能与回溯 ---------------------------------------------------------

def test_nested_quantifier_warns():
    r = validate_regex(r"(a+)+b")
    assert "W_CATASTROPHIC_BACKTRACKING" in codes(r)


def test_broad_wildcard_warns():
    r = validate_regex(r"SSN.*\d{9}")
    assert "W_BROAD_WILDCARD" in codes(r)


# --- 结构性约束 ---------------------------------------------------------

def test_expression_set_line_limit():
    results = validate_expression_set([r"\d{4}"] * 101)
    assert "E_TOO_MANY_EXPRESSIONS" in codes(results[0])


def test_unclosed_class_is_caught_with_precise_code():
    """扫描器自己就能定位未闭合字符类,比笼统的语法错误更有用。"""
    r = validate_regex(r"[a-z")
    assert not r.ok
    assert "E_UNCLOSED_CLASS" in codes(r)


def test_compile_fallback_catches_structural_errors():
    """方言扫描不检查分组配对,这类结构错误由 re.compile 兜底。"""
    r = validate_regex(r"(abc")
    assert not r.ok
    assert "E_SYNTAX" in codes(r)


def test_empty_pattern_is_rejected():
    assert not validate_regex("").ok


# --- 自动修复 -----------------------------------------------------------

def test_autofix_expands_lowercase_w():
    fixed, notes = autofix(r"token=\w{32}")
    assert r"\w" not in fixed
    assert "[a-zA-Z0-9_]" in fixed
    assert notes
    assert validate_regex(fixed).ok


def test_autofix_converts_noncapturing_group():
    fixed, notes = autofix(r"(?:foo|bar)\d+")
    assert "(?:" not in fixed
    assert validate_regex(fixed).ok
    assert notes


def test_autofix_is_noop_on_clean_pattern():
    src = r"\d{3}-\d{2}-\d{4}"
    fixed, notes = autofix(src)
    assert fixed == src
    assert not notes


# --- 回归:嵌套量词的边界情况 -------------------------------------------

def test_optional_group_with_inner_range_quantifier_warns():
    """(.{0,20})? 是 LLM 极常见写法,外层 ? 同样制造冗余回溯路径。"""
    r = validate_regex(r"aws(.{0,20})?[0-9a-zA-Z]{40}")
    assert "W_CATASTROPHIC_BACKTRACKING" in codes(r)


def test_fixed_repetition_group_does_not_warn():
    """{n} 是固定次数,无匹配歧义,(a{3})+ 不该被误报。"""
    r = validate_regex(r"(a{3})+")
    assert "W_CATASTROPHIC_BACKTRACKING" not in codes(r)


def test_quantifier_inside_character_class_is_not_inner_quantifier():
    """字符类里的 * + 是字面字符,不构成嵌套量词。"""
    r = validate_regex(r"([+*])+")
    assert "W_CATASTROPHIC_BACKTRACKING" not in codes(r)


# --- 回归:大小写提醒的精度 ---------------------------------------------

def test_char_class_covering_both_cases_does_not_warn():
    """[\\dXx] 已显式覆盖大小写,不需要再提示 (?i)。"""
    r = validate_regex(r"\d{17}[\dXx]")
    assert "W_CASE_SENSITIVE" not in codes(r)


def test_char_class_range_does_not_warn():
    """[A-Z] 是范围而非字面关键词。"""
    r = validate_regex(r"[A-Z]{2}\d{6}")
    assert "W_CASE_SENSITIVE" not in codes(r)


def test_literal_keyword_still_warns():
    r = validate_regex(r"password\s*=")
    assert "W_CASE_SENSITIVE" in codes(r)
    assert any("password" in f.message for f in r.findings)
