"""SCM (Palo Alto Enterprise DLP) 正则方言规格与校验器。

规格来源(官方文档,抓取于 2026-09-07):
  Configure Regular Expressions
  https://docs.paloaltonetworks.com/enterprise-dlp/administration/configure-enterprise-dlp
    /create-an-enterprise-dlp-data-pattern/configure-regular-expressions

官方声明支持的构造(全集,除此之外一律视为未声明):
    .  \\  \\b  \\d  \\s  \\W  \\D  \\S  [ ]  ^  $  +  ?  *  (?i)  ( )  (?u)  |
官方声明支持的量词:
    *  +  ?  {n}  {n,}  {n,m}

三个必须知道的方言陷阱:
  1. \\W 在官方文档中定义为 "Any word character (a-z, A-Z, 0-9)" —— 与 PCRE 相反。
     PCRE 中 \\W 是"非"单词字符。小写 \\w 根本不在支持列表内。
  2. 正则默认大小写敏感,必须显式写 (?i)。
  3. 引擎是 NFA + 回溯(官方明确说明会 backtrace 尝试其它分支),
     因此嵌套量词会带来灾难性回溯风险。

设计原则:白名单。凡是官方未声明支持的构造,一律报告。
宁可多报一条 warning,也不要让一条静默失效的规则进生产。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

# --- 官方声明的规格常量 -------------------------------------------------

MAX_EXPRESSION_LINES = 100          # 每个 data pattern 最多 100 行表达式
WEIGHT_MIN, WEIGHT_MAX = -9999, 9999  # 加权表达式分数范围
PROXIMITY_DISTANCE_MIN = 1
PROXIMITY_DISTANCE_MAX = 1000
PROXIMITY_DISTANCE_DEFAULT = 200

SUPPORTED_ESCAPES = {
    "\\": "转义下一个字符",
    "b": "任意单词边界",
    "d": "任意数字 (0-9)",
    "s": "任意空白字符",
    "W": "任意单词字符 (a-z, A-Z, 0-9) —— 注意:与 PCRE 语义相反",
    "D": "非数字",
    "S": "非空白字符",
}

SUPPORTED_INLINE_FLAGS = {"i", "u"}

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"


@dataclass
class Finding:
    """一条校验发现。"""

    severity: str
    code: str
    message: str
    position: Optional[int] = None
    snippet: Optional[str] = None
    suggestion: Optional[str] = None

    def __str__(self) -> str:
        loc = f" @{self.position}" if self.position is not None else ""
        snip = f" [{self.snippet}]" if self.snippet else ""
        return f"{self.severity.upper()} {self.code}{loc}{snip}: {self.message}"


@dataclass
class ValidationResult:
    """校验结果。ok 为 False 表示存在 error 级问题,不应下发到 SCM。"""

    pattern: str
    findings: List[Finding] = field(default_factory=list)

    @property
    def errors(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == SEVERITY_ERROR]

    @property
    def warnings(self) -> List[Finding]:
        return [f for f in self.findings if f.severity == SEVERITY_WARNING]

    @property
    def ok(self) -> bool:
        return not self.errors

    def report(self) -> str:
        if not self.findings:
            return "OK — 未发现与 SCM 方言冲突的构造。"
        return "\n".join(str(f) for f in self.findings)


class _Scanner:
    """按字符扫描正则,维护字符类/转义状态,识别未声明支持的构造。"""

    def __init__(self, pattern: str) -> None:
        self.p = pattern
        self.n = len(pattern)
        self.findings: List[Finding] = []
        # 记录每个组开始的位置,用于嵌套量词(ReDoS)检测
        self.group_starts: List[int] = []

    def add(
        self,
        severity: str,
        code: str,
        message: str,
        pos: int,
        snippet: str,
        suggestion: Optional[str] = None,
    ) -> None:
        self.findings.append(
            Finding(severity, code, message, pos, snippet, suggestion)
        )

    def scan(self) -> List[Finding]:
        i = 0
        in_class = False
        while i < self.n:
            c = self.p[i]

            if c == "\\":
                i = self._handle_escape(i, in_class)
                continue

            if in_class:
                if c == "]":
                    in_class = False
                elif self.p.startswith("[:", i):
                    end = self.p.find(":]", i)
                    if end != -1:
                        self.add(
                            SEVERITY_ERROR,
                            "E_POSIX_CLASS",
                            "POSIX 字符类不在 SCM 支持列表中,请展开为显式字符范围。",
                            i,
                            self.p[i : end + 2],
                            suggestion="例如 [:alpha:] → a-zA-Z",
                        )
                        i = end + 2
                        continue
                i += 1
                continue

            if c == "[":
                in_class = True
                i += 1
                # 紧跟的 ^ 是取反,属于支持范围
                if i < self.n and self.p[i] == "^":
                    i += 1
                continue

            if c == "(":
                i = self._handle_group(i)
                continue

            if c == ")":
                if self.group_starts:
                    self.group_starts.pop()
                i += 1
                self._check_nested_quantifier(i)
                continue

            if c in "*+?":
                i = self._handle_quantifier(i)
                continue

            if c == "{":
                i = self._handle_brace_quantifier(i)
                continue

            i += 1

        if in_class:
            self.add(
                SEVERITY_ERROR,
                "E_UNCLOSED_CLASS",
                "字符类未闭合,缺少 ]。",
                self.n - 1,
                self.p[-10:],
            )
        return self.findings

    # --- 转义处理 -------------------------------------------------------

    def _handle_escape(self, i: int, in_class: bool) -> int:
        if i + 1 >= self.n:
            self.add(
                SEVERITY_ERROR,
                "E_TRAILING_BACKSLASH",
                "正则以孤立的反斜杠结尾。",
                i,
                "\\",
            )
            return i + 1

        nxt = self.p[i + 1]
        snippet = "\\" + nxt

        if nxt.isdigit() and nxt != "0":
            self.add(
                SEVERITY_ERROR,
                "E_BACKREFERENCE",
                "反向引用不在 SCM 支持列表中,该表达式很可能被拒绝或静默失效。",
                i,
                snippet,
                suggestion="将被引用的内容改写为显式重复,或拆成多条表达式。",
            )
            return i + 2

        if nxt == "w":
            self.add(
                SEVERITY_ERROR,
                "E_LOWERCASE_W",
                "\\w 不在 SCM 支持列表中。SCM 用大写 \\W 表示单词字符"
                "(a-z, A-Z, 0-9,不含下划线),语义与 PCRE 相反。",
                i,
                snippet,
                suggestion="改写为显式字符类 [a-zA-Z0-9_],语义最明确。",
            )
            return i + 2

        if nxt == "W":
            self.add(
                SEVERITY_WARNING,
                "W_UPPERCASE_W_SEMANTICS",
                "SCM 官方文档将 \\W 定义为『单词字符 (a-z, A-Z, 0-9)』,"
                "与 PCRE 的『非单词字符』相反。请确认这是你要的语义。",
                i,
                snippet,
                suggestion="若想表达『非单词字符』,改用 [^a-zA-Z0-9]。",
            )
            return i + 2

        if nxt in "AZzG":
            self.add(
                SEVERITY_ERROR,
                "E_UNSUPPORTED_ANCHOR",
                f"锚点 \\{nxt} 不在 SCM 支持列表中。",
                i,
                snippet,
                suggestion="使用 ^ 或 $ 表示行首/行尾。",
            )
            return i + 2

        if nxt in "pP":
            end = self.p.find("}", i)
            self.add(
                SEVERITY_ERROR,
                "E_UNICODE_PROPERTY",
                "Unicode 属性类 \\p{...} 不在 SCM 支持列表中。",
                i,
                self.p[i : end + 1] if end != -1 else snippet,
                suggestion="展开为显式字符范围。",
            )
            return end + 1 if end != -1 else i + 2

        if nxt == "B":
            self.add(
                SEVERITY_WARNING,
                "W_UNDECLARED_ESCAPE",
                "\\B(非单词边界)未出现在官方支持列表中,行为未定义。",
                i,
                snippet,
            )
            return i + 2

        if nxt in "xuU":
            self.add(
                SEVERITY_WARNING,
                "W_UNDECLARED_ESCAPE",
                f"十六进制/Unicode 转义 \\{nxt} 未出现在官方支持列表中。",
                i,
                snippet,
                suggestion="改用字面字符或显式字符类。",
            )
            return i + 2

        if nxt in "ntrfv0":
            self.add(
                SEVERITY_WARNING,
                "W_UNDECLARED_ESCAPE",
                f"控制字符转义 \\{nxt} 未出现在官方支持列表中,"
                "建议用 \\s 或字面量替代后实测确认。",
                i,
                snippet,
            )
            return i + 2

        # 其余为转义字面量(如 \. \/ \- \$),属于 \\ "转义下一个字符" 的支持范围
        return i + 2

    # --- 分组处理 -------------------------------------------------------

    def _handle_group(self, i: int) -> int:
        rest = self.p[i:]

        checks = [
            ("(?=", SEVERITY_ERROR, "E_LOOKAHEAD", "前瞻断言 (?=...)"),
            ("(?!", SEVERITY_ERROR, "E_LOOKAHEAD", "否定前瞻断言 (?!...)"),
            ("(?<=", SEVERITY_ERROR, "E_LOOKBEHIND", "后顾断言 (?<=...)"),
            ("(?<!", SEVERITY_ERROR, "E_LOOKBEHIND", "否定后顾断言 (?<!...)"),
            ("(?>", SEVERITY_ERROR, "E_ATOMIC_GROUP", "原子组 (?>...)"),
            ("(?#", SEVERITY_ERROR, "E_INLINE_COMMENT", "内联注释 (?#...)"),
            ("(?(", SEVERITY_ERROR, "E_CONDITIONAL", "条件表达式 (?(...)...)"),
            ("(?P<", SEVERITY_ERROR, "E_NAMED_GROUP", "命名捕获组 (?P<name>...)"),
            ("(?P=", SEVERITY_ERROR, "E_NAMED_BACKREF", "命名反向引用 (?P=name)"),
        ]
        for prefix, sev, code, label in checks:
            if rest.startswith(prefix):
                self.add(
                    sev,
                    code,
                    f"{label} 不在 SCM 支持列表中。SCM 的 NFA 引擎不保证支持零宽断言,"
                    "该表达式很可能被拒绝或静默不匹配。",
                    i,
                    prefix,
                    suggestion="改用 proximity keyword(邻近关键词)表达上下文约束,"
                    "这是 SCM 中零宽断言的正确替代方案。",
                )
                self.group_starts.append(i)
                return i + len(prefix)

        # 命名组的另一种写法 (?<name>...)
        m = re.match(r"\(\?<[A-Za-z_]", rest)
        if m:
            self.add(
                SEVERITY_ERROR,
                "E_NAMED_GROUP",
                "命名捕获组 (?<name>...) 不在 SCM 支持列表中。",
                i,
                rest[: m.end()],
                suggestion="改用普通分组 ( )。",
            )
            self.group_starts.append(i)
            return i + m.end()

        if rest.startswith("(?:"):
            self.add(
                SEVERITY_WARNING,
                "W_NONCAPTURING_GROUP",
                "非捕获组 (?:...) 未出现在官方支持列表中(文档只列了 ( ))。"
                "多数情况下可直接改为普通分组。",
                i,
                "(?:",
                suggestion="改为 ( ),SCM 的分组不区分捕获与否。",
            )
            self.group_starts.append(i)
            return i + 3

        # 内联 flag,如 (?i) (?u) (?im) (?s)
        m = re.match(r"\(\?([a-zA-Z]+)\)", rest)
        if m:
            flags = m.group(1)
            bad = [f for f in flags if f not in SUPPORTED_INLINE_FLAGS]
            if bad:
                self.add(
                    SEVERITY_ERROR,
                    "E_UNSUPPORTED_FLAG",
                    f"内联标志 ({', '.join(bad)}) 不在 SCM 支持列表中,"
                    f"仅支持 (?i) 和 (?u)。",
                    i,
                    m.group(0),
                )
            return i + m.end()

        if rest.startswith("(?"):
            self.add(
                SEVERITY_ERROR,
                "E_UNKNOWN_GROUP_CONSTRUCT",
                "未识别的 (? 开头分组构造,不在 SCM 支持列表中。",
                i,
                rest[:4],
            )
            self.group_starts.append(i)
            return i + 2

        self.group_starts.append(i)
        return i + 1

    # --- 量词处理 -------------------------------------------------------

    def _handle_quantifier(self, i: int) -> int:
        c = self.p[i]
        nxt = self.p[i + 1] if i + 1 < self.n else ""

        if nxt == "?":
            self.add(
                SEVERITY_ERROR,
                "E_LAZY_QUANTIFIER",
                f"惰性量词 {c}? 不在 SCM 支持列表中(官方仅列出 * + ? {{n}} {{n,}} {{n,m}})。",
                i,
                c + nxt,
                suggestion="改用否定字符类实现非贪婪效果,"
                '例如 ".*?" 改为 "[^"]*"。',
            )
            return i + 2

        if nxt == "+":
            self.add(
                SEVERITY_ERROR,
                "E_POSSESSIVE_QUANTIFIER",
                f"占有量词 {c}+ 不在 SCM 支持列表中。",
                i,
                c + nxt,
            )
            return i + 2

        # 检测 .* / .+ 这类过于宽泛的模式
        if i > 0 and self.p[i - 1] == "." and c in "*+":
            self.add(
                SEVERITY_WARNING,
                "W_BROAD_WILDCARD",
                f".{c} 会在 NFA 回溯引擎上产生大量候选路径,"
                "官方明确警告正则代价高昂,建议收窄。",
                i - 1,
                "." + c,
                suggestion="改用否定字符类,如 [^,]* 或 [^\\s]+。",
            )

        return i + 1

    def _handle_brace_quantifier(self, i: int) -> int:
        m = re.match(r"\{(\d*)(,?)(\d*)\}", self.p[i:])
        if not m:
            # 不是量词,是字面的 {
            return i + 1
        end = i + m.end()
        if end < self.n and self.p[end] in "?+":
            self.add(
                SEVERITY_ERROR,
                "E_LAZY_QUANTIFIER",
                f"惰性/占有量词 {m.group(0)}{self.p[end]} 不在 SCM 支持列表中。",
                i,
                m.group(0) + self.p[end],
            )
            return end + 1
        self._check_nested_quantifier(end, brace=m.group(0))
        return end

    def _check_nested_quantifier(self, pos: int, brace: str = "") -> None:
        """检测 (a+)+ / (a*)* 这类嵌套量词 —— NFA 回溯引擎的灾难性回溯来源。"""
        if pos >= self.n:
            return
        outer = self.p[pos]
        # ? 也算外层量词:(.{0,20})? 是 LLM 极常见的写法,同样制造冗余回溯路径
        if outer not in "*+?{":
            return
        # 找到刚闭合的这个组的内容
        if not brace and self.p[pos - 1] != ")":
            return
        depth = 0
        start = -1
        for j in range(pos - 1, -1, -1):
            if self.p[j] == ")" and (j == 0 or self.p[j - 1] != "\\"):
                depth += 1
            elif self.p[j] == "(" and (j == 0 or self.p[j - 1] != "\\"):
                depth -= 1
                if depth == 0:
                    start = j
                    break
        if start == -1:
            return
        inner = self.p[start : pos]
        # 判断内层是否也含量词。先剥掉转义和字符类,避免 \* 或 [+*] 造成误判。
        bare = re.sub(r"\[[^\]]*\]", "", re.sub(r"\\.", "", inner))
        # {n} 固定次数不产生匹配歧义,(a{3})+ 是安全的;只有含逗号的范围量词才算。
        has_inner_quantifier = bool(
            re.search(r"[*+]", bare) or re.search(r"\{\d*,\d*\}", bare)
        )
        if has_inner_quantifier:
            self.add(
                SEVERITY_WARNING,
                "W_CATASTROPHIC_BACKTRACKING",
                "嵌套量词:外层量词作用在一个内部已含量词的分组上。"
                "SCM 使用 NFA 回溯引擎,这类模式在长输入上可能引发指数级回溯,"
                "拖垮检测性能甚至导致漏检。",
                start,
                self.p[start : min(pos + 1, self.n)],
                suggestion="重写为无歧义的形式,例如 (a+)+ → a+。",
            )


def validate_regex(pattern: str) -> ValidationResult:
    """校验单条正则是否符合 SCM Enterprise DLP 方言。"""
    result = ValidationResult(pattern=pattern)

    if not pattern or not pattern.strip():
        result.findings.append(
            Finding(SEVERITY_ERROR, "E_EMPTY", "正则为空。")
        )
        return result

    # 1. 方言白名单扫描优先。
    #    Python 的语法集既不是 SCM 的超集也不是子集:\\p{...}、原子组 (?>、
    #    占有量词等构造 Python 自己也不支持,若先 re.compile 会把它们统一
    #    吞成一条笼统的语法错误,丢掉精确的方言诊断和修复建议。
    result.findings.extend(_Scanner(pattern).scan())

    # 2. 方言层面干净时,再用 Python 引擎兜底查结构性问题(括号/量词配对)。
    if not result.errors:
        try:
            re.compile(pattern)
        except re.error as exc:
            result.findings.append(
                Finding(
                    SEVERITY_ERROR,
                    "E_SYNTAX",
                    f"正则语法本身不合法:{exc}",
                    getattr(exc, "pos", None),
                )
            )
            return result

    # 3. 大小写敏感提醒
    words = _literal_words(pattern)
    if "(?i)" not in pattern and words:
        result.findings.append(
            Finding(
                SEVERITY_WARNING,
                "W_CASE_SENSITIVE",
                f"SCM 正则默认大小写敏感,该表达式含字面关键词 "
                f"{'、'.join(repr(w) for w in words[:3])} 但未声明 (?i)。",
                0,
                pattern[:20],
                suggestion=f"(?i){pattern}",
            )
        )

    return result


def _literal_words(pattern: str) -> List[str]:
    """提取正则中的字面单词。

    只有『像关键词』的连续字母才值得提示大小写,因此要剥掉:
      - 转义序列(\\d 里的 d 不是字面字母)
      - 字符类内容([\\dXx] 已经显式覆盖了大小写,不需要 (?i))
      - 内联标志((?i) 自身的 i)
    """
    s = re.sub(r"\\.", "", pattern)
    s = re.sub(r"\[[^\]]*\]", "", s)
    s = re.sub(r"\(\?[a-zA-Z]+\)", "", s)
    return re.findall(r"[A-Za-z]{2,}", s)


def validate_expression_set(patterns: List[str]) -> List[ValidationResult]:
    """校验一个 data pattern 下的整组表达式(SCM 上限 100 行)。"""
    results = [validate_regex(p) for p in patterns]
    if len(patterns) > MAX_EXPRESSION_LINES:
        results[0].findings.insert(
            0,
            Finding(
                SEVERITY_ERROR,
                "E_TOO_MANY_EXPRESSIONS",
                f"表达式共 {len(patterns)} 行,超过 SCM 上限 "
                f"{MAX_EXPRESSION_LINES} 行。",
            ),
        )
    return results


def autofix(pattern: str) -> tuple[str, List[str]]:
    """对可以确定性修复的方言问题做自动改写。

    只处理语义无歧义的情况;零宽断言等需要人工重新设计的,不碰。
    返回 (改写后的正则, 改动说明列表)。
    """
    notes: List[str] = []
    fixed = pattern

    if re.search(r"(?<!\\)\\w", fixed):
        fixed = re.sub(r"(?<!\\)\\w", "[a-zA-Z0-9_]", fixed)
        notes.append("\\w → [a-zA-Z0-9_](SCM 不支持 \\w,展开为显式字符类)")

    if "(?:" in fixed:
        fixed = fixed.replace("(?:", "(")
        notes.append("(?: → ((SCM 分组不区分捕获,非捕获组未在支持列表)")

    return fixed, notes
