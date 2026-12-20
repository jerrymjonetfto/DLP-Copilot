"""AWS Bedrock LLM provider(路径 3 兜底)。

两个设计要点,都是为了对抗"LLM 默认生成 PCRE"这个根本问题:

1. **把方言规格写进 prompt**。模型不知道 SCM 只支持 PCRE 的一个小子集,
   尤其不知道 \\w 不可用、\\W 语义与 PCRE 相反。不说清楚,产出必然违规。

2. **校验失败后带着具体错误重试**。生成一次就交付是浪费:
   validator 已经能给出精确的错误码和修复建议,把它喂回模型,
   一到两轮就能收敛。这个闭环让弱模型也能产出可下发的正则。

即便如此,LLM 仍是最后兜底 —— 模式库和样例归纳优先,它们是确定性的。
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional

from core.scm_dialect import autofix, validate_regex

DEFAULT_MODEL_ID = "moonshotai.kimi-k2.5"
DEFAULT_REGION = "us-west-2"
MAX_REPAIR_ROUNDS = 2

# 方言规格摘要 —— 直接取自官方文档,不做转述以免引入偏差
DIALECT_BRIEF = """\
目标引擎是 Palo Alto Strata Cloud Manager (Enterprise DLP) 的正则引擎。
它**只支持** PCRE 的一个小子集,官方声明支持的构造全集如下:

  元字符:  .  \\  \\b  \\d  \\s  \\W  \\D  \\S  [ ]  ^  $  |  ( )
  量词:    *  +  ?  {n}  {n,}  {n,m}
  内联标志: (?i)  (?u)

**严禁使用**(不在支持列表内,会被拒绝或静默失效):
  - 小写 \\w —— 不支持。需要单词字符请写显式字符类 [a-zA-Z0-9_]
  - 零宽断言 (?=...) (?!...) (?<=...) (?<!...) —— 用邻近关键词表达上下文,不要用断言
  - 惰性量词 *? +? ??  —— 用否定字符类替代,例如 ".*?" 写成 "[^"]*"
  - 反向引用 \\1 \\2、命名组 (?P<x>...)、原子组 (?>...)
  - POSIX 类 [:alpha:]、Unicode 属性 \\p{...}
  - 非捕获组 (?:...) —— 直接用普通分组 ( )

注意三点:
  1. \\W 在该引擎中表示"单词字符 (a-z, A-Z, 0-9)",与 PCRE 语义**相反**。建议避免使用。
  2. 正则默认**大小写敏感**。需要忽略大小写必须显式写 (?i)。
  3. 引擎是 NFA + 回溯,禁止嵌套量词如 (a+)+,会引发灾难性回溯。
"""

_SYSTEM = f"""你是一位 DLP 正则专家。根据用户的中文需求,产出一条可直接下发到 SCM 的正则。

{DIALECT_BRIEF}

输出要求:只输出一个 JSON 对象,不要任何解释文字、不要 markdown 代码块。格式:
{{"regex": "正则本身", "name": "简短业务名称", "scm_name": "English-Pattern-Name", "proximity_keywords": ["邻近关键词1", "关键词2"]}}

name 必须描述检测对象,例如“内部项目编号”“员工工号”,不能使用“模型生成”“未命名规则”等占位名。
scm_name 必须是含义对应的简短英文名称,例如 Internal-Project-Code、Employee-ID。
只用英文字母、数字、连字符或下划线,不能含保留字 _archived_,不要使用真实样例值命名。

proximity_keywords 是出现在匹配内容附近、能提升判定置信度的词(如"身份证""卡号"),
用于压制误报,请务必给出 2-5 个。"""


@dataclass
class BedrockResult:
    regex: str = ""
    name: str = ""
    proximity_keywords: List[str] = field(default_factory=list)
    rounds: int = 0
    repair_log: List[str] = field(default_factory=list)
    error: Optional[str] = None
    scm_name: str = ""


class BedrockProvider:
    """可作为 core.generator 的 llm 参数直接传入(实例可调用)。"""

    provider_name = "Bedrock"

    def __init__(
        self,
        model_id: str = None,
        region: str = None,
        max_repair_rounds: int = MAX_REPAIR_ROUNDS,
        timeout: float = 60.0,
    ) -> None:
        self.model_id = model_id or os.environ.get("BEDROCK_MODEL_ID", DEFAULT_MODEL_ID)
        self.region = region or os.environ.get("AWS_REGION", DEFAULT_REGION)
        self.max_repair_rounds = max_repair_rounds
        self.timeout = timeout
        self._client = None

    def _client_lazy(self):
        if self._client is None:
            import boto3
            from botocore.config import Config

            self._client = boto3.client(
                "bedrock-runtime",
                region_name=self.region,
                config=Config(read_timeout=self.timeout, retries={"max_attempts": 2}),
            )
        return self._client

    def _converse(self, messages: List[dict]) -> str:
        resp = self._client_lazy().converse(
            modelId=self.model_id,
            messages=messages,
            system=[{"text": _SYSTEM}],
            inferenceConfig={"maxTokens": 800, "temperature": 0.0},
        )
        parts = resp["output"]["message"]["content"]
        return "".join(p.get("text", "") for p in parts).strip()

    @staticmethod
    def _parse(raw: str) -> dict:
        """模型常会裹上 markdown 代码块或前后缀说明,这里做容错提取。"""
        text = raw.strip()
        fence = re.search(r"```(?:json)?\s*(.+?)\s*```", text, re.S)
        if fence:
            text = fence.group(1).strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        brace = re.search(r"\{.*\}", text, re.S)
        if brace:
            try:
                return json.loads(brace.group(0))
            except json.JSONDecodeError:
                pass
        # 退化:整段当作正则
        return {"regex": text.splitlines()[0].strip() if text else ""}

    def generate_detailed(self, requirement: str) -> BedrockResult:
        """生成并在方言校验失败时带着错误重试。"""
        result = BedrockResult()
        messages = [{"role": "user", "content": [{"text": requirement}]}]

        for round_no in range(self.max_repair_rounds + 1):
            result.rounds = round_no + 1
            try:
                raw = self._converse(messages)
            except Exception as exc:
                result.error = f"{self.provider_name} 调用失败:{type(exc).__name__}: {exc}"
                return result

            parsed = self._parse(raw)
            regex = (parsed.get("regex") or "").strip()
            if not regex:
                result.error = f"模型未返回可用正则,原始输出:{raw[:200]}"
                return result

            result.regex = regex
            # 修复正则的后续轮次若漏返名称,保留前一轮的业务命名。
            for key in ("name", "scm_name"):
                value = parsed.get(key)
                if isinstance(value, str) and value.strip():
                    setattr(result, key, value.strip())
            kws = parsed.get("proximity_keywords") or []
            result.proximity_keywords = [str(k) for k in kws if str(k).strip()]

            v = validate_regex(regex)
            if v.ok:
                return result

            # 先尝试确定性自动修复,能修好就不必再花一轮模型调用
            fixed, notes = autofix(regex)
            if fixed != regex and validate_regex(fixed).ok:
                result.regex = fixed
                result.repair_log.append(f"第 {round_no + 1} 轮:自动修复 — " + "; ".join(notes))
                return result

            if round_no >= self.max_repair_rounds:
                result.repair_log.append(
                    f"第 {round_no + 1} 轮仍不合规:{[f.code for f in v.errors]}"
                )
                return result

            # 把 validator 的精确诊断喂回模型
            problems = "\n".join(
                f"- [{f.code}] {f.message}" + (f" 建议:{f.suggestion}" if f.suggestion else "")
                for f in v.errors
            )
            result.repair_log.append(
                f"第 {round_no + 1} 轮不合规:{[f.code for f in v.errors]},已反馈重试"
            )
            messages = messages + [
                {"role": "assistant", "content": [{"text": raw}]},
                {"role": "user", "content": [{"text":
                    f"上面这条正则违反了 SCM 方言限制:\n{problems}\n\n"
                    f"请修正后重新输出 JSON,只输出 JSON。"}]},
            ]

        return result

    def __call__(self, requirement: str) -> str:
        """core.generator 期望的 LlmProvider 接口。"""
        r = self.generate_detailed(requirement)
        if r.error:
            raise RuntimeError(r.error)
        return r.regex


def build_provider_from_env() -> Optional[BedrockProvider]:
    """凭证齐备时返回 provider,否则返回 None —— 让系统在无凭证时照常工作。"""
    if not (os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY")):
        return None
    return BedrockProvider()
