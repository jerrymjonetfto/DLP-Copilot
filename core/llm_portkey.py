"""经 Portkey AI Gateway 调用模型,复用现有方言校验与修复闭环。"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import List

from core.llm_bedrock import BedrockProvider, MAX_REPAIR_ROUNDS, _SYSTEM

DEFAULT_BASE_URL = "https://aigw.portkey.ai/v1"
DEFAULT_MODEL = "@openrouter/qwen/qwen3-coder-next"


def _open(request, timeout):
    # 本网络直连时 OpenAI 按来源地区拒绝(403 unsupported_country_region_territory),
    # 设置 PORTKEY_PROXY 后仅网关请求走该代理;未设置则直连。
    proxy = os.environ.get("PORTKEY_PROXY", "").strip()
    if not proxy:
        return urllib.request.urlopen(request, timeout=timeout)
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
    return urllib.request.build_opener(handler).open(request, timeout=timeout)


class PortkeyProvider(BedrockProvider):
    provider_name = "Portkey"

    def __init__(
        self,
        api_key: str,
        model_id: str = DEFAULT_MODEL,
        base_url: str = DEFAULT_BASE_URL,
        virtual_key: str = "",
        max_repair_rounds: int = MAX_REPAIR_ROUNDS,
        timeout: float = 60.0,
    ) -> None:
        if not api_key.strip():
            raise ValueError("缺少 Portkey API Key")
        super().__init__(
            model_id=model_id, max_repair_rounds=max_repair_rounds, timeout=timeout
        )
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.virtual_key = virtual_key.strip()

    def _converse(self, messages: List[dict]) -> str:
        # 修复闭环使用 Bedrock 消息格式,在传输层转换成网关的 Chat Completions 格式。
        chat = [{"role": "system", "content": _SYSTEM}]
        chat.extend({
            "role": message["role"],
            "content": "".join(part.get("text", "") for part in message["content"]),
        } for message in messages)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "DLP-Copilot/0.1",
            "Authorization": f"Bearer {self.api_key}",
            "x-portkey-api-key": self.api_key,
        }
        if self.virtual_key:
            headers["x-portkey-virtual-key"] = self.virtual_key
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(_request_body(self.model_id, chat), ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with _open(request, self.timeout) as response:
                if response.status != 200:
                    raise RuntimeError(f"网关拒绝模型请求(HTTP {response.status})")
                payload = json.load(response)
        except urllib.error.HTTPError as exc:
            # 网关错误体可能含原始请求/鉴权信息,不可将其回显到 UI 或日志。
            exc.close()
            if exc.code == 446:
                raise RuntimeError(
                    "Portkey/AIRS 围栏拦截了模型请求或响应(HTTP 446),"
                    "请在网关日志中核对该应用的安全策略"
                ) from None
            raise RuntimeError(f"网关请求失败(HTTP {exc.code})") from None
        except urllib.error.URLError:
            raise RuntimeError("无法连接 Portkey 网关,请检查网关地址和网络") from None
        except (ValueError, UnicodeError):
            raise RuntimeError("Portkey 网关返回了无效的 JSON 响应") from None

        try:
            choice = payload["choices"][0]
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise RuntimeError("Portkey 网关未返回模型文本") from None
        if choice.get("finish_reason") == "length":
            raise RuntimeError("模型输出达到 token 上限,请缩短需求后重试")
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") for part in content
                if isinstance(part, dict) and part.get("type") == "text"
            )
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("Portkey 网关未返回模型文本")
        return content.strip()


def _request_body(model_id: str, chat: list) -> dict:
    """gpt-5 / o 系列推理模型不接受自定义 temperature,token 上限字段也不同。"""
    body = {"model": model_id, "messages": chat, "stream": False}
    name = model_id.rsplit("/", 1)[-1].lower()
    if name.startswith(("gpt-5", "gpt-6", "o1", "o3", "o4")):
        # 推理 token 也计入上限,800 会在长需求或修复轮次中被耗尽。
        body.update(max_completion_tokens=4000, reasoning_effort="low")
    else:
        body.update(max_tokens=800, temperature=0.0)
    return body
