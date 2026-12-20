"""验证网关传输、方言修复和 API 接入;所有模型响应均为本地模拟。"""

import io
import json
import sys
import urllib.error

import pytest
from fastapi.testclient import TestClient

from core.config import Settings, get_settings
from core.llm_portkey import DEFAULT_MODEL, PortkeyProvider


GOOD = {
    "regex": r"ZXQ-\d{4}-\d{6}", "name": "内部编号", "scm_name": "Internal-Code",
    "proximity_keywords": ["编号", "内部"],
}


def mock_gateway(monkeypatch, *outputs, finish_reason="stop", status=200):
    monkeypatch.delenv("PORTKEY_PROXY", raising=False)
    calls = []
    pending = iter(outputs)

    def send(request, timeout):
        calls.append(request)
        output = next(pending)
        body = output if isinstance(output, dict) else {
            "choices": [{"message": {"content": output}, "finish_reason": finish_reason}]
        }
        response = io.BytesIO(json.dumps(body).encode())
        response.status = status
        return response

    monkeypatch.setattr("core.llm_portkey.urllib.request.urlopen", send)
    return calls


def test_gateway_routing_and_structured_result(monkeypatch):
    calls = mock_gateway(monkeypatch, json.dumps(GOOD, ensure_ascii=False))
    result = PortkeyProvider(api_key="test-gateway-key", base_url="https://gateway.example/v1/").generate_detailed("检测内部编号")
    assert result.error is None
    assert result.regex == GOOD["regex"]
    assert result.name == GOOD["name"]
    assert result.scm_name == GOOD["scm_name"]
    assert result.proximity_keywords == GOOD["proximity_keywords"]
    request = calls[0]
    assert request.full_url == "https://gateway.example/v1/chat/completions"
    assert request.get_header("X-portkey-api-key") == "test-gateway-key"
    assert request.get_header("User-agent") == "DLP-Copilot/0.1"
    assert request.get_header("X-portkey-virtual-key") is None
    body = json.loads(request.data)
    assert body["model"] == DEFAULT_MODEL
    assert body["messages"][0]["role"] == "system"
    assert "严禁使用" in body["messages"][0]["content"]
    assert body["messages"][1] == {"role": "user", "content": "检测内部编号"}
    assert body["max_tokens"] > 0 and body["stream"] is False


def test_dialect_errors_are_sent_back_for_repair(monkeypatch):
    bad = {**GOOD, "regex": r"(?<=ZXQ-)\d{6}"}
    calls = mock_gateway(monkeypatch, json.dumps(bad), json.dumps(GOOD))
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert result.error is None and result.rounds == 2
    assert result.regex == GOOD["regex"] and result.repair_log
    messages = json.loads(calls[1].data)["messages"]
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "user"]
    assert messages[2]["content"] == json.dumps(bad)
    assert "违反了 SCM 方言限制" in messages[3]["content"]


def test_repair_preserves_names_when_later_response_omits_them(monkeypatch):
    bad = {**GOOD, "regex": r"(?<=ZXQ-)\d{6}"}
    mock_gateway(monkeypatch, json.dumps(bad), json.dumps({"regex": GOOD["regex"]}))
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert result.error is None and result.rounds == 2
    assert result.name == GOOD["name"] and result.scm_name == GOOD["scm_name"]


def test_deterministic_autofix_does_not_call_model_again(monkeypatch):
    calls = mock_gateway(monkeypatch, json.dumps({**GOOD, "regex": r"ZXQ-\w{6}"}))
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert result.error is None and result.rounds == 1
    assert r"\w" not in result.regex and result.repair_log
    assert len(calls) == 1


def test_http_failure_does_not_expose_gateway_credentials(monkeypatch):
    def reject(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 403, "denied", {}, io.BytesIO(b"test-secret-key"))

    monkeypatch.setattr("core.llm_portkey.urllib.request.urlopen", reject)
    result = PortkeyProvider(api_key="test-secret-key").generate_detailed("检测内部编号")
    assert "Portkey" in result.error and "403" in result.error
    assert "test-secret-key" not in result.error
    assert not result.regex


@pytest.mark.parametrize("body,status", [({"choices": []}, 200), ({"error": "blocked"}, 246)])
def test_invalid_or_blocked_response_fails_closed(monkeypatch, body, status):
    mock_gateway(monkeypatch, body, status=status)
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert result.error and not result.regex


def test_airs_block_is_explained_without_bypassing_the_guardrail(monkeypatch):
    calls = []

    def reject(request, timeout):
        calls.append(request)
        raise urllib.error.HTTPError(request.full_url, 446, "blocked", {}, io.BytesIO(b"private gateway details"))

    monkeypatch.setattr("core.llm_portkey.urllib.request.urlopen", reject)
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert "AIRS" in result.error and "446" in result.error
    assert "private gateway details" not in result.error
    assert not result.regex and len(calls) == 1


def test_truncated_model_output_is_rejected(monkeypatch):
    mock_gateway(monkeypatch, json.dumps(GOOD), finish_reason="length")
    result = PortkeyProvider(api_key="test-key").generate_detailed("检测内部编号")
    assert result.error and not result.regex


def test_optional_virtual_key_is_forwarded(monkeypatch):
    calls = mock_gateway(monkeypatch, json.dumps(GOOD))
    PortkeyProvider(api_key="test-key", virtual_key="test-workspace-key")("检测内部编号")
    assert calls[0].get_header("X-portkey-virtual-key") == "test-workspace-key"


def test_portkey_configuration_does_not_fall_back_to_aws():
    settings = Settings(aws_access_key_id="old-aws-key", aws_secret_access_key="old-aws-secret")
    assert not settings.llm_configured
    settings.portkey_api_key = "test-portkey-key"
    settings.portkey_virtual_key = "test-workspace-key"
    assert settings.llm_configured
    status = settings.redacted()
    assert status["llm_provider"] == "portkey" and status["llm_model"] == DEFAULT_MODEL
    serialized = json.dumps(status)
    for secret in ("old-aws-key", "old-aws-secret", "test-portkey-key", "test-workspace-key"):
        assert secret not in serialized
    settings.llm_provider = "bedrock"
    assert settings.llm_configured


def test_api_selects_portkey_and_exposes_model_status(monkeypatch, tmp_path, auth_env):
    monkeypatch.setenv("LLM_PROVIDER", "portkey")
    monkeypatch.setenv("PORTKEY_API_KEY", "test-portkey-key")
    monkeypatch.setenv("PORTKEY_MODEL", DEFAULT_MODEL)
    monkeypatch.setenv("DLP_COPILOT_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("DLP_COPILOT_SCM_STORE", str(tmp_path / "scm.json"))
    assert get_settings().portkey_model == DEFAULT_MODEL
    calls = mock_gateway(monkeypatch, json.dumps(GOOD))
    for name in [k for k in sys.modules if k.startswith("api.")]:
        del sys.modules[name]
    from api.main import app

    with TestClient(app) as client:
        assert client.post("/api/auth/login", json=auth_env).status_code == 200
        status = client.get("/api/status").json()
        assert status["llm_provider"] == "portkey"
        assert status["paths"]["llm"]["available"]
        assert "test-portkey-key" not in json.dumps(status)
        result = client.post("/api/generate", json={"requirement": "检测那个内部的东西"}).json()
        candidate = result["candidates"][0]
        assert candidate["source"] == "llm" and candidate["regex"] == GOOD["regex"]
        assert candidate["proximity_keywords"] == GOOD["proximity_keywords"]
    assert len(calls) == 1


def test_reasoning_models_get_compatible_parameters():
    from core.llm_portkey import _request_body
    body = _request_body("@ai-app/gpt-5.4-mini", [])
    assert "temperature" not in body and "max_tokens" not in body
    assert body["max_completion_tokens"] == 4000 and body["reasoning_effort"] == "low"
    legacy = _request_body("@dlp-openrouter/qwen/qwen3-coder-next", [])
    assert legacy["temperature"] == 0.0 and legacy["max_tokens"] == 800


def test_gateway_requests_use_portkey_proxy_when_set(monkeypatch):
    import core.llm_portkey as llm
    seen = {}

    class Opener:
        def open(self, request, timeout):
            seen["url"] = request.full_url
            return io.BytesIO(json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode())

    def build_opener(handler):
        seen["proxies"] = handler.proxies
        return Opener()

    monkeypatch.setenv("PORTKEY_PROXY", "http://127.0.0.1:1095")
    monkeypatch.setattr(llm.urllib.request, "build_opener", build_opener)
    with llm._open(llm.urllib.request.Request("https://aigw.portkey.ai/v1/chat/completions"), 5) as response:
        assert json.load(response)["choices"][0]["message"]["content"] == "ok"
    assert seen == {"proxies": {"http": "http://127.0.0.1:1095", "https": "http://127.0.0.1:1095"},
                    "url": "https://aigw.portkey.ai/v1/chat/completions"}


@pytest.mark.parametrize("env,expected", [
    ({"AWS_ACCESS_KEY_ID": "a"}, "bedrock"),
    ({"AWS_ACCESS_KEY_ID": "a", "PORTKEY_API_KEY": "p"}, "portkey"),
    ({}, "portkey"),
    ({"LLM_PROVIDER": "Bedrock", "PORTKEY_API_KEY": "p"}, "bedrock"),
])
def test_default_provider_keeps_bedrock_only_setups(monkeypatch, env, expected):
    from core.config import _llm_provider
    for name in ("LLM_PROVIDER", "AWS_ACCESS_KEY_ID", "PORTKEY_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    assert _llm_provider() == expected
