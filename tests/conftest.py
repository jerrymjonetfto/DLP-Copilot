"""测试全局防护。

2026-09-09 的真实事故:开启 SCM_LIVE=true 后跑全量测试,
test_full_happy_path 的 push 用例把 3 条垃圾 data pattern
写进了客户的生产租户(cn-id-card / DLP-Pattern-*)。

测试绝不允许触碰真实 SCM。这里用 autouse fixture 在任何测试运行前
强制关闭 live 模式,并抽掉凭证 —— 即使某个用例忘了隔离,
也构造不出一个能写生产的客户端。
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# 会让 LiveScmClient 得以构造的环境变量
_LIVE_VARS = ("SCM_CLIENT_ID", "SCM_CLIENT_SECRET", "SCM_TSG_ID", "SCM_REGION")
_LLM_VARS = (
    "OPENROUTER_API_KEY", "PORTKEY_API_KEY", "PORTKEY_VIRTUAL_KEY", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
)


@pytest.fixture(autouse=True, scope="session")
def _forbid_live_scm():
    saved = {k: os.environ.get(k) for k in _LIVE_VARS + _LLM_VARS}
    os.environ["SCM_LIVE"] = "false"
    for k in _LIVE_VARS + _LLM_VARS:
        os.environ.pop(k, None)
    # 让 config 重新读取,而不是复用进程启动时的快照
    try:
        import core.config as cfg

        cfg._ENV_LOADED = True  # 阻止从 .env 重新注入真实凭证
    except Exception:
        pass
    yield
    for k, v in saved.items():
        if v is not None:
            os.environ[k] = v


TEST_USER, TEST_PASSWORD = "tester", "correct-horse-battery"


@pytest.fixture
def auth_env(monkeypatch, tmp_path):
    """写一份只含测试登录凭证的临时 .env,并让应用读它而不是真实 .env。

    scrypt 用低成本参数,否则每次登录 50ms 会拖慢全量测试。
    """
    from api.auth import hash_password

    env = tmp_path / "auth.env"
    env.write_text(
        f"APP_USERNAME={TEST_USER}\n"
        f"APP_PASSWORD_HASH={hash_password(TEST_PASSWORD, n=2 ** 10)}\n"
        f"APP_SESSION_SECRET={'s' * 48}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("DLP_COPILOT_ENV_FILE", str(env))
    return {"username": TEST_USER, "password": TEST_PASSWORD}


@pytest.fixture(autouse=True)
def _assert_not_live():
    """每个用例结束后确认没有人偷偷把客户端换成 live。"""
    yield
    assert os.environ.get("SCM_LIVE", "false").lower() not in ("1", "true", "yes"), \
        "测试期间 SCM_LIVE 被打开 —— 存在写入真实租户的风险"
