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


@pytest.fixture(autouse=True, scope="session")
def _forbid_live_scm():
    saved = {k: os.environ.get(k) for k in _LIVE_VARS}
    os.environ["SCM_LIVE"] = "false"
    for k in _LIVE_VARS:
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


@pytest.fixture(autouse=True)
def _assert_not_live():
    """每个用例结束后确认没有人偷偷把客户端换成 live。"""
    yield
    assert os.environ.get("SCM_LIVE", "false").lower() not in ("1", "true", "yes"), \
        "测试期间 SCM_LIVE 被打开 —— 存在写入真实租户的风险"
