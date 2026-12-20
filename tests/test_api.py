"""API 层测试,重点是下发闸门。

"生成 → 预览 diff → 人工确认 → push" 是这个项目的核心安全约束。
闸门必须在服务端强制,而不只是前端按钮的显隐 —— 这些用例直接打 API,
模拟绕过前端的调用。
"""

import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture
def client(monkeypatch, tmp_path, auth_env):
    """已登录的客户端。鉴权本身的用例见 test_auth.py。"""
    monkeypatch.setenv("DLP_COPILOT_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("DLP_COPILOT_SCM_STORE", str(tmp_path / "scm.json"))
    for m in [k for k in sys.modules if k.startswith("api.")]:
        del sys.modules[m]
    from api.main import app

    c = TestClient(app)
    assert c.post("/api/auth/login", json=auth_env).status_code == 200
    return c


GOOD = r"\b1[3-9]\d{9}\b"


def _mk(client, **kw):
    body = {"name": "测试规则", "regex": GOOD, "proximity_keywords": ["手机"]}
    body.update(kw)
    return client.post("/api/proposals", json=body).json()["id"]


# --- 下发闸门(核心安全约束)-------------------------------------------

def test_push_without_approval_is_rejected(client):
    """绕过前端直接打 push,必须被服务端拒绝。"""
    pid = _mk(client)
    r = client.post(f"/api/proposals/{pid}/push")
    assert r.status_code == 409
    assert "确认" in r.json()["detail"]


def test_push_after_validate_but_without_approval_is_rejected(client):
    """校验通过不等于人工确认 —— 这一步最容易被想当然地跳过。"""
    pid = _mk(client)
    client.post(f"/api/proposals/{pid}/validate")
    assert client.post(f"/api/proposals/{pid}/push").status_code == 409


def test_approve_requires_validated_first(client):
    """draft 不能直接跳到 approved。"""
    pid = _mk(client)
    assert client.post(f"/api/proposals/{pid}/approve", json={}).status_code == 400


def test_full_happy_path(client):
    pid = _mk(client)
    assert client.post(f"/api/proposals/{pid}/validate").json()["advanced"]
    assert client.get(f"/api/proposals/{pid}/preview").json()["change"] == "added"
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "jerry"})
    r = client.post(f"/api/proposals/{pid}/push")
    assert r.status_code == 200 and r.json()["pushed"]
    assert client.get(f"/api/proposals/{pid}").json()["status"] == "pushed"


def test_editing_after_approval_revokes_it(client):
    """改了内容还留着确认状态,就等于把未经确认的正则推上生产。"""
    pid = _mk(client)
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "jerry"})
    client.patch(f"/api/proposals/{pid}", json={"regex": r"\d{11}"})
    assert client.get(f"/api/proposals/{pid}").json()["status"] == "draft"
    assert client.post(f"/api/proposals/{pid}/push").status_code == 409


def test_dialect_violation_blocks_advance(client):
    """违反 SCM 方言的正则不得进入下发流程。"""
    pid = _mk(client, regex=r"(?<=X)\w+")
    r = client.post(f"/api/proposals/{pid}/validate").json()
    assert not r["advanced"]
    assert r["status"] == "draft"
    assert client.post(f"/api/proposals/{pid}/push").status_code == 409


def test_catastrophic_regex_blocks_advance(client):
    """会引发灾难性回溯的正则同样不得下发。"""
    pid = _mk(client, regex=r"(a+)+b")
    r = client.post(f"/api/proposals/{pid}/validate").json()
    assert not r["advanced"]


def test_audit_records_actor_from_session_not_body(client):
    """确认人取自登录会话。请求体里的 actor 可以随便填,不能用来冒名。"""
    pid = _mk(client)
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "someone-else"})
    entries = client.get(f"/api/audit?proposal_id={pid}").json()["entries"]
    approve = [e for e in entries if e["action"] == "transition:approved"]
    assert approve and approve[0]["actor"] == "tester"


# --- 生成与校验端点 -----------------------------------------------------

def test_generate_without_any_api_key(client):
    r = client.post("/api/generate", json={"requirement": "检测身份证号"}).json()
    assert r["candidates"] and r["candidates"][0]["pattern_id"] == "cn_id_card"


def test_generate_from_samples_without_api_key(client):
    r = client.post("/api/generate", json={
        "requirement": "合同号", "samples": ["HT-2024-001", "HT-2025-002", "HT-2023-003"],
    }).json()
    assert r["candidates"][0]["source"] == "induced"


def test_validate_returns_autofix(client):
    r = client.post("/api/validate", json={"regex": r"token=\w+"}).json()
    assert not r["validation"]["ok"]
    assert r["autofix"] and r["autofix"]["validation"]["ok"]


def test_test_endpoint_survives_evil_regex(client):
    """恶性正则不能拖垮 API 进程。"""
    r = client.post("/api/test", json={
        "regex": r"(a+)+b", "positives": ["aaab"], "negatives": [],
    }).json()
    assert not r["ready_for_production"]
    assert r["perf"]["scaling"] == "catastrophic"


def test_scan_returns_positions(client):
    r = client.post("/api/scan", json={
        "regex": GOOD, "text": "电话 13800138000 结束",
    }).json()
    assert len(r["matches"]) == 1
    assert r["matches"][0]["text"] == "13800138000"


def test_library_endpoint(client):
    r = client.get("/api/library").json()
    assert len(r["patterns"]) >= 14


def test_missing_proposal_returns_404(client):
    assert client.get("/api/proposals/99999").status_code == 404


# --- 展示名与 SCM 名称分离 -----------------------------------------------

def test_chinese_display_name_is_converted_for_scm(client):
    """SCM 只接受 ASCII 名称。模式库展示名是中文,若直接下发会被拒 ——
    接真实 SCM 后几乎每次 push 都会失败。"""
    pid = _mk(client, name="中国居民身份证号")
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "t"})
    r = client.post(f"/api/proposals/{pid}/push")
    assert r.status_code == 200
    pushed = r.json()["result"]
    assert pushed["name"].isascii(), f"下发名仍非 ASCII: {pushed['name']}"
    assert pushed["display_name"] == "中国居民身份证号"


def test_explicit_scm_name_is_honoured(client):
    pid = _mk(client, name="中国居民身份证号", scm_name="cn-id-card")
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "t"})
    assert client.post(f"/api/proposals/{pid}/push").json()["result"]["name"] == "cn-id-card"


@pytest.mark.parametrize("scm_name", ["中文名", "bad_archived_name", "bad/name"])
def test_illegal_scm_name_is_rejected_before_saving(client, scm_name):
    r = client.post("/api/proposals", json={"name": "测试", "regex": GOOD, "scm_name": scm_name})
    assert r.status_code == 422
    assert "SCM Pattern" in r.json()["detail"]
    assert client.get("/api/proposals").json()["proposals"] == []


def test_generated_names_survive_save_reload_preview_and_manual_steps(client):
    c = client.post("/api/generate", json={
        "requirement": "内部合同编号", "samples": ["HT-001", "HT-002", "HT-003"],
    }).json()["candidates"][0]
    saved = client.post("/api/proposals", json={
        "name": c["name"], "scm_name": c["scm_name"], "regex": c["regex"],
    }).json()
    pid = saved["id"]
    loaded = client.get(f"/api/proposals/{pid}").json()
    assert loaded["name"] == c["name"] == "内部合同编号"
    assert loaded["scm_name"] == saved["scm_name"] == c["scm_name"]
    assert client.get(f"/api/proposals/{pid}/preview").json()["name"] == c["scm_name"]
    assert client.get(f"/api/proposals/{pid}/manual-steps").json()["scm_name"] == c["scm_name"]


def test_renaming_scm_pattern_requires_reapproval(client):
    pid = _mk(client, scm_name="Employee-ID")
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={})
    r = client.patch(f"/api/proposals/{pid}", json={"scm_name": "Staff-ID"})
    assert r.status_code == 200
    assert r.json()["scm_name"] == "Staff-ID" and r.json()["status"] == "draft"
    assert client.get(f"/api/proposals/{pid}/preview").json()["name"] == "Staff-ID"
    assert client.post(f"/api/proposals/{pid}/push").status_code == 409


@pytest.mark.parametrize("fields", [{"name": "  "}, {"scm_name": "  "}, {"scm_name": "中文名"}])
def test_invalid_rename_is_rejected(client, fields):
    pid = _mk(client, scm_name="Employee-ID")
    assert client.patch(f"/api/proposals/{pid}", json=fields).status_code == 422
    assert client.get(f"/api/proposals/{pid}").json()["scm_name"] == "Employee-ID"


def test_legacy_proposal_reports_the_existing_effective_scm_name(client):
    from api import main

    p = main.store.create(main.Proposal(name="旧规则", regex=GOOD))
    expected = p.to_scm_payload()["name"]
    loaded = client.get(f"/api/proposals/{p.id}").json()
    assert loaded["scm_name"] == expected
    # 读取时不改写历史记录,仅回填原本就会使用的下发名。
    assert main.store.get(p.id).scm_name == ""


def test_generated_candidates_carry_scm_name(client):
    r = client.post("/api/generate", json={"requirement": "检测身份证号"}).json()
    c = r["candidates"][0]
    assert c["scm_name"] and c["scm_name"].isascii()


# --- 数据来源标注(mock 数据绝不能伪装成真实配置)-----------------------

def test_patterns_endpoint_declares_source(client):
    """mock 数据与真实租户配置长得一样,不标来源会让人据此做出错误的下发判断。"""
    d = client.get("/api/scm/patterns").json()
    assert d["source"] == "mock"
    assert d["live"] is False
    assert "fetched_at" in d


def test_incidents_unavailable_in_mock_with_reason(client):
    d = client.get("/api/scm/incidents").json()
    assert d["source"] == "mock"
    assert d["available"] is False
    assert d["reason"]


def test_mock_never_fabricates_incidents(client):
    """编造的告警会让客户误判规则效果,比没有数据危险得多。"""
    assert client.get("/api/scm/incidents").json()["items"] == []
    assert client.get("/api/scm/audit-logs").json()["items"] == []


def test_audit_logs_endpoint_available(client):
    d = client.get("/api/scm/audit-logs").json()
    assert d["source"] == "mock"
    assert "reason" in d


def test_status_reports_scm_mode(client):
    assert client.get("/api/status").json()["scm_mode"] == "mock"


def test_manual_steps_uses_readable_scm_name(client):
    """候选里算好的可读名(cn_id_card)必须一路传到手动清单,
    否则退化成 DLP-Pattern-<hash>,客户在 SCM 里根本认不出是哪条规则。"""
    gen = client.post("/api/generate", json={"requirement": "检测身份证号"}).json()
    c = gen["candidates"][0]
    pid = client.post("/api/proposals", json={
        "name": c["name"], "scm_name": c["scm_name"], "regex": c["regex"],
        "proximity_keywords": c["proximity_keywords"],
    }).json()["id"]
    d = client.get(f"/api/proposals/{pid}/manual-steps").json()
    assert d["scm_name"] == "cn_id_card"
    assert "DLP-Pattern-" not in d["scm_name"]


def test_manual_steps_has_both_stages(client):
    """只建 pattern 不建 profile,规则不会生效 —— 清单必须包含两步。"""
    pid = _mk(client)
    d = client.get(f"/api/proposals/{pid}/manual-steps").json()
    assert len(d["steps"]) == 2
    assert "Data Pattern" in d["steps"][0]["title"]
    assert "Data Profile" in d["steps"][1]["title"]
    assert "(" in d["preview_expression"]


def test_pushed_proposal_cannot_be_renamed_in_scm(client):
    pid = _mk(client, scm_name="Employee-ID")
    client.post(f"/api/proposals/{pid}/validate")
    client.post(f"/api/proposals/{pid}/approve", json={"actor": "jerry"})
    assert client.post(f"/api/proposals/{pid}/push").status_code == 200
    # Editing other fields re-opens the draft, but the SCM name stays locked.
    assert client.patch(f"/api/proposals/{pid}", json={"description": "x"}).status_code == 200
    assert client.patch(f"/api/proposals/{pid}", json={"scm_name": "Employee-ID-2"}).status_code == 409
    assert client.patch(f"/api/proposals/{pid}", json={"scm_name": "Employee-ID"}).status_code == 200
    assert client.get(f"/api/proposals/{pid}").json()["scm_name"] == "Employee-ID"


def test_unpushed_proposal_can_be_renamed(client):
    pid = _mk(client, scm_name="Employee-ID")
    assert client.patch(f"/api/proposals/{pid}", json={"scm_name": "Staff-ID"}).status_code == 200
