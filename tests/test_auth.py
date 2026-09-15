"""登录鉴权测试。

应用经 Cloudflare Tunnel 暴露在公网,背后是能写生产租户的 superuser 凭证。
这里重点验证"失败即关闭":没配凭证、会话伪造/过期、改过密码、跨站请求,都必须进不来。
"""

import importlib
import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import auth
from tests.conftest import TEST_PASSWORD, TEST_USER


def _fresh_app(monkeypatch, tmp_path):
    monkeypatch.setenv("DLP_COPILOT_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("DLP_COPILOT_SCM_STORE", str(tmp_path / "scm.json"))
    sys.modules.pop("api.main", None)
    # 不能用 from api import main:包对象上残留的 main 属性会让它直接复用旧模块
    return importlib.import_module("api.main")


@pytest.fixture
def main(monkeypatch, tmp_path, auth_env):
    return _fresh_app(monkeypatch, tmp_path)


@pytest.fixture
def anon(main):
    return TestClient(main.app, follow_redirects=False)


def _login(c, user=TEST_USER, pw=TEST_PASSWORD):
    return c.post("/api/auth/login", json={"username": user, "password": pw})


# --- 未登录时什么都拿不到 -------------------------------------------------

def test_every_registered_route_requires_login(main, anon):
    """遍历全部路由,而不是挑几个测 —— 以后新加的端点忘了保护,这里会先红。"""
    checked = 0
    for route in main.app.routes:
        path = getattr(route, "path", "")
        if path in main.PUBLIC_PATHS:
            continue
        concrete = path.replace("{pid}", "1").replace("{path:path}", "index.html")
        for method in getattr(route, "methods", None) or {"GET"}:
            r = anon.request(method, concrete)
            assert r.status_code in (401, 303), f"{method} {path} 未登录可访问:{r.status_code}"
            checked += 1
    assert checked > 20


@pytest.mark.parametrize("path", ["/docs", "/openapi.json", "/redoc", "/static/index.html"])
def test_framework_endpoints_are_protected(anon, path):
    assert anon.get(path).status_code in (401, 303)


def test_page_redirects_to_login_with_next(anon):
    r = anon.get("/")
    assert r.status_code == 303
    assert r.headers["location"] == "/login?next=/"


def test_api_returns_401_json_not_redirect(anon):
    r = anon.get("/api/proposals")
    assert r.status_code == 401
    assert "登录" in r.json()["detail"]


def test_login_page_is_public(anon):
    r = anon.get("/login")
    assert r.status_code == 200
    assert "password" in r.text
    assert r.headers["x-frame-options"] == "DENY"


# --- 凭证未配置:失败即关闭 ----------------------------------------------

def test_unconfigured_server_refuses_all_logins(monkeypatch, tmp_path):
    monkeypatch.setenv("DLP_COPILOT_ENV_FILE", str(tmp_path / "missing.env"))
    for k in auth.AUTH_KEYS:
        monkeypatch.delenv(k, raising=False)
    c = TestClient(_fresh_app(monkeypatch, tmp_path).app, follow_redirects=False)
    r = _login(c, "", "")
    assert r.status_code == 503
    assert c.get("/api/proposals").status_code == 401


def test_short_session_secret_counts_as_unconfigured(monkeypatch, tmp_path):
    env = tmp_path / "weak.env"
    env.write_text(f"APP_USERNAME=u\nAPP_PASSWORD_HASH={auth.hash_password('x' * 12, n=2 ** 10)}\n"
                   "APP_SESSION_SECRET=short\n")
    monkeypatch.setenv("DLP_COPILOT_ENV_FILE", str(env))
    c = TestClient(_fresh_app(monkeypatch, tmp_path).app)
    assert _login(c, "u", "x" * 12).status_code == 503


# --- 登录 -----------------------------------------------------------------

def test_login_sets_hardened_cookie_and_grants_access(anon):
    r = _login(anon)
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert anon.get("/api/proposals").status_code == 200
    assert anon.get("/api/auth/me").json()["user"] == TEST_USER


def test_cookie_is_secure_over_https(main):
    c = TestClient(main.app, base_url="https://testserver")
    assert "secure" in _login(c).headers["set-cookie"].lower()


@pytest.mark.parametrize("user,pw", [
    (TEST_USER, "wrong-password"), ("admin", TEST_PASSWORD), ("", ""),
])
def test_bad_credentials_rejected(anon, user, pw):
    r = _login(anon, user, pw)
    assert r.status_code == 401
    assert r.json()["detail"] == "用户名或密码错误"  # 不区分是哪一项错
    assert "set-cookie" not in r.headers


def test_login_page_redirects_when_already_logged_in(anon):
    _login(anon)
    r = anon.get("/login?next=/api/status")
    assert r.status_code == 303 and r.headers["location"] == "/api/status"


def test_logout_clears_session(anon):
    _login(anon)
    anon.post("/api/auth/logout")
    assert anon.get("/api/proposals").status_code == 401


# --- 爆破限速 -------------------------------------------------------------

def test_brute_force_locks_out_ip_even_with_correct_password(anon):
    for _ in range(5):
        assert _login(anon, pw="nope").status_code == 401
    r = _login(anon)
    assert r.status_code == 429


def test_lockout_is_per_ip(anon):
    for _ in range(5):
        anon.post("/api/auth/login", json={"username": TEST_USER, "password": "x"},
                  headers={"CF-Connecting-IP": "203.0.113.9"})
    assert _login(anon).status_code == 200


def test_global_limit_stops_distributed_attack():
    t = auth.LoginThrottle(per_ip=5, global_max=30)
    for i in range(30):
        t.fail(f"198.51.100.{i}", now=1000)
    assert t.retry_after("192.0.2.1", now=1001) > 0
    assert t.retry_after("192.0.2.1", now=1000 + 3601) == 0


def test_ip_lock_expires_after_window():
    t = auth.LoginThrottle(per_ip=5, ip_window=900)
    for _ in range(5):
        t.fail("a", now=0)
    assert t.retry_after("a", now=899) > 0
    assert t.retry_after("a", now=901) == 0


# --- 会话 -----------------------------------------------------------------

def test_password_change_invalidates_existing_sessions(anon, auth_env):
    _login(anon)
    assert anon.get("/api/proposals").status_code == 200

    env = Path(os.environ["DLP_COPILOT_ENV_FILE"])
    text = env.read_text()
    old_hash = next(l for l in text.splitlines() if l.startswith("APP_PASSWORD_HASH="))
    env.write_text(text.replace(old_hash, "APP_PASSWORD_HASH="
                                + auth.hash_password("another-password-123", n=2 ** 10)))
    st = env.stat()
    os.utime(env, (st.st_atime, st.st_mtime + 5))  # 保证 mtime 变化被察觉

    assert anon.get("/api/proposals").status_code == 401
    assert _login(anon).status_code == 401
    assert _login(anon, pw="another-password-123").status_code == 200


def _cfg():
    return auth.AuthConfig(username="u", password_hash=auth.hash_password("p" * 12, n=2 ** 10),
                           session_secret="k" * 48, session_hours=1)


def test_session_roundtrip_and_expiry():
    cfg = _cfg()
    token, exp = auth.make_session(cfg, now=1000)
    assert auth.read_session(token, cfg, now=1001)["u"] == "u"
    assert auth.read_session(token, cfg, now=exp) is None


def test_tampered_session_rejected():
    cfg = _cfg()
    token, _ = auth.make_session(cfg, now=time.time())
    body, sig = token.rsplit(".", 1)
    forged = auth._b64e(b'{"u":"u","exp":9999999999,"fp":"x"}')
    assert auth.read_session(f"{forged}.{sig}", cfg) is None
    assert auth.read_session(f"{body}.{sig[:-2]}AA", cfg) is None
    assert auth.read_session("garbage", cfg) is None


def test_session_signed_with_other_secret_rejected():
    cfg = _cfg()
    other = auth.AuthConfig(cfg.username, cfg.password_hash, "z" * 48, 1)
    token, _ = auth.make_session(other)
    assert auth.read_session(token, cfg) is None


# --- 传输安全 -------------------------------------------------------------

def test_plain_http_via_cloudflare_redirects_to_https_before_anything_else(anon):
    """明文 http 经 Cloudflare 进来时,连登录接口都不处理,直接跳 https。"""
    r = anon.post("/api/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD},
                  headers={"CF-Ray": "abc-LAX"})
    assert r.status_code == 308
    assert r.headers["location"].startswith("https://")
    assert "set-cookie" not in r.headers


def test_local_http_without_cloudflare_is_not_redirected(anon):
    assert anon.get("/login").status_code == 200


def test_hsts_only_over_https(main, anon):
    assert "strict-transport-security" not in anon.get("/login").headers
    c = TestClient(main.app, base_url="https://testserver")
    hsts = c.get("/login").headers["strict-transport-security"]
    assert "max-age=" in hsts and "includesubdomains" not in hsts.lower()


# --- 跨站与重定向 ---------------------------------------------------------

def test_cross_origin_write_rejected(anon):
    _login(anon)
    r = anon.post("/api/proposals", json={"name": "x", "regex": "a"},
                  headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_same_origin_write_allowed(anon):
    _login(anon)
    r = anon.post("/api/proposals", json={"name": "x", "regex": "a"},
                  headers={"Origin": "http://testserver"})
    assert r.status_code == 200


def test_cross_origin_login_rejected(anon):
    """登录 CSRF:别人的页面不能替你登录成攻击者的账号。"""
    r = anon.post("/api/auth/login", json={"username": TEST_USER, "password": TEST_PASSWORD},
                  headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


@pytest.mark.parametrize("target,expected", [
    ("/", "/"), ("/api/status", "/api/status"), (None, "/"), ("", "/"),
    ("//evil.example", "/"), ("https://evil.example", "/"), ("/\\evil.example", "/"),
    ("evil.example", "/"), ("/x?next=https://evil", "/"),
])
def test_safe_next(target, expected):
    assert auth.safe_next(target) == expected


# --- 密码哈希 -------------------------------------------------------------

def test_password_hash_roundtrip():
    h = auth.hash_password("s3cret-passphrase")
    assert h.startswith("scrypt:32768:8:1:")
    assert "$" not in h  # 避免 shell source .env 时被展开
    assert auth.verify_password("s3cret-passphrase", h)
    assert not auth.verify_password("s3cret-passphrasE", h)


def test_same_password_gets_different_salt():
    assert auth.hash_password("x" * 12, n=2 ** 10) != auth.hash_password("x" * 12, n=2 ** 10)


@pytest.mark.parametrize("bad", ["", "plaintext", "bcrypt:1:2:3:4:5", "scrypt:x:8:1:a:b"])
def test_malformed_hash_never_verifies(bad):
    assert auth.verify_password("anything", bad) is False


# --- set_password 脚本 ----------------------------------------------------

def test_update_env_preserves_other_lines_and_tightens_mode(tmp_path):
    from scripts.set_password import update_env

    env = tmp_path / ".env"
    env.write_text("# SCM\nSCM_CLIENT_ID=abc\nAPP_USERNAME=old\n\nSCM_LIVE=true\n")
    os.chmod(env, 0o644)
    update_env(env, {"APP_USERNAME": "new", "APP_PASSWORD_HASH": "scrypt:h"})

    text = env.read_text()
    assert "# SCM\nSCM_CLIENT_ID=abc\nAPP_USERNAME=new\n" in text
    assert "SCM_LIVE=true" in text
    assert text.count("APP_USERNAME=") == 1
    assert "APP_PASSWORD_HASH=scrypt:h" in text
    assert oct(env.stat().st_mode & 0o777) == "0o600"
