"""单用户登录鉴权。

应用经 Cloudflare Tunnel 暴露到公网,背后是能写生产租户的 SCM superuser 凭证。
因此按"失败即关闭"设计:凭证没配好时谁都登不进,而不是放行。

- 密码只存 scrypt 哈希(APP_PASSWORD_HASH),明文不落盘。
- 会话是 HMAC 签名的无状态 cookie,内含密码哈希指纹 —— 改密码即作废所有旧会话。
- 登录失败按来源 IP 限速,另有全局上限兜底(IP 头一旦可伪造,全局上限仍然成立)。
- 凭证从 .env 读取并按 mtime 热加载:运行 scripts/set_password.py 后立即生效,无需重启。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Deque, Dict, Optional, Tuple

COOKIE_NAME = "dlp_session"
AUTH_KEYS = ("APP_USERNAME", "APP_PASSWORD_HASH", "APP_SESSION_SECRET", "APP_SESSION_HOURS")
MIN_PASSWORD_LEN = 12
DEFAULT_SESSION_HOURS = 12

# scrypt 参数:约 50ms/次、33MB 内存。既拖慢爆破,又不至于拖垮单用户服务。
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2 ** 15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# --- 密码哈希 -------------------------------------------------------------

def hash_password(password: str, *, n: int = _SCRYPT_N, r: int = _SCRYPT_R,
                  p: int = _SCRYPT_P) -> str:
    """格式 scrypt:n:r:p:salt:hash。不用 $ 分隔,免得 shell source .env 时被展开。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p,
                        maxmem=_SCRYPT_MAXMEM, dklen=32)
    return f"scrypt:{n}:{r}:{p}:{_b64e(salt)}:{_b64e(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, n, r, p, salt, expected = encoded.split(":")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=_b64d(salt), n=int(n), r=int(r),
                            p=int(p), maxmem=_SCRYPT_MAXMEM, dklen=32)
        return hmac.compare_digest(dk, _b64d(expected))
    except (ValueError, TypeError):
        return False


# --- 配置 -----------------------------------------------------------------

@dataclass(frozen=True)
class AuthConfig:
    username: str = ""
    password_hash: str = ""
    session_secret: str = ""
    session_hours: float = DEFAULT_SESSION_HOURS

    @property
    def configured(self) -> bool:
        return bool(self.username and self.password_hash.startswith("scrypt:")
                    and len(self.session_secret) >= 32)

    @property
    def fingerprint(self) -> str:
        """密码哈希的指纹。写进会话里,改密码后旧会话校验不过。"""
        return hmac.new(self.session_secret.encode(), self.password_hash.encode(),
                        hashlib.sha256).hexdigest()[:16]


def _parse_env_file(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


class ConfigSource:
    """.env 存在就只信 .env(按 mtime 热加载);不存在才退回环境变量。

    不混用两者:core.config.load_env 启动时会把 .env 抄进 os.environ,
    若环境变量优先,改完密码后进程里仍是旧值。
    """

    def __init__(self, env_file: str):
        self.path = Path(env_file)
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._cached = AuthConfig()

    def get(self) -> AuthConfig:
        try:
            mtime = self.path.stat().st_mtime
        except OSError:
            return self._from(os.environ)
        with self._lock:
            if mtime != self._mtime:
                try:
                    self._cached = self._from(_parse_env_file(self.path))
                except OSError:
                    self._cached = AuthConfig()
                self._mtime = mtime
            return self._cached

    @staticmethod
    def _from(env) -> AuthConfig:
        try:
            hours = float(env.get("APP_SESSION_HOURS") or DEFAULT_SESSION_HOURS)
        except ValueError:
            hours = DEFAULT_SESSION_HOURS
        return AuthConfig(
            username=env.get("APP_USERNAME", ""),
            password_hash=env.get("APP_PASSWORD_HASH", ""),
            session_secret=env.get("APP_SESSION_SECRET", ""),
            session_hours=max(0.1, min(hours, 24 * 7)),
        )


# --- 会话 -----------------------------------------------------------------

def make_session(cfg: AuthConfig, now: Optional[float] = None) -> Tuple[str, int]:
    now = int(now if now is not None else time.time())
    exp = now + int(cfg.session_hours * 3600)
    body = _b64e(json.dumps({"u": cfg.username, "exp": exp, "fp": cfg.fingerprint},
                            separators=(",", ":")).encode())
    sig = _b64e(hmac.new(cfg.session_secret.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}", exp


def read_session(token: str, cfg: AuthConfig, now: Optional[float] = None) -> Optional[dict]:
    if not cfg.configured or not token or "." not in token:
        return None
    body, sig = token.rsplit(".", 1)
    expected = _b64e(hmac.new(cfg.session_secret.encode(), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        data = json.loads(_b64d(body))
    except ValueError:
        return None
    now = now if now is not None else time.time()
    if (not isinstance(data, dict) or data.get("exp", 0) <= now
            or data.get("u") != cfg.username or data.get("fp") != cfg.fingerprint):
        return None
    return data


# --- 爆破限速 -------------------------------------------------------------

class LoginThrottle:
    """单 IP:窗口内失败 per_ip 次即锁到窗口滑过;全局:窗口内失败 global_max 次即全体锁定。

    全局锁会连带挡住本人 —— 单用户场景下这是可接受的代价:
    宁可自己等一会,也不让分布式爆破一直试下去。
    """

    def __init__(self, per_ip: int = 5, ip_window: float = 900,
                 global_max: int = 30, global_window: float = 3600,
                 max_tracked_ips: int = 10000):
        self.per_ip, self.ip_window = per_ip, ip_window
        self.global_max, self.global_window = global_max, global_window
        self.max_tracked_ips = max_tracked_ips
        self._ip: Dict[str, Deque[float]] = {}
        self._global: Deque[float] = deque()
        self._lock = threading.Lock()

    @staticmethod
    def _prune(q: Deque[float], window: float, now: float) -> None:
        while q and q[0] <= now - window:
            q.popleft()

    def retry_after(self, ip: str, now: Optional[float] = None) -> float:
        """被锁定时返回还需等待的秒数,否则 0。"""
        now = now if now is not None else time.time()
        with self._lock:
            self._prune(self._global, self.global_window, now)
            if len(self._global) >= self.global_max:
                return self._global[0] + self.global_window - now
            q = self._ip.get(ip)
            if q:
                self._prune(q, self.ip_window, now)
                if len(q) >= self.per_ip:
                    return q[0] + self.ip_window - now
            return 0.0

    def fail(self, ip: str, now: Optional[float] = None) -> None:
        now = now if now is not None else time.time()
        with self._lock:
            if ip not in self._ip and len(self._ip) >= self.max_tracked_ips:
                self._ip.clear()  # 防内存被海量 IP 撑爆;全局计数不受影响
            self._ip.setdefault(ip, deque()).append(now)
            self._global.append(now)

    def succeed(self, ip: str) -> None:
        with self._lock:
            self._ip.pop(ip, None)


def client_ip(headers, fallback: str) -> str:
    """服务只监听 127.0.0.1,外部流量只能经 cloudflared 进来,
    而 Cloudflare 会覆盖客户端自带的 CF-Connecting-IP,所以此头可信。"""
    return headers.get("cf-connecting-ip") or fallback or "unknown"


def safe_next(target: Optional[str]) -> str:
    """登录后跳转目标只允许站内相对路径,防开放重定向。"""
    if not target or not target.startswith("/") or target.startswith("//") \
            or "\\" in target or "://" in target:
        return "/"
    return target
