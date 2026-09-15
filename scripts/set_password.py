"""设置 Web 登录的用户名与密码。

在服务器本机的终端里运行(密码经 getpass 输入,不会出现在屏幕、shell 历史或日志里):

    .venv/bin/python scripts/set_password.py
    .venv/bin/python scripts/set_password.py --rotate-secret   # 同时作废所有已登录会话

写入 .env 的只有 scrypt 哈希,不是明文。服务端按 mtime 热加载,运行后立即生效。
修改密码本身就会让所有旧会话失效(会话里带着密码哈希指纹)。
"""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api.auth import MIN_PASSWORD_LEN, hash_password  # noqa: E402


def update_env(path: Path, values: dict) -> None:
    """原地替换或追加键,其余行(含注释)原样保留;原子写入并收紧为 600。"""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    pending = dict(values)
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
        if key in pending:
            out.append(f"{key}={pending.pop(key)}")
        else:
            out.append(line)
    if pending:
        if out and out[-1].strip():
            out.append("")
        out.append("# Web 登录(scripts/set_password.py 生成,切勿提交)")
        out.extend(f"{k}={v}" for k, v in pending.items())

    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def read_env(path: Path) -> dict:
    if not path.exists():
        return {}
    env = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env", default=str(Path(__file__).resolve().parents[1] / ".env"))
    ap.add_argument("--rotate-secret", action="store_true", help="重新生成会话密钥,踢掉所有已登录会话")
    args = ap.parse_args()

    if not sys.stdin.isatty():
        print("请在交互式终端里运行 —— 密码必须通过 getpass 输入。", file=sys.stderr)
        return 2

    env_path = Path(args.env)
    current = read_env(env_path)

    default_user = current.get("APP_USERNAME", "")
    prompt = f"用户名 [{default_user}]: " if default_user else "用户名: "
    username = input(prompt).strip() or default_user
    if not username:
        print("用户名不能为空。", file=sys.stderr)
        return 1

    pw = getpass.getpass(f"密码(至少 {MIN_PASSWORD_LEN} 位): ")
    if len(pw) < MIN_PASSWORD_LEN:
        print(f"密码太短:这个页面在公网上,且背后是能写生产租户的凭证。至少 {MIN_PASSWORD_LEN} 位。",
              file=sys.stderr)
        return 1
    if getpass.getpass("再输一次: ") != pw:
        print("两次输入不一致。", file=sys.stderr)
        return 1

    values = {"APP_USERNAME": username, "APP_PASSWORD_HASH": hash_password(pw)}
    if args.rotate_secret or len(current.get("APP_SESSION_SECRET", "")) < 32:
        values["APP_SESSION_SECRET"] = secrets.token_urlsafe(48)

    update_env(env_path, values)
    print(f"已写入 {env_path}(仅哈希)。立即生效,旧会话已全部失效。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
