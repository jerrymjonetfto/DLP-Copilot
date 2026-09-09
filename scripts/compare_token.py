#!/usr/bin/env python3
"""对比 service account 与人类 SSO 账号的授权范围,定位缺失的 scope。

用法:
    1. 浏览器登录 SCM,打开 DLP 页面
    2. F12 → Network → 随便点开一个 API 请求 → 复制 Authorization 头里
       "Bearer " 后面那一长串
    3. .venv/bin/python scripts/compare_token.py '<粘贴的token>'

token 只在本地解码(不验签、不外发、不落盘),脚本跑完即丢。
service account 那边的 token 由本脚本自己获取。
"""

import base64
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def decode(tok: str) -> dict:
    """只解 payload,不验签 —— 我们要看的是声明了什么,不是它是否可信。"""
    tok = tok.strip().removeprefix("Bearer ").strip()
    parts = tok.split(".")
    if len(parts) < 2:
        raise SystemExit("这不像一个 JWT。请确认复制的是 Bearer 后面的完整字符串。")
    p = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(p))


def summarize(claims: dict, label: str) -> dict:
    access = claims.get("access") or {}
    print(f"\n=== {label} ===")
    print(f"  subject : {claims.get('subname') or claims.get('sub', '?')}")
    print(f"  scope   : {claims.get('scope')}")
    print(f"  access  :")
    for prn, roles in (access.items() if isinstance(access, dict) else []):
        print(f"      {prn}  →  {roles}")
    if not access:
        print("      (无 access claim)")
    return access if isinstance(access, dict) else {}


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)

    human = summarize(decode(sys.argv[1]), "人类 SSO 账号(能访问 DLP)")

    for line in Path(".env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

    from core.scm_client import ScmAuth, ScmCredentials

    auth = ScmAuth(ScmCredentials(
        client_id=os.environ["SCM_CLIENT_ID"],
        client_secret=os.environ["SCM_CLIENT_SECRET"],
        tsg_id=os.environ["SCM_TSG_ID"]))
    svc = summarize(decode(auth.token()), "Service Account(被 DLP 拒绝)")

    print("\n=== 差异 ===")
    missing_prn = [p for p in human if p not in svc]
    if missing_prn:
        print("  service account 缺少这些作用域(PRN):")
        for p in missing_prn:
            print(f"      {p}  →  {human[p]}")
        print("\n  ⇒ 在 Identity & Access 分配角色时,需要覆盖上述作用域。")
        print("     PRN 里非空的段通常对应具体的应用/服务实例。")
    else:
        shared = [p for p in human if p in svc and set(human[p]) - set(svc[p])]
        if shared:
            print("  作用域相同但角色更少:")
            for p in shared:
                print(f"      {p}: 人类={human[p]}  服务账号={svc[p]}")
                print(f"        缺少角色 → {sorted(set(human[p]) - set(svc[p]))}")
        else:
            print("  两者授权范围一致 —— 若仍 403,问题可能在 API 网关的")
            print("  service-account 白名单,需要联系 Palo Alto 支持。")


if __name__ == "__main__":
    main()
