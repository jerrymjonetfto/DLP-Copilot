#!/usr/bin/env python3
"""清理测试误写入真实租户的 data pattern。

背景:2026-09-09,开启 SCM_LIVE=true 后跑全量测试,push 用例把几条
垃圾 pattern 写进了生产租户。tests/conftest.py 已加防护杜绝再次发生,
本脚本用于清理已经产生的残留。

只删除:名称在命令行显式给出的白名单内,**且**由 service account 创建的对象。
默认只做预演(dry-run),确认无误后加 --yes 才真正删除。

    .venv/bin/python scripts/cleanup_test_patterns.py NAME1 NAME2        # 预演
    .venv/bin/python scripts/cleanup_test_patterns.py NAME1 NAME2 --yes  # 执行

注意 SCM 的 DELETE 是软删除:对象被改名为 <name>_archived_<时间戳>,
status 置为 deleted,仍可通过列表接口查到。
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# 待清理的名字必须显式给出。绝不做模糊匹配 ——
# 误删客户真实规则的代价,远高于留几条垃圾在那里。
SERVICE_ACCOUNT_MARKER = "iam.panserviceaccount"


def main() -> None:
    execute = "--yes" in sys.argv
    names = {a for a in sys.argv[1:] if not a.startswith("--")}
    if not names:
        raise SystemExit(
            "请显式列出要清理的 pattern 名称。\n"
            "  预演:  .venv/bin/python scripts/cleanup_test_patterns.py NAME1 NAME2\n"
            "  执行:  .venv/bin/python scripts/cleanup_test_patterns.py NAME1 --yes"
        )

    for line in Path(".env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

    from core.scm_client import LiveScmClient, ScmAuth, ScmCredentials

    client = LiveScmClient(ScmAuth(ScmCredentials(
        client_id=os.environ["SCM_CLIENT_ID"],
        client_secret=os.environ["SCM_CLIENT_SECRET"],
        tsg_id=os.environ["SCM_TSG_ID"])))

    targets, keep = [], []
    for p in client.list_custom_patterns(500):
        audit = p.get("audit_metadata") or {}
        creator = audit.get("created_by") or ""
        # 双重条件:名字在白名单里,且确实由服务账号创建
        if p["name"] in names and SERVICE_ACCOUNT_MARKER in creator:
            targets.append(p)
        else:
            keep.append(p)

    print("将保留(客户的真实配置):")
    for p in keep:
        a = p.get("audit_metadata") or {}
        print(f"  ✓ {p['name']:<22} by {a.get('created_by')}")

    print("\n将删除(测试残留):")
    if not targets:
        print("  (无)")
        return
    for p in targets:
        a = p.get("audit_metadata") or {}
        print(f"  ✗ {p['name']:<22} id={p['id']}  by {a.get('created_by')}")

    if not execute:
        print(f"\n预演模式,未做任何修改。确认无误后重跑并加 --yes")
        return

    print()
    for p in targets:
        try:
            client.delete_data_pattern(p["id"])
            print(f"  已删除 {p['name']}")
        except Exception as exc:
            print(f"  删除 {p['name']} 失败:{exc}")


if __name__ == "__main__":
    main()
