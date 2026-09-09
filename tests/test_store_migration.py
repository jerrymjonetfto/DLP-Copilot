"""数据库迁移测试。

这类 bug 单测最容易漏:测试永远用新建的临时库,而线上跑的是旧 schema 的库。
CREATE TABLE IF NOT EXISTS 对已存在的表不做任何事,新加的列不会自动出现。
这里刻意构造"旧库"来覆盖升级路径。
"""

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from api.store import Proposal, Store  # noqa: E402

# scm_name 之前的原始 schema
_OLD_SCHEMA = """
CREATE TABLE proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    requirement TEXT DEFAULT '',
    regex TEXT NOT NULL,
    description TEXT DEFAULT '',
    category TEXT DEFAULT '',
    source TEXT DEFAULT '',
    proximity_keywords TEXT DEFAULT '[]',
    proximity_distance INTEGER DEFAULT 200,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER,
    action TEXT NOT NULL,
    actor TEXT DEFAULT '',
    detail TEXT DEFAULT '{}',
    at REAL NOT NULL
);
"""


def _make_old_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(_OLD_SCHEMA)
    conn.execute(
        "INSERT INTO proposals (name, regex, status, created_at, updated_at) "
        "VALUES ('旧提案', '\\\\d{11}', 'draft', 1.0, 1.0)"
    )
    conn.commit()
    conn.close()


def test_opening_old_db_adds_missing_column(tmp_path):
    db = tmp_path / "old.db"
    _make_old_db(str(db))
    Store(str(db))
    cols = {r[1] for r in sqlite3.connect(str(db)).execute("PRAGMA table_info(proposals)")}
    assert "scm_name" in cols


def test_create_works_after_migration(tmp_path):
    """线上实际炸的就是这一步:旧库 + 新代码 → INSERT 报 no column named scm_name。"""
    db = tmp_path / "old.db"
    _make_old_db(str(db))
    s = Store(str(db))
    p = s.create(Proposal(name="新提案", regex=r"\d{18}", scm_name="cn-id"))
    assert p.id is not None
    assert s.get(p.id).scm_name == "cn-id"


def test_existing_rows_survive_migration(tmp_path):
    db = tmp_path / "old.db"
    _make_old_db(str(db))
    s = Store(str(db))
    rows = s.list()
    assert len(rows) == 1
    assert rows[0].name == "旧提案"
    assert rows[0].scm_name == ""


def test_migration_is_idempotent(tmp_path):
    db = tmp_path / "old.db"
    _make_old_db(str(db))
    Store(str(db))
    Store(str(db))  # 再开一次不应报错
    s = Store(str(db))
    assert s.create(Proposal(name="x", regex=r"\d")).id is not None
