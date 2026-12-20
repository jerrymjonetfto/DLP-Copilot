"""提案持久化与审计日志。

状态机是"人工确认才 push"这条约束的技术保障,而不只是 UI 上的一个按钮:
    draft ──validate──> validated ──approve──> approved ──push──> pushed
                                                              └─> rolled_back

push_proposal() 会在数据库层强制校验 status == approved。
即便有人绕过前端直接打 API,也无法把未经确认的配置推上生产。
"""

from __future__ import annotations

import json
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

STATUS_DRAFT = "draft"
STATUS_VALIDATED = "validated"
STATUS_APPROVED = "approved"
STATUS_PUSHED = "pushed"
STATUS_ROLLED_BACK = "rolled_back"

# 允许的状态迁移。任何不在表里的迁移都会被拒绝。
TRANSITIONS = {
    STATUS_DRAFT: {STATUS_VALIDATED},
    STATUS_VALIDATED: {STATUS_APPROVED, STATUS_DRAFT},
    STATUS_APPROVED: {STATUS_PUSHED, STATUS_DRAFT},
    STATUS_PUSHED: {STATUS_ROLLED_BACK},
    STATUS_ROLLED_BACK: {STATUS_DRAFT},
}


class StoreError(RuntimeError):
    pass


@dataclass
class Proposal:
    id: Optional[int] = None
    name: str = ""
    requirement: str = ""
    regex: str = ""
    description: str = ""
    category: str = ""
    source: str = ""
    # 展示名(可中文)与下发名分离:SCM 只接受 ASCII 名称
    scm_name: str = ""
    proximity_keywords: List[str] = field(default_factory=list)
    proximity_distance: int = 200
    status: str = STATUS_DRAFT
    created_at: float = 0.0
    updated_at: float = 0.0

    def to_scm_payload(self) -> Dict[str, Any]:
        """映射为 SCM data pattern 下发体。"""
        from core.scm_schema import derive_scm_name

        return {
            "name": self.scm_name or derive_scm_name(self.name),
            "display_name": self.name,
            "description": self.description,
            "regex": self.regex,
            "proximity_keywords": self.proximity_keywords,
            "proximity_distance": self.proximity_distance,
            "pattern_type": "Basic",
        }

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        # 旧提案未存 scm_name 时也展示实际下发名,恢复编辑后不会悄悄改名。
        data["scm_name"] = self.to_scm_payload()["name"]
        return data


_SCHEMA = """
CREATE TABLE IF NOT EXISTS proposals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    scm_name TEXT DEFAULT '',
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
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id INTEGER,
    action TEXT NOT NULL,
    actor TEXT DEFAULT '',
    detail TEXT DEFAULT '{}',
    at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_proposal ON audit(proposal_id);
"""


class Store:
    #: 后续版本新增的列。CREATE TABLE IF NOT EXISTS 对已存在的表不做任何事,
    #: 新字段必须在这里补 ALTER TABLE —— 否则升级后的实例一写就崩,
    #: 而单测用的是每次新建的临时库,完全发现不了。
    _MIGRATIONS = (
        ("proposals", "scm_name", "TEXT DEFAULT ''"),
    )

    def __init__(self, db_path: str = "dlp_copilot.db") -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(_SCHEMA)
            self._migrate(c)

    def _migrate(self, conn: sqlite3.Connection) -> None:
        for table, column, ddl in self._MIGRATIONS:
            existing = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if column not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # --- 提案 ---------------------------------------------------------

    def create(self, p: Proposal) -> Proposal:
        now = time.time()
        p.created_at = p.created_at or now
        p.updated_at = now
        with self._conn() as c:
            cur = c.execute(
                """INSERT INTO proposals
                   (name, scm_name, requirement, regex, description, category, source,
                    proximity_keywords, proximity_distance, status,
                    created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    p.name, p.scm_name, p.requirement, p.regex, p.description,
                    p.category, p.source,
                    json.dumps(p.proximity_keywords, ensure_ascii=False),
                    p.proximity_distance, p.status, p.created_at, p.updated_at,
                ),
            )
            p.id = cur.lastrowid
        self.log(p.id, "create", detail={"name": p.name, "regex": p.regex})
        return p

    def get(self, proposal_id: int) -> Optional[Proposal]:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM proposals WHERE id = ?", (proposal_id,)
            ).fetchone()
        return self._row_to_proposal(row) if row else None

    def list(self, status: Optional[str] = None) -> List[Proposal]:
        q = "SELECT * FROM proposals"
        args: tuple = ()
        if status:
            q += " WHERE status = ?"
            args = (status,)
        q += " ORDER BY updated_at DESC"
        with self._conn() as c:
            rows = c.execute(q, args).fetchall()
        return [self._row_to_proposal(r) for r in rows]

    def update_fields(self, proposal_id: int, **fields) -> Proposal:
        p = self.get(proposal_id)
        if not p:
            raise StoreError(f"提案 {proposal_id} 不存在")
        allowed = {
            "name", "scm_name", "regex", "description", "category",
            "proximity_keywords", "proximity_distance", "requirement",
        }
        bad = set(fields) - allowed
        if bad:
            raise StoreError(f"不可修改字段:{', '.join(sorted(bad))}")

        # 内容一旦变更,已有的确认即失效 —— 必须退回 draft 重新走流程。
        # 否则"改内容不改状态"就能把未经确认的正则推上生产。
        sets, args = [], []
        for k, v in fields.items():
            sets.append(f"{k} = ?")
            args.append(json.dumps(v, ensure_ascii=False) if k == "proximity_keywords" else v)
        sets.append("status = ?")
        args.append(STATUS_DRAFT)
        sets.append("updated_at = ?")
        args.append(time.time())
        args.append(proposal_id)

        with self._conn() as c:
            c.execute(f"UPDATE proposals SET {', '.join(sets)} WHERE id = ?", args)
        self.log(
            proposal_id, "update",
            detail={"fields": list(fields), "status_reset_to": STATUS_DRAFT},
        )
        return self.get(proposal_id)

    def transition(
        self, proposal_id: int, to_status: str, actor: str = "", detail: Optional[Dict] = None
    ) -> Proposal:
        p = self.get(proposal_id)
        if not p:
            raise StoreError(f"提案 {proposal_id} 不存在")
        allowed = TRANSITIONS.get(p.status, set())
        if to_status not in allowed:
            raise StoreError(
                f"非法状态迁移:{p.status} → {to_status}。"
                f"当前状态下只允许迁移到:{', '.join(sorted(allowed)) or '(无)'}"
            )
        with self._conn() as c:
            c.execute(
                "UPDATE proposals SET status = ?, updated_at = ? WHERE id = ?",
                (to_status, time.time(), proposal_id),
            )
        self.log(proposal_id, f"transition:{to_status}", actor, detail or {})
        return self.get(proposal_id)

    def require_approved(self, proposal_id: int) -> Proposal:
        """下发前的最后一道闸。绕过前端直接打 API 也过不去。"""
        p = self.get(proposal_id)
        if not p:
            raise StoreError(f"提案 {proposal_id} 不存在")
        if p.status != STATUS_APPROVED:
            raise StoreError(
                f"提案当前状态为 {p.status},必须先经人工确认(approved)才能下发。"
            )
        return p

    # --- 审计 ---------------------------------------------------------

    def log(
        self, proposal_id: Optional[int], action: str,
        actor: str = "", detail: Optional[Dict] = None,
    ) -> None:
        with self._conn() as c:
            c.execute(
                "INSERT INTO audit (proposal_id, action, actor, detail, at) VALUES (?,?,?,?,?)",
                (
                    proposal_id, action, actor,
                    json.dumps(detail or {}, ensure_ascii=False), time.time(),
                ),
            )

    def audit_log(self, proposal_id: Optional[int] = None, limit: int = 200) -> List[Dict]:
        q = "SELECT * FROM audit"
        args: tuple = ()
        if proposal_id is not None:
            q += " WHERE proposal_id = ?"
            args = (proposal_id,)
        q += " ORDER BY at DESC LIMIT ?"
        args = args + (limit,)
        with self._conn() as c:
            rows = c.execute(q, args).fetchall()
        return [
            {
                "id": r["id"], "proposal_id": r["proposal_id"], "action": r["action"],
                "actor": r["actor"], "detail": json.loads(r["detail"]), "at": r["at"],
            }
            for r in rows
        ]

    @staticmethod
    def _row_to_proposal(row: sqlite3.Row) -> Proposal:
        return Proposal(
            id=row["id"], name=row["name"], scm_name=row["scm_name"],
            requirement=row["requirement"],
            regex=row["regex"], description=row["description"],
            category=row["category"], source=row["source"],
            proximity_keywords=json.loads(row["proximity_keywords"]),
            proximity_distance=row["proximity_distance"], status=row["status"],
            created_at=row["created_at"], updated_at=row["updated_at"],
        )
