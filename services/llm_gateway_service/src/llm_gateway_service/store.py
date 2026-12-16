from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import sqlite3
from typing import Any, cast


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS conversations (
              id TEXT PRIMARY KEY, actor_sub TEXT NOT NULL, tenant TEXT NOT NULL,
              application_id TEXT NOT NULL, created_at TEXT NOT NULL, deleted_at TEXT
            );
            CREATE TABLE IF NOT EXISTS runs (
              id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL, actor_sub TEXT NOT NULL,
              status TEXT NOT NULL, request_digest TEXT NOT NULL, response_excerpt TEXT,
              evidence_json TEXT NOT NULL, cancelled INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL, completed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS knowledge (
              chunk_id TEXT PRIMARY KEY, snapshot_id TEXT NOT NULL, document_id TEXT NOT NULL,
              etag TEXT NOT NULL, tenant TEXT NOT NULL, departments_json TEXT NOT NULL,
              actor_subs_json TEXT NOT NULL, coordinates TEXT NOT NULL, content TEXT NOT NULL,
              content_hash TEXT NOT NULL, deleted INTEGER NOT NULL DEFAULT 0
            );
            """
        )

    @staticmethod
    def now() -> str:
        return datetime.now(UTC).isoformat()

    def create_conversation(self, identifier: str, sub: str, tenant: str, app: str) -> None:
        self.connection.execute(
            "INSERT INTO conversations VALUES (?, ?, ?, ?, ?, NULL)",
            (identifier, sub, tenant, app, self.now()),
        )
        self.connection.commit()

    def conversation(self, identifier: str, sub: str, tenant: str) -> sqlite3.Row | None:
        return cast(sqlite3.Row | None, self.connection.execute(
            "SELECT * FROM conversations WHERE id=? AND actor_sub=? AND tenant=? AND deleted_at IS NULL",
            (identifier, sub, tenant),
        ).fetchone())

    def delete_conversation(self, identifier: str, sub: str, tenant: str) -> bool:
        cursor = self.connection.execute(
            "UPDATE conversations SET deleted_at=? WHERE id=? AND actor_sub=? AND tenant=? AND deleted_at IS NULL",
            (self.now(), identifier, sub, tenant),
        )
        self.connection.commit()
        return cursor.rowcount == 1

    def create_run(self, identifier: str, conversation_id: str, sub: str, digest: str) -> None:
        self.connection.execute(
            "INSERT INTO runs VALUES (?, ?, ?, 'running', ?, NULL, '{}', 0, ?, NULL)",
            (identifier, conversation_id, sub, digest, self.now()),
        )
        self.connection.commit()

    def finish_run(self, identifier: str, status: str, excerpt: str, evidence: dict[str, Any]) -> None:
        self.connection.execute(
            "UPDATE runs SET status=?,response_excerpt=?,evidence_json=?,completed_at=? WHERE id=?",
            (status, excerpt, json.dumps(evidence, sort_keys=True), self.now(), identifier),
        )
        self.connection.commit()

    def cancel(self, identifier: str, sub: str) -> bool:
        cursor = self.connection.execute(
            "UPDATE runs SET cancelled=1,status='cancelled',completed_at=? WHERE id=? AND actor_sub=? AND status='running'",
            (self.now(), identifier, sub),
        )
        self.connection.commit()
        return cursor.rowcount == 1

    def evidence(self, identifier: str, sub: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT evidence_json,status FROM runs WHERE id=? AND actor_sub=?", (identifier, sub)
        ).fetchone()
        return ({**json.loads(row["evidence_json"]), "status": row["status"]} if row else None)

    def upsert_chunk(self, row: dict[str, Any]) -> None:
        self.connection.execute(
            """INSERT OR REPLACE INTO knowledge
            (chunk_id,snapshot_id,document_id,etag,tenant,departments_json,actor_subs_json,coordinates,content,content_hash,deleted)
            VALUES (?,?,?,?,?,?,?,?,?,?,0)""",
            (
                row["chunk_id"], row["snapshot_id"], row["document_id"], row["etag"], row["tenant"],
                json.dumps(row["departments"]), json.dumps(row["actor_subs"]), row["coordinates"],
                row["content"], row["content_hash"],
            ),
        )
        self.connection.commit()

    def delete_document(self, document_id: str, etag: str) -> int:
        cursor = self.connection.execute(
            "UPDATE knowledge SET deleted=1 WHERE document_id=? AND etag=?", (document_id, etag)
        )
        self.connection.commit()
        return cursor.rowcount

    def retrieve(
        self,
        tenant: str,
        sub: str,
        departments: frozenset[str],
        query: str,
        snapshot_ids: list[str],
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        terms = {term.lower() for term in query.split() if len(term) > 2}
        rows = self.connection.execute(
            "SELECT * FROM knowledge WHERE tenant=? AND deleted=0", (tenant,)
        ).fetchall()
        visible = []
        for row in rows:
            if row["snapshot_id"] not in snapshot_ids:
                continue
            allowed_departments = set(json.loads(row["departments_json"]))
            allowed_actors = set(json.loads(row["actor_subs_json"]))
            if sub not in allowed_actors and not departments.intersection(allowed_departments):
                continue
            score = sum(term in row["content"].lower() for term in terms)
            if score:
                visible.append((score, row))
        visible.sort(key=lambda item: (-item[0], item[1]["chunk_id"]))
        return [
            {
                "citation_id": row["chunk_id"], "document_id": row["document_id"],
                "etag": row["etag"], "coordinates": row["coordinates"],
                "content": row["content"], "content_hash": row["content_hash"],
            }
            for _, row in visible[:limit]
        ]
