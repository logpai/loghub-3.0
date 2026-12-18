from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import sqlite3
from typing import Any, cast


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS proposals (
              id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, actor_sub TEXT NOT NULL,
              tenant TEXT NOT NULL, tool_name TEXT NOT NULL, arguments_json TEXT NOT NULL,
              arguments_digest TEXT NOT NULL, preview_json TEXT NOT NULL, status TEXT NOT NULL,
              decision_actor TEXT, decision_at TEXT, result_digest TEXT, result_excerpt TEXT,
              created_at TEXT NOT NULL
            );
            """
        )

    @staticmethod
    def now() -> str:
        return datetime.now(UTC).isoformat()

    def create(self, identifier: str, body: dict[str, Any], preview: dict[str, Any], status: str) -> dict[str, Any]:
        try:
            self.db.execute(
                "INSERT INTO proposals VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,NULL,NULL,?)",
                (
                    identifier, body["idempotency_key"], body["actor"]["sub"],
                    body["actor"]["tenant"], body["tool_name"],
                    json.dumps(body["arguments"], sort_keys=True), body["arguments_digest"],
                    json.dumps(preview, sort_keys=True), status, self.now(),
                ),
            )
            self.db.commit()
        except sqlite3.IntegrityError:
            row = self.db.execute(
                "SELECT * FROM proposals WHERE idempotency_key=?", (body["idempotency_key"],)
            ).fetchone()
            if not row or row["actor_sub"] != body["actor"]["sub"] or row["arguments_digest"] != body["arguments_digest"]:
                raise ValueError("OA_IDEMPOTENCY_CONFLICT") from None
            return dict(row)
        return dict(self.db.execute("SELECT * FROM proposals WHERE id=?", (identifier,)).fetchone())

    def get(self, identifier: str) -> sqlite3.Row | None:
        return cast(
            sqlite3.Row | None,
            self.db.execute("SELECT * FROM proposals WHERE id=?", (identifier,)).fetchone(),
        )

    def decision(self, identifier: str, status: str, actor: str) -> bool:
        cursor = self.db.execute(
            "UPDATE proposals SET status=?,decision_actor=?,decision_at=? WHERE id=? AND status='pending_approval'",
            (status, actor, self.now(), identifier),
        )
        self.db.commit()
        return cursor.rowcount == 1

    def complete(self, identifier: str, digest: str, excerpt: str) -> None:
        self.db.execute(
            "UPDATE proposals SET status='completed',result_digest=?,result_excerpt=? WHERE id=? AND status IN ('approved','executing')",
            (digest, excerpt, identifier),
        )
        self.db.commit()
