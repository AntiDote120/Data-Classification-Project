"""SQLite audit logging for classification events."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
from pathlib import Path


@dataclass(frozen=True)
class AuditEvent:
    actor: str
    action: str
    document_name: str
    label: str
    score: int
    content_hash: str


class AuditLog:
    """Small append-only audit log backed by SQLite."""

    def __init__(self, database_path: str | Path = "audit.db") -> None:
        self.database_path = Path(database_path)
        self._initialize()

    def record(self, event: AuditEvent) -> None:
        with sqlite3.connect(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO audit_events
                    (timestamp_utc, actor, action, document_name, label, score, content_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now(timezone.utc).isoformat(),
                    event.actor,
                    event.action,
                    event.document_name,
                    event.label,
                    event.score,
                    event.content_hash,
                ),
            )

    def latest(self, limit: int = 25) -> list[dict[str, object]]:
        with sqlite3.connect(self.database_path) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                """
                SELECT timestamp_utc, actor, action, document_name, label, score, content_hash
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _initialize(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database_path) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    document_name TEXT NOT NULL,
                    label TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    content_hash TEXT NOT NULL
                )
                """
            )
