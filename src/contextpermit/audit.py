"""Audit interfaces and durable SQLite/in-memory sinks."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock, RLock
from typing import Protocol

from contextpermit.models import Decision


@dataclass(frozen=True, slots=True)
class AuditEvent:
    decision: Decision
    recorded_at: datetime

    def __post_init__(self) -> None:
        timestamps = (
            ("decision.evaluated_at", self.decision.evaluated_at),
            ("recorded_at", self.recorded_at),
        )
        for name, value in timestamps:
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True, slots=True)
class AuditRecord:
    id: int
    event: AuditEvent


class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None: ...


class InMemoryAuditSink:
    """Thread-safe in-memory sink; not durable across process restarts."""

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._lock = Lock()

    def record(self, event: AuditEvent) -> None:
        with self._lock:
            self._events.append(event)

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            return tuple(self._events)


class SQLiteAuditSink:
    """Durable SQLite audit sink for local and single-host deployments.

    Records are append-only through this API. The database administrator can
    still modify the SQLite file; this is not a tamper-evident audit system.
    """

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            self.database = str(Path(self.database).expanduser())
            Path(self.database).resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._connection = sqlite3.connect(
            self.database,
            timeout=30,
            isolation_level=None,
            check_same_thread=False,
        )
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contextpermit_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                allowed INTEGER NOT NULL CHECK (allowed IN (0, 1)),
                reason TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                action TEXT NOT NULL,
                matched_policy_ids TEXT NOT NULL,
                evaluated_at TEXT NOT NULL,
                recorded_at TEXT NOT NULL
            )
            """
        )

    def record(self, event: AuditEvent) -> None:
        decision = event.decision
        policy_ids = json.dumps(
            decision.matched_policy_ids,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                self._connection.execute(
                    """
                    INSERT INTO contextpermit_audit_events (
                        allowed, reason, principal_id, resource_id, action,
                        matched_policy_ids, evaluated_at, recorded_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        int(decision.allowed),
                        decision.reason,
                        decision.principal_id,
                        decision.resource_id,
                        decision.action,
                        policy_ids,
                        decision.evaluated_at.isoformat(),
                        event.recorded_at.isoformat(),
                    ),
                )
                self._connection.commit()
            except Exception:
                self._connection.rollback()
                raise

    def read_events(
        self,
        *,
        after_id: int = 0,
        limit: int = 100,
    ) -> tuple[AuditRecord, ...]:
        if after_id < 0:
            raise ValueError("after_id must be non-negative")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT id, allowed, reason, principal_id, resource_id, action,
                       matched_policy_ids, evaluated_at, recorded_at
                FROM contextpermit_audit_events
                WHERE id > ?
                ORDER BY id
                LIMIT ?
                """,
                (after_id, limit),
            ).fetchall()
        records = []
        for row in rows:
            decision = Decision(
                allowed=bool(row["allowed"]),
                reason=row["reason"],
                principal_id=row["principal_id"],
                resource_id=row["resource_id"],
                action=row["action"],
                matched_policy_ids=tuple(json.loads(row["matched_policy_ids"])),
                evaluated_at=datetime.fromisoformat(row["evaluated_at"]),
            )
            event = AuditEvent(
                decision=decision,
                recorded_at=datetime.fromisoformat(row["recorded_at"]),
            )
            records.append(AuditRecord(id=row["id"], event=event))
        return tuple(records)

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteAuditSink:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
