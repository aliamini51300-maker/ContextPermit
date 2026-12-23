"""Audit interfaces and durable SQLite/in-memory sinks."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock, RLock
from typing import Any, Protocol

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


@dataclass(frozen=True, slots=True)
class AuditCheckpoint:
    """A chain position that can be retained outside the audit database.

    Treat a checkpoint as trusted only after exporting it to an independently
    controlled system (and signing it there, if authenticity is required).
    """

    last_id: int
    last_hash: str

    def __post_init__(self) -> None:
        if self.last_id < 0:
            raise ValueError("last_id must be non-negative")
        if len(self.last_hash) != 64 or any(
            character not in "0123456789abcdef" for character in self.last_hash
        ):
            raise ValueError("last_hash must be a lowercase SHA-256 hex digest")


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


class AuditIntegrityError(RuntimeError):
    """Raised when a stored PostgreSQL audit hash chain fails verification."""


def _pg_column(row: object, name: str) -> Any:
    """Read a dict_row result while keeping psycopg's cursor typing explicit."""
    if not isinstance(row, dict):
        raise RuntimeError("PostgreSQL connection did not return a mapping row")
    return row[name]


class PostgresAuditSink:
    """Pooled PostgreSQL audit sink with a verifiable append-only hash chain.

    Hash chaining detects modification, deletion, insertion, and reordering of
    records relative to a trusted chain head. A database administrator able to
    rewrite the entire database can also rewrite the chain; export/anchor the
    head hash to an independent system for stronger tamper evidence.
    """

    SCHEMA_VERSION = 1
    _ZERO_HASH = "0" * 64

    def __init__(
        self,
        conninfo: str,
        *,
        min_size: int = 1,
        max_size: int = 10,
        timeout: float = 30.0,
        initialize_schema: bool = True,
    ) -> None:
        if not conninfo.strip():
            raise ValueError("conninfo must not be empty")
        if min_size < 0 or max_size < 1 or min_size > max_size:
            raise ValueError("pool sizes must satisfy 0 <= min_size <= max_size")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        try:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise ImportError(
                "PostgreSQL audit support requires psycopg; install contextpermit[postgres]"
            ) from exc
        self._closed = False
        self._pool = ConnectionPool(
            conninfo=conninfo,
            min_size=min_size,
            max_size=max_size,
            timeout=timeout,
            kwargs={"row_factory": dict_row},
            open=True,
        )
        try:
            if initialize_schema:
                self._initialize()
        except Exception:
            self._pool.close()
            self._closed = True
            raise

    def _initialize(self) -> None:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_audit_schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_audit_head (
                    id SMALLINT PRIMARY KEY CHECK (id = 1),
                    last_id BIGINT NOT NULL,
                    last_hash TEXT NOT NULL
                )
            """)
            conn.execute("""
                INSERT INTO contextpermit_audit_head(id, last_id, last_hash)
                VALUES (1, 0, %s) ON CONFLICT (id) DO NOTHING
            """, (self._ZERO_HASH,))
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_audit_events (
                    id BIGSERIAL PRIMARY KEY,
                    payload JSONB NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE,
                    recorded_at TIMESTAMPTZ NOT NULL
                )
            """)
            versions = conn.execute(
                "SELECT version FROM contextpermit_audit_schema_migrations"
            ).fetchall()
            if any(int(_pg_column(row, "version")) > self.SCHEMA_VERSION for row in versions):
                raise RuntimeError("audit schema is newer than this ContextPermit release")
            conn.execute(
                """
                INSERT INTO contextpermit_audit_schema_migrations(version)
                VALUES (%s) ON CONFLICT (version) DO NOTHING
                """,
                (self.SCHEMA_VERSION,),
            )

    @staticmethod
    def _event_payload(event: AuditEvent) -> dict[str, object]:
        decision = event.decision
        return {
            "allowed": decision.allowed,
            "reason": decision.reason,
            "principal_id": decision.principal_id,
            "resource_id": decision.resource_id,
            "action": decision.action,
            "matched_policy_ids": list(decision.matched_policy_ids),
            "evaluated_at": decision.evaluated_at.isoformat(),
            "recorded_at": event.recorded_at.isoformat(),
        }

    @staticmethod
    def _event_from_payload(payload: object) -> AuditEvent:
        """Decode stored audit data without coercing malformed values.

        Audit records are security evidence: permissive conversions such as
        bool("false") or str(None) can silently change their meaning.
        """
        expected = {
            "allowed",
            "reason",
            "principal_id",
            "resource_id",
            "action",
            "matched_policy_ids",
            "evaluated_at",
            "recorded_at",
        }
        if not isinstance(payload, dict) or set(payload) != expected:
            raise ValueError("stored audit payload has an invalid schema")
        if type(payload["allowed"]) is not bool:
            raise ValueError("stored audit allowed field must be a boolean")
        for field_name in ("reason", "principal_id", "resource_id", "action",
                           "evaluated_at", "recorded_at"):
            if not isinstance(payload[field_name], str):
                raise ValueError(f"stored audit {field_name} field must be a string")
        policy_ids = payload["matched_policy_ids"]
        if not isinstance(policy_ids, list) or any(
            not isinstance(item, str) for item in policy_ids
        ):
            raise ValueError("stored audit matched_policy_ids must be a list of strings")
        decision = Decision(
            allowed=payload["allowed"],
            reason=payload["reason"],
            principal_id=payload["principal_id"],
            resource_id=payload["resource_id"],
            action=payload["action"],
            matched_policy_ids=tuple(policy_ids),
            evaluated_at=datetime.fromisoformat(payload["evaluated_at"]),
        )
        return AuditEvent(
            decision=decision,
            recorded_at=datetime.fromisoformat(payload["recorded_at"]),
        )

    @staticmethod
    def _hash(previous_hash: str, payload: dict[str, object]) -> str:
        import hashlib

        canonical = json.dumps(
            {"previous_hash": previous_hash, "payload": payload},
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def record(self, event: AuditEvent) -> None:
        from psycopg.types.json import Jsonb

        payload = self._event_payload(event)
        with self._pool.connection() as conn, conn.transaction():
            head = conn.execute(
                "SELECT last_id, last_hash FROM contextpermit_audit_head WHERE id = 1 FOR UPDATE"
            ).fetchone()
            if head is None:
                raise RuntimeError("audit chain head is missing")
            previous_hash = str(_pg_column(head, "last_hash"))
            event_hash = self._hash(previous_hash, payload)
            row = conn.execute(
                """
                INSERT INTO contextpermit_audit_events
                    (payload, previous_hash, event_hash, recorded_at)
                VALUES (%s, %s, %s, %s)
                RETURNING id
                """,
                (Jsonb(payload), previous_hash, event_hash, event.recorded_at),
            ).fetchone()
            if row is None:
                raise RuntimeError("database did not return the audit event id")
            conn.execute(
                "UPDATE contextpermit_audit_head SET last_id = %s, last_hash = %s WHERE id = 1",
                (int(_pg_column(row, "id")), event_hash),
            )

    def read_events(
        self, *, after_id: int = 0, limit: int = 100
    ) -> tuple[AuditRecord, ...]:
        if after_id < 0:
            raise ValueError("after_id must be non-negative")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, payload FROM contextpermit_audit_events
                WHERE id > %s ORDER BY id LIMIT %s
                """,
                (after_id, limit),
            ).fetchall()
        return tuple(
            AuditRecord(
                id=int(_pg_column(row, "id")),
                event=self._event_from_payload(_pg_column(row, "payload")),
            )
            for row in rows
        )

    def checkpoint(self) -> AuditCheckpoint:
        """Return the current chain head for independent retention/anchoring.

        This method does not itself make the checkpoint independent or
        authenticated. Export it to a separately administered trust domain.
        """
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            head = conn.execute(
                "SELECT last_id, last_hash FROM contextpermit_audit_head WHERE id = 1"
            ).fetchone()
        if head is None:
            raise AuditIntegrityError("audit chain head is missing")
        return AuditCheckpoint(
            last_id=int(_pg_column(head, "last_id")),
            last_hash=str(_pg_column(head, "last_hash")),
        )

    def verify_chain(self, checkpoint: AuditCheckpoint | None = None) -> bool:
        """Verify the complete chain and, optionally, a retained historical head."""
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            rows = conn.execute(
                """
                SELECT id, payload, previous_hash, event_hash
                FROM contextpermit_audit_events ORDER BY id
                """
            ).fetchall()
            head = conn.execute(
                "SELECT last_id, last_hash FROM contextpermit_audit_head WHERE id = 1"
            ).fetchone()
        previous_hash = self._ZERO_HASH
        last_id = 0
        checkpoint_found = checkpoint is None or checkpoint.last_id == 0
        if checkpoint is not None and checkpoint.last_id == 0:
            checkpoint_found = checkpoint.last_hash == self._ZERO_HASH
        for row in rows:
            payload = _pg_column(row, "payload")
            if not isinstance(payload, dict):
                return False
            if str(_pg_column(row, "previous_hash")) != previous_hash:
                return False
            calculated = self._hash(previous_hash, payload)
            if calculated != str(_pg_column(row, "event_hash")):
                return False
            previous_hash = calculated
            last_id = int(_pg_column(row, "id"))
            if checkpoint is not None and last_id == checkpoint.last_id:
                checkpoint_found = calculated == checkpoint.last_hash
        return (
            checkpoint_found
            and head is not None
            and int(_pg_column(head, "last_id")) == last_id
            and str(_pg_column(head, "last_hash")) == previous_hash
        )

    def assert_chain_valid(self, checkpoint: AuditCheckpoint | None = None) -> None:
        """Raise AuditIntegrityError unless the chain and optional anchor match."""
        if not self.verify_chain(checkpoint):
            suffix = " and retained checkpoint" if checkpoint is not None else ""
            raise AuditIntegrityError(f"PostgreSQL audit chain{suffix} verification failed")

    def close(self) -> None:
        if not self._closed:
            self._pool.close()
            self._closed = True

    def __enter__(self) -> PostgresAuditSink:
        if self._closed:
            raise RuntimeError("PostgresAuditSink is closed")
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
