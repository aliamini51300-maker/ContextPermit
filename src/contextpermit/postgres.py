"""PostgreSQL policy storage for multi-process and multi-host deployments."""
from __future__ import annotations

import json
from typing import Any

from contextpermit.models import Policy
from contextpermit.storage import (
    PolicyChange,
    PolicyConflictError,
    PolicySnapshot,
    _policy_from_json,
    _policy_to_json,
)


def _pg_column(row: object, name: str) -> Any:
    """Read a dict_row result while keeping psycopg's cursor typing explicit."""
    if not isinstance(row, dict):
        raise RuntimeError("PostgreSQL connection did not return a mapping row")
    return row[name]


class PostgresPolicyStore:
    """Transactional PostgreSQL policy store backed by psycopg 3 connection pooling.

    The metadata row serializes writers across processes. Policy data, revision
    changes, and history records are committed in the same database transaction.
    """

    SCHEMA_VERSION = 1

    def __init__(
        self,
        conninfo: str,
        *,
        min_size: int = 1,
        max_size: int = 10,
        timeout: float = 30.0,
        open: bool = True,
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
                "PostgreSQL support requires psycopg; install contextpermit[postgres]"
            ) from exc

        self._closed = False
        self._opened = open
        self._initialize_schema = initialize_schema
        self._pool = ConnectionPool(
            conninfo=conninfo,
            min_size=min_size,
            max_size=max_size,
            timeout=timeout,
            kwargs={"row_factory": dict_row},
            open=open,
        )
        if open and initialize_schema:
            try:
                self._initialize()
            except Exception:
                self._pool.close()
                self._closed = True
                raise

    def open(self, wait: bool = True) -> None:
        if self._closed or self._opened:
            raise RuntimeError("PostgresPolicyStore cannot be opened in its current state")
        self._pool.open(wait=wait)
        self._opened = True
        if self._initialize_schema:
            self._initialize()

    def _initialize(self) -> None:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_metadata (
                    key TEXT PRIMARY KEY,
                    value BIGINT NOT NULL
                )
            """)
            conn.execute("""
                INSERT INTO contextpermit_metadata(key, value)
                VALUES ('revision', 0) ON CONFLICT (key) DO NOTHING
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_policies (
                    policy_id TEXT PRIMARY KEY,
                    payload JSONB NOT NULL,
                    updated_revision BIGINT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS contextpermit_policy_history (
                    revision BIGINT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    operation TEXT NOT NULL CHECK (operation IN ('upsert', 'delete')),
                    payload JSONB,
                    changed_at TIMESTAMPTZ NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_contextpermit_pg_history_policy
                ON contextpermit_policy_history(policy_id, revision)
            """)
            rows = conn.execute(
                "SELECT version FROM contextpermit_schema_migrations ORDER BY version"
            ).fetchall()
            versions = {int(_pg_column(row, "version")) for row in rows}
            if any(version > self.SCHEMA_VERSION for version in versions):
                raise RuntimeError("database schema is newer than this ContextPermit release")
            conn.execute(
                """
                INSERT INTO contextpermit_schema_migrations(version)
                VALUES (%s) ON CONFLICT (version) DO NOTHING
                """,
                (self.SCHEMA_VERSION,),
            )

    @staticmethod
    def _decode_policy(payload: Any) -> Policy:
        encoded = (
            payload
            if isinstance(payload, str)
            else json.dumps(payload, ensure_ascii=False, allow_nan=False)
        )
        return _policy_from_json(encoded)

    def snapshot(self) -> PolicySnapshot:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            revision_row = conn.execute(
                "SELECT value FROM contextpermit_metadata WHERE key = 'revision'"
            ).fetchone()
            if revision_row is None:
                raise RuntimeError("policy revision metadata is missing")
            rows = conn.execute(
                "SELECT payload FROM contextpermit_policies ORDER BY policy_id"
            ).fetchall()
            policies = tuple(self._decode_policy(_pg_column(row, "payload")) for row in rows)
            return PolicySnapshot(int(_pg_column(revision_row, "value")), policies)

    def save(self, policy: Policy, *, expected_revision: int | None = None) -> int:
        from psycopg.types.json import Jsonb

        payload = json.loads(_policy_to_json(policy))
        with self._pool.connection() as conn, conn.transaction():
            row = conn.execute(
                "SELECT value FROM contextpermit_metadata WHERE key = 'revision' FOR UPDATE"
            ).fetchone()
            if row is None:
                raise RuntimeError("policy revision metadata is missing")
            current = int(_pg_column(row, "value"))
            if expected_revision is not None and expected_revision != current:
                raise PolicyConflictError(
                    f"expected policy revision {expected_revision}, found {current}"
                )
            revision = current + 1
            conn.execute(
                "UPDATE contextpermit_metadata SET value = %s WHERE key = 'revision'",
                (revision,),
            )
            conn.execute(
                """
                INSERT INTO contextpermit_policies(policy_id, payload, updated_revision)
                VALUES (%s, %s, %s)
                ON CONFLICT(policy_id) DO UPDATE SET
                    payload = EXCLUDED.payload,
                    updated_revision = EXCLUDED.updated_revision
                """,
                (policy.id, Jsonb(payload), revision),
            )
            conn.execute(
                """
                INSERT INTO contextpermit_policy_history
                    (revision, policy_id, operation, payload, changed_at)
                VALUES (%s, %s, 'upsert', %s, CURRENT_TIMESTAMP)
                """,
                (revision, policy.id, Jsonb(payload)),
            )
            return revision

    def delete(
        self, policy_id: str, *, expected_revision: int | None = None
    ) -> tuple[bool, int]:
        with self._pool.connection() as conn, conn.transaction():
            row = conn.execute(
                "SELECT value FROM contextpermit_metadata WHERE key = 'revision' FOR UPDATE"
            ).fetchone()
            if row is None:
                raise RuntimeError("policy revision metadata is missing")
            current = int(_pg_column(row, "value"))
            if expected_revision is not None and expected_revision != current:
                raise PolicyConflictError(
                    f"expected policy revision {expected_revision}, found {current}"
                )
            deleted = conn.execute(
                "DELETE FROM contextpermit_policies WHERE policy_id = %s",
                (policy_id,),
            ).rowcount > 0
            if not deleted:
                return False, current
            revision = current + 1
            conn.execute(
                "UPDATE contextpermit_metadata SET value = %s WHERE key = 'revision'",
                (revision,),
            )
            conn.execute(
                """
                INSERT INTO contextpermit_policy_history
                    (revision, policy_id, operation, payload, changed_at)
                VALUES (%s, %s, 'delete', NULL, CURRENT_TIMESTAMP)
                """,
                (revision, policy_id),
            )
            return True, revision

    def history(
        self, *, after_revision: int = 0, limit: int = 100
    ) -> tuple[PolicyChange, ...]:
        if after_revision < 0:
            raise ValueError("after_revision must be non-negative")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT revision, policy_id, operation, payload, changed_at
                FROM contextpermit_policy_history
                WHERE revision > %s ORDER BY revision LIMIT %s
                """,
                (after_revision, limit),
            ).fetchall()
        return tuple(
            PolicyChange(
                revision=int(_pg_column(row, "revision")),
                policy_id=_pg_column(row, "policy_id"),
                operation=_pg_column(row, "operation"),
                policy=(
                    self._decode_policy(_pg_column(row, "payload"))
                    if _pg_column(row, "payload") is not None
                    else None
                ),
                changed_at=_pg_column(row, "changed_at"),
            )
            for row in rows
        )

    def close(self) -> None:
        if not self._closed:
            self._pool.close()
            self._closed = True

    def __enter__(self) -> PostgresPolicyStore:
        if self._closed:
            raise RuntimeError("PostgresPolicyStore is closed")
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
