"""Durable direct relationship stores for SQLite and PostgreSQL."""
from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Any

from contextpermit.models import RelationshipTuple


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return value.astimezone(UTC)


def _relationship_key(
    relationship: RelationshipTuple,
) -> tuple[str, str, str, str, str]:
    return (
        relationship.subject_id,
        relationship.relation,
        relationship.object_type,
        relationship.object_id,
        relationship.tenant_id,
    )


class SQLiteRelationshipStore:
    """Durable, thread-safe relationship storage for a single host."""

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
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contextpermit_relationships (
                subject_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                object_type TEXT NOT NULL,
                object_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                expires_at TEXT,
                PRIMARY KEY (subject_id, relation, object_type, object_id, tenant_id)
            )
            """
        )

    def grant(self, relationship: RelationshipTuple) -> None:
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        expires_at = (
            relationship.expires_at.astimezone(UTC).isoformat()
            if relationship.expires_at is not None
            else None
        )
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO contextpermit_relationships
                    (subject_id, relation, object_type, object_id, tenant_id, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(subject_id, relation, object_type, object_id, tenant_id)
                DO UPDATE SET expires_at = excluded.expires_at
                """,
                (*_relationship_key(relationship), expires_at),
            )

    def revoke(self, relationship: RelationshipTuple) -> bool:
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        with self._lock:
            cursor = self._connection.execute(
                """
                DELETE FROM contextpermit_relationships
                WHERE subject_id = ? AND relation = ? AND object_type = ?
                  AND object_id = ? AND tenant_id = ?
                """,
                _relationship_key(relationship),
            )
            return cursor.rowcount > 0

    def has_relationships(
        self,
        *,
        subject_id: str,
        relations: frozenset[str],
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        instant = _utc(now)
        if not relations:
            return frozenset()
        placeholders = ",".join("?" for _ in relations)
        query = (
            "SELECT relation, expires_at FROM contextpermit_relationships "
            "WHERE subject_id = ? AND object_type = ? AND object_id = ? "
            f"AND tenant_id = ? AND relation IN ({placeholders})"
        )
        parameters = (subject_id, object_type, object_id, tenant_id, *sorted(relations))
        with self._lock:
            rows = self._connection.execute(query, parameters).fetchall()
        found = {
            relation
            for relation, expiry_value in rows
            if expiry_value is None or datetime.fromisoformat(expiry_value) > instant
        }
        return frozenset(found)

    @contextmanager
    def snapshot(self) -> Iterator[SQLiteRelationshipStore]:
        """Keep all graph frontier reads in one SQLite read transaction."""
        with self._lock:
            self._connection.execute("BEGIN")
            try:
                yield self
                self._connection.execute("COMMIT")
            except BaseException:
                if self._connection.in_transaction:
                    self._connection.execute("ROLLBACK")
                raise

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        instant = _utc(now)
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT subject_id, expires_at FROM contextpermit_relationships
                WHERE relation = ? AND object_type = ? AND object_id = ? AND tenant_id = ?
                """,
                (relation, object_type, object_id, tenant_id),
            ).fetchall()
        return frozenset(
            subject_id
            for subject_id, expiry_value in rows
            if expiry_value is None or datetime.fromisoformat(expiry_value) > instant
        )

    def has_relationship(
        self,
        *,
        subject_id: str,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> bool:
        return relation in self.has_relationships(
            subject_id=subject_id,
            relations=frozenset({relation}),
            object_type=object_type,
            object_id=object_id,
            tenant_id=tenant_id,
            now=now,
        )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLiteRelationshipStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class _PostgresRelationshipSnapshot:
    """Read-only relationship view pinned to one PostgreSQL transaction."""

    def __init__(self, connection: Any) -> None:
        self._connection = connection

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        instant = _utc(now)
        rows = self._connection.execute(
            """
            SELECT subject_id FROM contextpermit_relationships
            WHERE relation = %s AND object_type = %s AND object_id = %s
              AND tenant_id = %s AND (expires_at IS NULL OR expires_at > %s)
            """,
            (relation, object_type, object_id, tenant_id, instant),
        ).fetchall()
        return frozenset(row[0] for row in rows)


class PostgresRelationshipStore:
    """Shared relationship storage for multi-process and multi-host deployments."""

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
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise ImportError(
                "PostgreSQL support requires psycopg; install contextpermit[postgres]"
            ) from exc
        self._pool = ConnectionPool(
            conninfo=conninfo,
            min_size=min_size,
            max_size=max_size,
            timeout=timeout,
            open=True,
        )
        if initialize_schema:
            try:
                with self._pool.connection() as conn, conn.transaction():
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS contextpermit_relationships (
                            subject_id TEXT NOT NULL,
                            relation TEXT NOT NULL,
                            object_type TEXT NOT NULL,
                            object_id TEXT NOT NULL,
                            tenant_id TEXT NOT NULL,
                            expires_at TIMESTAMPTZ,
                            PRIMARY KEY (
                                subject_id, relation, object_type, object_id, tenant_id
                            )
                        )
                        """
                    )
            except Exception:
                self._pool.close()
                raise

    def grant(self, relationship: RelationshipTuple) -> None:
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        with self._pool.connection() as conn, conn.transaction():
            conn.execute(
                """
                INSERT INTO contextpermit_relationships
                    (subject_id, relation, object_type, object_id, tenant_id, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT(subject_id, relation, object_type, object_id, tenant_id)
                DO UPDATE SET expires_at = EXCLUDED.expires_at
                """,
                (*_relationship_key(relationship), relationship.expires_at),
            )

    def revoke(self, relationship: RelationshipTuple) -> bool:
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        with self._pool.connection() as conn, conn.transaction():
            result = conn.execute(
                """
                DELETE FROM contextpermit_relationships
                WHERE subject_id = %s AND relation = %s AND object_type = %s
                  AND object_id = %s AND tenant_id = %s
                """,
                _relationship_key(relationship),
            )
            return result.rowcount > 0

    def has_relationships(
        self,
        *,
        subject_id: str,
        relations: frozenset[str],
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        instant = _utc(now)
        if not relations:
            return frozenset()
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT relation FROM contextpermit_relationships
                WHERE subject_id = %s AND relation = ANY(%s)
                  AND object_type = %s AND object_id = %s AND tenant_id = %s
                  AND (expires_at IS NULL OR expires_at > %s)
                """,
                (subject_id, sorted(relations), object_type, object_id, tenant_id, instant),
            ).fetchall()
        return frozenset(row[0] for row in rows)

    @contextmanager
    def snapshot(self) -> Iterator[_PostgresRelationshipSnapshot]:
        """Pin graph traversal to one repeatable-read, read-only snapshot."""
        with self._pool.connection() as conn:
            with conn.transaction():
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                yield _PostgresRelationshipSnapshot(conn)

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        instant = _utc(now)
        with self._pool.connection() as conn:
            rows = conn.execute(
                """
                SELECT subject_id FROM contextpermit_relationships
                WHERE relation = %s AND object_type = %s AND object_id = %s
                  AND tenant_id = %s AND (expires_at IS NULL OR expires_at > %s)
                """,
                (relation, object_type, object_id, tenant_id, instant),
            ).fetchall()
        return frozenset(row[0] for row in rows)

    def has_relationship(
        self,
        *,
        subject_id: str,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> bool:
        return relation in self.has_relationships(
            subject_id=subject_id,
            relations=frozenset({relation}),
            object_type=object_type,
            object_id=object_id,
            tenant_id=tenant_id,
            now=now,
        )

    def close(self) -> None:
        self._pool.close()

    def __enter__(self) -> PostgresRelationshipStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
