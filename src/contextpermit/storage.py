"""Versioned SQLite policy storage with atomic updates and change history."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import RLock
from typing import Protocol

from contextpermit.models import Effect, Policy, _thaw


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    revision: int
    policies: tuple[Policy, ...]


@dataclass(frozen=True, slots=True)
class PolicyChange:
    revision: int
    policy_id: str
    operation: str
    policy: Policy | None
    changed_at: datetime


class PolicyConflictError(RuntimeError):
    """Raised when a policy write is based on a stale store revision."""


class PolicyStore(Protocol):
    """Contract implemented by persistent policy backends."""

    def snapshot(self) -> PolicySnapshot: ...

    def save(self, policy: Policy, *, expected_revision: int | None = None) -> int: ...

    def delete(
        self, policy_id: str, *, expected_revision: int | None = None
    ) -> tuple[bool, int]: ...


def _policy_to_json(policy: Policy) -> str:
    payload = {
        "id": policy.id,
        "effect": Effect(policy.effect).value,
        "actions": sorted(policy.actions),
        "resource_types": sorted(policy.resource_types),
        "required_roles": sorted(policy.required_roles),
        "required_relations": sorted(policy.required_relations),
        "principal_attributes": _thaw(policy.principal_attributes),
        "resource_attributes": _thaw(policy.resource_attributes),
        "priority": policy.priority,
        "enabled": policy.enabled,
    }
    try:
        return json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("policy attributes must contain JSON-compatible values") from exc


def _policy_from_json(payload: str) -> Policy:
    value = json.loads(payload)
    if not isinstance(value, dict):
        raise ValueError("stored policy must be a JSON object")
    return Policy(
        id=value["id"],
        effect=Effect(value["effect"]),
        actions=frozenset(value["actions"]),
        resource_types=frozenset(value["resource_types"]),
        required_roles=frozenset(value["required_roles"]),
        required_relations=frozenset(value.get("required_relations", ())),
        principal_attributes=value["principal_attributes"],
        resource_attributes=value["resource_attributes"],
        priority=value["priority"],
        enabled=value["enabled"],
    )


class SQLitePolicyStore:
    """Thread-safe, durable policy store for a single-host deployment.

    SQLite transactions make policy writes and history entries atomic. This
    backend is suitable for local development and single-node deployments;
    use a server database for multi-host production deployments.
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
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.execute("PRAGMA busy_timeout = 30000")
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS contextpermit_metadata (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO contextpermit_metadata (key, value)
                    VALUES ('revision', 0);
                CREATE TABLE IF NOT EXISTS contextpermit_policies (
                    policy_id TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    updated_revision INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS contextpermit_policy_history (
                    revision INTEGER PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    operation TEXT NOT NULL CHECK (operation IN ('upsert', 'delete')),
                    payload TEXT,
                    changed_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_contextpermit_history_policy
                    ON contextpermit_policy_history(policy_id, revision);
                """
            )

    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            self._connection.execute("BEGIN")
            try:
                revision = self._revision()
                rows = self._connection.execute(
                    "SELECT payload FROM contextpermit_policies ORDER BY policy_id"
                ).fetchall()
                policies = tuple(_policy_from_json(row["payload"]) for row in rows)
                self._connection.commit()
                return PolicySnapshot(revision=revision, policies=policies)
            except Exception:
                self._connection.rollback()
                raise

    def save(
        self,
        policy: Policy,
        *,
        expected_revision: int | None = None,
    ) -> int:
        payload = _policy_to_json(policy)
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                current_revision = self._revision()
                if (
                    expected_revision is not None
                    and expected_revision != current_revision
                ):
                    raise PolicyConflictError(
                        f"expected policy revision {expected_revision}, "
                        f"found {current_revision}"
                    )
                revision = self._next_revision()
                self._connection.execute(
                    """
                    INSERT INTO contextpermit_policies(policy_id, payload, updated_revision)
                    VALUES (?, ?, ?)
                    ON CONFLICT(policy_id) DO UPDATE SET
                        payload = excluded.payload,
                        updated_revision = excluded.updated_revision
                    """,
                    (policy.id, payload, revision),
                )
                self._connection.execute(
                    """
                    INSERT INTO contextpermit_policy_history
                        (revision, policy_id, operation, payload, changed_at)
                    VALUES (?, ?, 'upsert', ?, ?)
                    """,
                    (revision, policy.id, payload, datetime.now(UTC).isoformat()),
                )
                self._connection.commit()
                return revision
            except Exception:
                self._connection.rollback()
                raise

    def delete(
        self,
        policy_id: str,
        *,
        expected_revision: int | None = None,
    ) -> tuple[bool, int]:
        with self._lock:
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                current_revision = self._revision()
                if (
                    expected_revision is not None
                    and expected_revision != current_revision
                ):
                    raise PolicyConflictError(
                        f"expected policy revision {expected_revision}, "
                        f"found {current_revision}"
                    )
                cursor = self._connection.execute(
                    "DELETE FROM contextpermit_policies WHERE policy_id = ?",
                    (policy_id,),
                )
                if cursor.rowcount == 0:
                    revision = self._revision()
                    self._connection.commit()
                    return False, revision
                revision = self._next_revision()
                self._connection.execute(
                    """
                    INSERT INTO contextpermit_policy_history
                        (revision, policy_id, operation, payload, changed_at)
                    VALUES (?, ?, 'delete', NULL, ?)
                    """,
                    (revision, policy_id, datetime.now(UTC).isoformat()),
                )
                self._connection.commit()
                return True, revision
            except Exception:
                self._connection.rollback()
                raise

    def history(
        self,
        *,
        after_revision: int = 0,
        limit: int = 100,
    ) -> tuple[PolicyChange, ...]:
        if after_revision < 0:
            raise ValueError("after_revision must be non-negative")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT revision, policy_id, operation, payload, changed_at
                FROM contextpermit_policy_history
                WHERE revision > ?
                ORDER BY revision
                LIMIT ?
                """,
                (after_revision, limit),
            ).fetchall()
        return tuple(
            PolicyChange(
                revision=row["revision"],
                policy_id=row["policy_id"],
                operation=row["operation"],
                policy=(
                    _policy_from_json(row["payload"])
                    if row["payload"] is not None
                    else None
                ),
                changed_at=datetime.fromisoformat(row["changed_at"]),
            )
            for row in rows
        )

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self) -> SQLitePolicyStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _revision(self) -> int:
        row = self._connection.execute(
            "SELECT value FROM contextpermit_metadata WHERE key = 'revision'"
        ).fetchone()
        return int(row["value"])

    def _next_revision(self) -> int:
        revision = self._revision() + 1
        self._connection.execute(
            "UPDATE contextpermit_metadata SET value = ? WHERE key = 'revision'",
            (revision,),
        )
        return revision
