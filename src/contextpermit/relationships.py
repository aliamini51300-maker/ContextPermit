"""Direct relationship storage with tenant and expiry-aware lookups.

The in-memory implementation is intended for tests, local development, and
single-process applications. Multi-instance deployments should provide a
shared implementation of RelationshipStore.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from threading import RLock
from typing import Protocol

from contextpermit.models import RelationshipTuple
from contextpermit.relationship_audit import (
    RelationshipMutationEvent,
    RelationshipMutationRecord,
)


class RelationshipStore(Protocol):
    """Atomic read contract consumed by the authorization engine."""

    def has_relationships(
        self,
        *,
        subject_id: str,
        relations: frozenset[str],
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]: ...

    def has_relationship(
        self,
        *,
        subject_id: str,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> bool: ...


class RelationshipLookupBackend(Protocol):
    """Read-only reverse lookup used during graph traversal."""

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]: ...


class RelationshipGraphBackend(RelationshipLookupBackend, Protocol):
    """Direct tuple backend with reverse lookup for bounded graph traversal."""

    def grant(
        self, relationship: RelationshipTuple, *, actor_id: str | None = None,
        request_id: str | None = None,
    ) -> None: ...

    def revoke(
        self, relationship: RelationshipTuple, *, actor_id: str | None = None,
        request_id: str | None = None,
    ) -> bool: ...

    def read_mutation_events(
        self, *, after_id: int = 0, limit: int = 100
    ) -> tuple[RelationshipMutationRecord, ...]: ...

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]: ...

    def has_relationships(
        self,
        *,
        subject_id: str,
        relations: frozenset[str],
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]: ...


class InMemoryRelationshipStore:
    """Thread-safe direct relationship store with explicit grant/revoke methods."""

    def __init__(self, relationships: tuple[RelationshipTuple, ...] = ()) -> None:
        self._lock = RLock()
        self._items: dict[tuple[str, str, str, str, str], RelationshipTuple] = {}
        self._mutation_events: list[RelationshipMutationRecord] = []
        for relationship in relationships:
            self.grant(relationship)

    @staticmethod
    def _key(
        subject_id: str,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
    ) -> tuple[str, str, str, str, str]:
        return subject_id, relation, object_type, object_id, tenant_id

    def grant(
        self,
        relationship: RelationshipTuple,
        *,
        actor_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        """Create or replace a tuple and record the mutation under the same lock."""
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        key = self._key(
            relationship.subject_id,
            relationship.relation,
            relationship.object_type,
            relationship.object_id,
            relationship.tenant_id,
        )
        event = RelationshipMutationEvent("grant", relationship, actor_id, request_id)
        with self._lock:
            self._items[key] = relationship
            self._mutation_events.append(
                RelationshipMutationRecord(len(self._mutation_events) + 1, event)
            )

    def revoke(
        self,
        relationship: RelationshipTuple,
        *,
        actor_id: str | None = None,
        request_id: str | None = None,
    ) -> bool:
        """Remove the exact subject/relation/object/tenant tuple."""
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        key = self._key(
            relationship.subject_id,
            relationship.relation,
            relationship.object_type,
            relationship.object_id,
            relationship.tenant_id,
        )
        event = RelationshipMutationEvent("revoke", relationship, actor_id, request_id)
        with self._lock:
            removed = self._items.pop(key, None) is not None
            if removed:
                self._mutation_events.append(
                    RelationshipMutationRecord(len(self._mutation_events) + 1, event)
                )
            return removed

    def read_mutation_events(
        self, *, after_id: int = 0, limit: int = 100
    ) -> tuple[RelationshipMutationRecord, ...]:
        if after_id < 0:
            raise ValueError("after_id must be non-negative")
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._lock:
            return tuple(
                record for record in self._mutation_events if record.id > after_id
            )[:limit]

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
        """Read a set of relations under one lock for a consistent local view."""
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        instant = now.astimezone(UTC)
        found: set[str] = set()
        with self._lock:
            for relation in relations:
                key = self._key(subject_id, relation, object_type, object_id, tenant_id)
                relationship = self._items.get(key)
                if relationship is not None and (
                    relationship.expires_at is None or relationship.expires_at > instant
                ):
                    found.add(relation)
        return frozenset(found)

    @contextmanager
    def snapshot(self) -> Iterator[InMemoryRelationshipStore]:
        """Hold one immutable-in-time view against local grant/revoke operations."""
        with self._lock:
            yield self

    def subjects_for(
        self,
        *,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        """Return unexpired subjects for one exact tenant-scoped object relation."""
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        instant = now.astimezone(UTC)
        with self._lock:
            return frozenset(
                item.subject_id
                for item in self._items.values()
                if item.relation == relation
                and item.object_type == object_type
                and item.object_id == object_id
                and item.tenant_id == tenant_id
                and (item.expires_at is None or item.expires_at > instant)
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


class RelationshipGraphStore:
    """Bounded group-inheritance resolver over a direct relationship backend.

    A user belongs to a group through a tuple such as
    (user, "member", "group", "group:<id>"). A group receives access through
    a normal tuple such as ("group:<id>", "viewer", "document", document_id).
    Nested groups are supported by following the same membership relation.
    """

    def __init__(
        self,
        backend: RelationshipGraphBackend,
        *,
        membership_relation: str = "member",
        group_object_type: str = "group",
        max_depth: int = 8,
        max_nodes: int = 1_000,
        max_queries: int = 256,
        group_subject_prefix: str = "group:",
    ) -> None:
        if not membership_relation.strip() or any(
            character.isspace() for character in membership_relation
        ):
            raise ValueError("membership_relation must be a non-empty token")
        if not group_object_type.strip():
            raise ValueError("group_object_type must be non-empty")
        if not group_subject_prefix.strip() or any(
            character.isspace() for character in group_subject_prefix
        ):
            raise ValueError("group_subject_prefix must be a non-empty token")
        if not 0 <= max_depth <= 32:
            raise ValueError("max_depth must be between 0 and 32")
        if not 1 <= max_nodes <= 100_000:
            raise ValueError("max_nodes must be between 1 and 100000")
        if not 1 <= max_queries <= 10_000:
            raise ValueError("max_queries must be between 1 and 10000")
        self._backend = backend
        self.membership_relation = membership_relation
        self.group_object_type = group_object_type
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.max_queries = max_queries
        self.group_subject_prefix = group_subject_prefix

    def grant(
        self, relationship: RelationshipTuple, *, actor_id: str | None = None,
        request_id: str | None = None,
    ) -> None:
        self._backend.grant(relationship, actor_id=actor_id, request_id=request_id)

    def revoke(
        self, relationship: RelationshipTuple, *, actor_id: str | None = None,
        request_id: str | None = None,
    ) -> bool:
        return self._backend.revoke(relationship, actor_id=actor_id, request_id=request_id)

    def read_mutation_events(
        self, *, after_id: int = 0, limit: int = 100
    ) -> tuple[RelationshipMutationRecord, ...]:
        return self._backend.read_mutation_events(after_id=after_id, limit=limit)

    def close(self) -> None:
        close = getattr(self._backend, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> RelationshipGraphStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _has_path(
        self,
        *,
        subject_id: str,
        relation: str,
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
        budget: dict[str, int],
        backend: RelationshipLookupBackend,
    ) -> bool:
        if subject_id.startswith(self.group_subject_prefix):
            raise ValueError("principal IDs must not use the reserved group subject prefix")
        frontier = {object_id}
        visited_groups: set[str] = set()
        for depth in range(self.max_depth + 1):
            next_frontier: set[str] = set()
            for current_object_id in sorted(frontier):
                budget["queries"] += 1
                if budget["queries"] > self.max_queries:
                    raise RuntimeError("relationship graph query budget exceeded")
                subjects = backend.subjects_for(
                    relation=relation if depth == 0 else self.membership_relation,
                    object_type=object_type if depth == 0 else self.group_object_type,
                    object_id=current_object_id,
                    tenant_id=tenant_id,
                    now=now,
                )
                if not isinstance(subjects, (set, frozenset)) or not all(
                    isinstance(value, str) for value in subjects
                ):
                    raise TypeError("relationship backend returned invalid subjects")
                budget["nodes"] += len(subjects)
                if budget["nodes"] > self.max_nodes:
                    raise RuntimeError("relationship graph node budget exceeded")
                if subject_id in subjects:
                    return True
                if depth < self.max_depth:
                    next_frontier.update(
                        value
                        for value in subjects
                        if value.startswith(self.group_subject_prefix)
                        and value not in visited_groups
                    )
            visited_groups.update(frontier)
            frontier = next_frontier
            if not frontier:
                return False
        return False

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
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        # Budgets apply to the entire batch so adding policy relations cannot
        # multiply the configured work limit. Built-in stores expose snapshot()
        # so every graph frontier is read from one consistent database view.
        snapshot = getattr(self._backend, "snapshot", None)
        if callable(snapshot):
            with snapshot() as backend:
                return self._has_relationships_from_backend(
                    backend, subject_id, relations, object_type, object_id, tenant_id, now
                )
        return self._has_relationships_from_backend(
            self._backend, subject_id, relations, object_type, object_id, tenant_id, now
        )

    def _has_relationships_from_backend(
        self,
        backend: RelationshipLookupBackend,
        subject_id: str,
        relations: frozenset[str],
        object_type: str,
        object_id: str,
        tenant_id: str,
        now: datetime,
    ) -> frozenset[str]:
        budget = {"nodes": 0, "queries": 0}
        found = {
            relation
            for relation in sorted(relations)
            if self._has_path(
                subject_id=subject_id,
                relation=relation,
                object_type=object_type,
                object_id=object_id,
                tenant_id=tenant_id,
                now=now,
                budget=budget,
                backend=backend,
            )
        }
        return frozenset(found)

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
