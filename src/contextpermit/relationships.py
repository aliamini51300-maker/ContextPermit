"""Direct relationship storage with tenant and expiry-aware lookups.

The in-memory implementation is intended for tests, local development, and
single-process applications. Multi-instance deployments should provide a
shared implementation of RelationshipStore.
"""
from __future__ import annotations

from datetime import UTC, datetime
from threading import RLock
from typing import Protocol

from contextpermit.models import RelationshipTuple


class RelationshipStore(Protocol):
    """Read contract consumed by the authorization engine."""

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


class InMemoryRelationshipStore:
    """Thread-safe direct relationship store with explicit grant/revoke methods."""

    def __init__(self, relationships: tuple[RelationshipTuple, ...] = ()) -> None:
        self._lock = RLock()
        self._items: dict[tuple[str, str, str, str, str], RelationshipTuple] = {}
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

    def grant(self, relationship: RelationshipTuple) -> None:
        """Create or replace a direct relationship tuple."""
        if not isinstance(relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        key = self._key(
            relationship.subject_id,
            relationship.relation,
            relationship.object_type,
            relationship.object_id,
            relationship.tenant_id,
        )
        with self._lock:
            self._items[key] = relationship

    def revoke(self, relationship: RelationshipTuple) -> bool:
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
        with self._lock:
            return self._items.pop(key, None) is not None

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
        """Return true only for an exact, same-tenant, non-expired tuple."""
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        key = self._key(subject_id, relation, object_type, object_id, tenant_id)
        with self._lock:
            relationship = self._items.get(key)
        if relationship is None:
            return False
        return relationship.expires_at is None or relationship.expires_at > now.astimezone(UTC)
