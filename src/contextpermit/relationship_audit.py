"""Audit records for relationship grant and revoke operations."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

from contextpermit.models import RelationshipTuple


@dataclass(frozen=True, slots=True)
class RelationshipMutationEvent:
    """A relationship mutation attempt that changed stored authorization state.

    actor_id should only be supplied from a host-verified identity. ContextPermit
    stores the value but cannot authenticate the actor or authorize the mutation.
    """

    operation: Literal["grant", "revoke"]
    relationship: RelationshipTuple
    actor_id: str | None = None
    request_id: str | None = None
    recorded_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        if self.operation not in ("grant", "revoke"):
            raise ValueError("operation must be grant or revoke")
        if not isinstance(self.relationship, RelationshipTuple):
            raise TypeError("relationship must be a RelationshipTuple")
        for name, value in (("actor_id", self.actor_id), ("request_id", self.request_id)):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ValueError(f"{name} must be a non-empty string when supplied")
        if self.recorded_at.tzinfo is None or self.recorded_at.utcoffset() is None:
            raise ValueError("recorded_at must be timezone-aware")
        object.__setattr__(self, "recorded_at", self.recorded_at.astimezone(UTC))


@dataclass(frozen=True, slots=True)
class RelationshipMutationRecord:
    id: int
    event: RelationshipMutationEvent
