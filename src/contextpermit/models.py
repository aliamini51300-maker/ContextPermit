"""Immutable domain models."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from math import isfinite
from types import MappingProxyType
from typing import Any, cast


def utc_now() -> datetime:
    return datetime.now(UTC)


def _freeze(value: Any) -> Any:
    """Recursively detach and freeze strict JSON-compatible values.

    Rejecting arbitrary Python objects is important: deepcopy alone does not
    make user-defined objects immutable, and such objects cannot be safely
    persisted or canonically signed as policy attributes.
    """
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not isfinite(value):
            raise ValueError("attribute numbers must be finite JSON numbers")
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("attribute object keys must be strings")
            frozen[key] = _freeze(item)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    raise ValueError(
        "attributes must contain only JSON-compatible objects, arrays, strings, "
        "finite numbers, booleans, or null"
    )


def _thaw(value: Any) -> Any:
    """Return ordinary containers for serialization and API response models."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _mapping(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """Take a recursively detached, read-only copy of caller-supplied attributes."""
    if value is None:
        value = {}
    if not isinstance(value, Mapping):
        raise ValueError("attributes must be a JSON object with string keys")
    return cast(Mapping[str, Any], _freeze(value))


def _aware(value: datetime | None, name: str) -> None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError(f"{name} must be timezone-aware")


@dataclass(frozen=True, slots=True)
class Principal:
    id: str
    tenant_id: str
    roles: frozenset[str] = frozenset()
    attributes: Mapping[str, Any] = field(default_factory=dict)
    expires_at: datetime | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.tenant_id.strip():
            raise ValueError("principal id and tenant_id must be non-empty")
        object.__setattr__(self, "roles", frozenset(self.roles))
        object.__setattr__(self, "attributes", _mapping(self.attributes))
        _aware(self.expires_at, "expires_at")


@dataclass(frozen=True, slots=True)
class Action:
    name: str

    def __post_init__(self) -> None:
        if not self.name.strip() or ":" not in self.name:
            raise ValueError("action must be namespaced, e.g. document:read")


@dataclass(frozen=True, slots=True)
class Resource:
    id: str
    type: str
    tenant_id: str
    attributes: Mapping[str, Any] = field(default_factory=dict)
    expires_at: datetime | None = None
    revoked: bool = False

    def __post_init__(self) -> None:
        if not self.id.strip() or not self.type.strip() or not self.tenant_id.strip():
            raise ValueError("resource id, type, and tenant_id must be non-empty")
        object.__setattr__(self, "attributes", _mapping(self.attributes))
        _aware(self.expires_at, "expires_at")


class Effect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class Policy:
    id: str
    effect: Effect | str
    actions: frozenset[str] = frozenset()
    resource_types: frozenset[str] = frozenset()
    required_roles: frozenset[str] = frozenset()
    principal_attributes: Mapping[str, Any] = field(default_factory=dict)
    resource_attributes: Mapping[str, Any] = field(default_factory=dict)
    priority: int = 0
    enabled: bool = True
    required_relations: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("policy id must be non-empty")
        object.__setattr__(self, "effect", Effect(self.effect))
        object.__setattr__(self, "actions", frozenset(self.actions))
        object.__setattr__(self, "resource_types", frozenset(self.resource_types))
        object.__setattr__(self, "required_roles", frozenset(self.required_roles))
        relations = frozenset(self.required_relations)
        if len(relations) > 100:
            raise ValueError("required_relations cannot contain more than 100 entries")
        if any(
            not isinstance(item, str)
            or not item.strip()
            or any(character.isspace() for character in item)
            for item in relations
        ):
            raise ValueError(
                "required_relations must contain non-empty relation names without whitespace"
            )
        object.__setattr__(self, "required_relations", relations)
        object.__setattr__(self, "principal_attributes", _mapping(self.principal_attributes))
        object.__setattr__(self, "resource_attributes", _mapping(self.resource_attributes))


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    principal_id: str
    resource_id: str
    action: str
    matched_policy_ids: tuple[str, ...] = ()
    evaluated_at: datetime = field(default_factory=utc_now)

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True, slots=True)
class RelationshipTuple:
    """A direct, tenant-scoped relationship between a subject and an object."""

    subject_id: str
    relation: str
    object_type: str
    object_id: str
    tenant_id: str
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        values = (
            self.subject_id,
            self.relation,
            self.object_type,
            self.object_id,
            self.tenant_id,
        )
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("relationship tuple fields must be non-empty strings")
        if any(character.isspace() for character in self.relation):
            raise ValueError("relationship relation must not contain whitespace")
        _aware(self.expires_at, "expires_at")


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    """Safe, value-free explanation of one policy evaluation."""

    policy_id: str
    matched: bool
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AuthorizationExplanation:
    """A decision plus a deterministic explanation of evaluated policies."""

    decision: Decision
    policy_evaluations: tuple[PolicyEvaluation, ...] = ()
