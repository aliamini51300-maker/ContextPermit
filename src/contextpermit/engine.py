"""Deterministic, fail-closed authorization engine."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from threading import RLock

from contextpermit.audit import AuditEvent, AuditSink
from contextpermit.models import Action, Decision, Effect, Policy, Principal, Resource
from contextpermit.storage import PolicySnapshot, PolicyStore


class AuthorizationEngine:
    """Authorize resources using a deterministic, optionally persistent policy store.

    When a store is configured, its revision is checked on every authorization
    request. Changes made by another process therefore take effect on the next
    request handled by this engine instance.
    """

    def __init__(
        self,
        policies: Iterable[Policy] = (),
        *,
        audit_sink: AuditSink | None = None,
        policy_store: PolicyStore | None = None,
    ) -> None:
        self._lock = RLock()
        self._policies: dict[str, Policy] = {}
        self._audit_sink = audit_sink
        self._policy_store = policy_store
        self._store_revision = -1
        initial_policies = tuple(policies)
        if policy_store is not None and initial_policies:
            raise ValueError(
                "when policy_store is configured, add initial policies to the store first"
            )
        self._policies = {policy.id: policy for policy in initial_policies}
        if policy_store is not None:
            snapshot = policy_store.snapshot()
            self._policies = {policy.id: policy for policy in snapshot.policies}
            self._store_revision = snapshot.revision

    def add_policy(
        self,
        policy: Policy,
        *,
        expected_revision: int | None = None,
    ) -> int | None:
        if self._policy_store is not None:
            revision = self._policy_store.save(
                policy, expected_revision=expected_revision
            )
            self._refresh_from_store(minimum_revision=revision)
            return revision
        if expected_revision is not None:
            raise ValueError("expected_revision requires a persistent policy store")
        with self._lock:
            self._policies[policy.id] = policy
        return None

    def remove_policy(
        self,
        policy_id: str,
        *,
        expected_revision: int | None = None,
    ) -> bool:
        if self._policy_store is not None:
            deleted, revision = self._policy_store.delete(
                policy_id, expected_revision=expected_revision
            )
            self._refresh_from_store(minimum_revision=revision)
            return deleted
        if expected_revision is not None:
            raise ValueError("expected_revision requires a persistent policy store")
        with self._lock:
            return self._policies.pop(policy_id, None) is not None

    @property
    def policy_snapshot(self) -> PolicySnapshot | None:
        if self._policy_store is None:
            return None
        return self._policy_store.snapshot()

    @property
    def policy_revision(self) -> int | None:
        snapshot = self.policy_snapshot
        return snapshot.revision if snapshot is not None else None

    def list_policies(self) -> tuple[Policy, ...]:
        self._refresh_from_store()
        with self._lock:
            return tuple(sorted(self._policies.values(), key=lambda item: item.id))

    def authorize(
        self,
        *,
        principal: Principal,
        action: Action,
        resource: Resource,
        now: datetime | None = None,
    ) -> Decision:
        instant = now or datetime.now(UTC)
        if instant.tzinfo is None or instant.utcoffset() is None:
            raise ValueError("now must be timezone-aware")

        checks = (
            (principal.revoked, "principal_revoked"),
            (resource.revoked, "resource_revoked"),
            (
                principal.expires_at is not None and principal.expires_at <= instant,
                "principal_expired",
            ),
            (
                resource.expires_at is not None and resource.expires_at <= instant,
                "resource_expired",
            ),
            (principal.tenant_id != resource.tenant_id, "tenant_mismatch"),
        )
        for failed, reason in checks:
            if failed:
                return self._finish(False, reason, principal, action, resource, instant)

        self._refresh_from_store()
        with self._lock:
            policies = tuple(self._policies.values())
        matching = [
            policy
            for policy in policies
            if policy.enabled and self._matches(policy, principal, action, resource)
        ]
        if not matching:
            return self._finish(
                False, "no_matching_policy", principal, action, resource, instant
            )

        priority = max(policy.priority for policy in matching)
        winners = [policy for policy in matching if policy.priority == priority]
        denied = any(policy.effect is Effect.DENY for policy in winners)
        ids = tuple(sorted(policy.id for policy in winners))
        return self._finish(
            not denied,
            "policy_denied" if denied else "policy_allowed",
            principal,
            action,
            resource,
            instant,
            ids,
        )

    def _refresh_from_store(self, *, minimum_revision: int = -1) -> None:
        if self._policy_store is None:
            return
        snapshot = self._policy_store.snapshot()
        with self._lock:
            if snapshot.revision > self._store_revision:
                self._policies = {policy.id: policy for policy in snapshot.policies}
                self._store_revision = snapshot.revision
            if self._store_revision < minimum_revision:
                raise RuntimeError("policy store returned a stale snapshot")

    @staticmethod
    def _matches(
        policy: Policy,
        principal: Principal,
        action: Action,
        resource: Resource,
    ) -> bool:
        return (
            (not policy.actions or action.name in policy.actions)
            and (not policy.resource_types or resource.type in policy.resource_types)
            and policy.required_roles.issubset(principal.roles)
            and all(
                principal.attributes.get(key) == value
                for key, value in policy.principal_attributes.items()
            )
            and all(
                resource.attributes.get(key) == value
                for key, value in policy.resource_attributes.items()
            )
        )

    def _finish(
        self,
        allowed: bool,
        reason: str,
        principal: Principal,
        action: Action,
        resource: Resource,
        instant: datetime,
        ids: tuple[str, ...] = (),
    ) -> Decision:
        decision = Decision(
            allowed,
            reason,
            principal.id,
            resource.id,
            action.name,
            ids,
            instant,
        )
        if self._audit_sink is not None:
            self._audit_sink.record(AuditEvent(decision, instant))
        return decision
