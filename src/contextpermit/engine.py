"""Deterministic, fail-closed authorization engine."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from threading import RLock

from contextpermit.audit import AuditEvent, AuditSink
from contextpermit.models import Action, Decision, Effect, Policy, Principal, Resource


class AuthorizationEngine:
    """Authorize a resource before it is exposed to an AI model.

    Tenant mismatch, revocation, expiry, and no matching policy always deny.
    Highest policy priority wins; DENY wins ties.
    """

    def __init__(
        self,
        policies: Iterable[Policy] = (),
        *,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self._lock = RLock()
        self._policies: dict[str, Policy] = {}
        self._audit_sink = audit_sink
        for policy in policies:
            self.add_policy(policy)

    def add_policy(self, policy: Policy) -> None:
        with self._lock:
            self._policies[policy.id] = policy

    def remove_policy(self, policy_id: str) -> bool:
        with self._lock:
            return self._policies.pop(policy_id, None) is not None

    def list_policies(self) -> tuple[Policy, ...]:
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
