"""Deterministic, fail-closed authorization engine."""
from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from threading import RLock

from contextpermit.audit import AuditEvent, AuditSink
from contextpermit.models import (
    Action,
    AuthorizationExplanation,
    Decision,
    Effect,
    Policy,
    PolicyEvaluation,
    Principal,
    Resource,
)
from contextpermit.relationships import RelationshipStore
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
        relationship_store: RelationshipStore | None = None,
    ) -> None:
        self._lock = RLock()
        self._policies: dict[str, Policy] = {}
        self._audit_sink = audit_sink
        self._policy_store = policy_store
        self._relationship_store = relationship_store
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
        result = self._evaluate(
            principal=principal, action=action, resource=resource, now=now, explain=False
        )
        if not isinstance(result, Decision):
            raise RuntimeError("internal authorization result type mismatch")
        return result

    def explain(
        self,
        *,
        principal: Principal,
        action: Action,
        resource: Resource,
        now: datetime | None = None,
    ) -> AuthorizationExplanation:
        """Return a decision and value-free reasons for each policy match.

        Explanation never includes principal/resource attribute values. It emits
        only condition names and mismatch categories to reduce accidental data
        disclosure in logs, APIs, and developer tooling.
        """
        result = self._evaluate(
            principal=principal, action=action, resource=resource, now=now, explain=True
        )
        if not isinstance(result, AuthorizationExplanation):
            raise RuntimeError("internal explanation result type mismatch")
        return result

    def _evaluate(
        self,
        *,
        principal: Principal,
        action: Action,
        resource: Resource,
        now: datetime | None,
        explain: bool,
    ) -> Decision | AuthorizationExplanation:
        instant = now or datetime.now(UTC)
        if instant.tzinfo is None or instant.utcoffset() is None:
            raise ValueError("now must be timezone-aware")

        def finish(
            allowed: bool,
            reason: str,
            ids: tuple[str, ...] = (),
            evaluations: tuple[PolicyEvaluation, ...] = (),
        ) -> Decision | AuthorizationExplanation:
            decision = self._finish(
                allowed, reason, principal, action, resource, instant, ids
            )
            if explain:
                return AuthorizationExplanation(decision, evaluations)
            return decision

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
                return finish(False, reason)

        self._refresh_from_store()
        with self._lock:
            policies = tuple(self._policies.values())

        evaluations: list[PolicyEvaluation] = []
        matching: list[Policy] = []
        for policy in policies:
            if policy.enabled:
                reasons = self._mismatch_reasons(
                    policy, principal, action, resource, instant
                )
                matched = not reasons
            else:
                reasons = ("policy_disabled",)
                matched = False
            evaluations.append(PolicyEvaluation(policy.id, matched, reasons))
            if matched:
                matching.append(policy)

        evaluations.sort(key=lambda item: item.policy_id)
        trace = tuple(evaluations)
        if not matching:
            return finish(False, "no_matching_policy", evaluations=trace)

        priority = max(policy.priority for policy in matching)
        winners = [policy for policy in matching if policy.priority == priority]
        denied = any(policy.effect is Effect.DENY for policy in winners)
        ids = tuple(sorted(policy.id for policy in winners))
        return finish(
            not denied,
            "policy_denied" if denied else "policy_allowed",
            ids,
            trace,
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

    def _mismatch_reasons(
        self,
        policy: Policy,
        principal: Principal,
        action: Action,
        resource: Resource,
        now: datetime,
    ) -> tuple[str, ...]:
        reasons: list[str] = []
        if policy.actions and action.name not in policy.actions:
            reasons.append("action_mismatch")
        if policy.resource_types and resource.type not in policy.resource_types:
            reasons.append("resource_type_mismatch")
        if policy.required_relations:
            if self._relationship_store is None:
                reasons.append("relationship_store_unavailable")
            else:
                try:
                    present = self._relationship_store.has_relationships(
                        subject_id=principal.id,
                        relations=policy.required_relations,
                        object_type=resource.type,
                        object_id=resource.id,
                        tenant_id=principal.tenant_id,
                        now=now,
                    )
                    if (
                        not isinstance(present, (set, frozenset))
                        or not all(isinstance(relation, str) for relation in present)
                        or not frozenset(present).issubset(policy.required_relations)
                    ):
                        raise TypeError("relationship store returned an invalid result")
                    missing = policy.required_relations - frozenset(present)
                    reasons.extend(
                        "missing_relationship:" + relation for relation in sorted(missing)
                    )
                except Exception:
                    reasons.append("relationship_store_error")
        missing_roles = sorted(policy.required_roles - principal.roles)
        if missing_roles:
            reasons.append("missing_roles:" + ",".join(missing_roles))
        for key, expected in policy.principal_attributes.items():
            if principal.attributes.get(key) != expected:
                reasons.append("principal_attribute_mismatch:" + key)
        for key, expected in policy.resource_attributes.items():
            if resource.attributes.get(key) != expected:
                reasons.append("resource_attribute_mismatch:" + key)
        return tuple(reasons)

    def _matches(
        self,
        policy: Policy,
        principal: Principal,
        action: Action,
        resource: Resource,
        now: datetime | None = None,
    ) -> bool:
        instant = now or datetime.now(UTC)
        return policy.enabled and not self._mismatch_reasons(
            policy, principal, action, resource, instant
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
