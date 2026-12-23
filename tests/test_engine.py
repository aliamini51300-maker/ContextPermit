from datetime import UTC, datetime, timedelta

import pytest

from contextpermit import (
    Action,
    AuthorizationEngine,
    InMemoryAuditSink,
    Policy,
    Principal,
    Resource,
)


@pytest.fixture
def principal() -> Principal:
    return Principal("user-1", "tenant-a", roles=frozenset({"reader"}))


@pytest.fixture
def resource() -> Resource:
    return Resource("doc-1", "document", "tenant-a")


def test_allow_policy_grants(principal: Principal, resource: Resource) -> None:
    policy = Policy("read", "allow", actions=frozenset({"document:read"}))
    result = AuthorizationEngine([policy]).authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    assert result.allowed and result.reason == "policy_allowed"


def test_default_deny(principal: Principal, resource: Resource) -> None:
    result = AuthorizationEngine().authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    assert not result.allowed and result.reason == "no_matching_policy"


def test_tenant_boundary_cannot_be_overridden(principal: Principal) -> None:
    foreign = Resource("secret", "document", "tenant-b")
    engine = AuthorizationEngine([Policy("all", "allow")])
    result = engine.authorize(
        principal=principal,
        action=Action("document:read"),
        resource=foreign,
    )
    assert not result.allowed and result.reason == "tenant_mismatch"


@pytest.mark.parametrize(
    ("principal_revoked", "resource_revoked", "reason"),
    [(True, False, "principal_revoked"), (False, True, "resource_revoked")],
)
def test_revocation(
    principal_revoked: bool,
    resource_revoked: bool,
    reason: str,
) -> None:
    who = Principal("u", "t", revoked=principal_revoked)
    what = Resource("r", "doc", "t", revoked=resource_revoked)
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=who,
        action=Action("doc:read"),
        resource=what,
    )
    assert not result.allowed and result.reason == reason


def test_expired_principal_denied(principal: Principal, resource: Resource) -> None:
    now = datetime.now(UTC)
    expired = Principal("u", "tenant-a", expires_at=now - timedelta(seconds=1))
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=expired,
        action=Action("document:read"),
        resource=resource,
        now=now,
    )
    assert not result.allowed and result.reason == "principal_expired"


def test_expired_resource_denied(principal: Principal) -> None:
    now = datetime.now(UTC)
    expired = Resource(
        "r",
        "document",
        "tenant-a",
        expires_at=now - timedelta(seconds=1),
    )
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=principal,
        action=Action("document:read"),
        resource=expired,
        now=now,
    )
    assert not result.allowed and result.reason == "resource_expired"


def test_priority_and_deny_tie(principal: Principal, resource: Resource) -> None:
    engine = AuthorizationEngine([
        Policy("allow", "allow", priority=10),
        Policy("deny", "deny", priority=10),
    ])
    result = engine.authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    assert not result.allowed and result.reason == "policy_denied"


def test_role_and_attribute_conditions(resource: Resource) -> None:
    who = Principal(
        "u",
        "tenant-a",
        roles=frozenset({"reader"}),
        attributes={"team": "ops"},
    )
    what = Resource(
        "r",
        "document",
        "tenant-a",
        attributes={"level": "internal"},
    )
    policy = Policy(
        "conditioned",
        "allow",
        required_roles=frozenset({"reader"}),
        principal_attributes={"team": "ops"},
        resource_attributes={"level": "internal"},
    )
    result = AuthorizationEngine([policy]).authorize(
        principal=who,
        action=Action("document:read"),
        resource=what,
    )
    assert result.allowed


def test_naive_expiry_rejected() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Principal("u", "t", expires_at=datetime(2026, 1, 1))


def test_higher_priority_allow_overrides_lower_priority_deny(
    principal: Principal,
    resource: Resource,
) -> None:
    engine = AuthorizationEngine([
        Policy("deny-low", "deny", priority=1),
        Policy("allow-high", "allow", priority=5),
    ])
    result = engine.authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    assert result.allowed
    assert result.matched_policy_ids == ("allow-high",)


def test_disabled_policy_does_not_match(
    principal: Principal,
    resource: Resource,
) -> None:
    engine = AuthorizationEngine([Policy("disabled", "allow", enabled=False)])
    result = engine.authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    assert not result.allowed
    assert result.reason == "no_matching_policy"


def test_action_restriction_is_enforced(
    principal: Principal,
    resource: Resource,
) -> None:
    policy = Policy(
        "read-only",
        "allow",
        actions=frozenset({"document:read"}),
    )
    result = AuthorizationEngine([policy]).authorize(
        principal=principal,
        action=Action("document:delete"),
        resource=resource,
    )
    assert not result.allowed
    assert result.reason == "no_matching_policy"


def test_audit_records_decisions(principal: Principal, resource: Resource) -> None:
    sink = InMemoryAuditSink()
    policy = Policy(
        "allow-read",
        "allow",
        actions=frozenset({"document:read"}),
    )
    engine = AuthorizationEngine([policy], audit_sink=sink)
    engine.authorize(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )
    engine.authorize(
        principal=principal,
        action=Action("document:write"),
        resource=resource,
    )
    assert len(sink.events) == 2
    assert sink.events[0].decision.allowed
    assert not sink.events[1].decision.allowed



def test_explain_reports_policy_match_and_mismatch_without_values(
    principal: Principal,
    resource: Resource,
) -> None:
    engine = AuthorizationEngine(
        [
            Policy(
                "allow-reader",
                "allow",
                actions=frozenset({"document:read"}),
                required_roles=frozenset({"reader"}),
                resource_attributes={"classification": "secret-value"},
            ),
            Policy(
                "wrong-action",
                "allow",
                actions=frozenset({"document:delete"}),
            ),
            Policy("disabled", "allow", enabled=False),
        ]
    )
    private_resource = Resource(
        "doc-1",
        "document",
        "tenant-a",
        attributes={"classification": "secret-value"},
    )

    explanation = engine.explain(
        principal=principal,
        action=Action("document:read"),
        resource=private_resource,
    )

    assert explanation.decision.allowed
    assert explanation.decision.matched_policy_ids == ("allow-reader",)
    by_id = {item.policy_id: item for item in explanation.policy_evaluations}
    assert by_id["allow-reader"].matched
    assert by_id["allow-reader"].reasons == ()
    assert by_id["wrong-action"].reasons == ("action_mismatch",)
    assert by_id["disabled"].reasons == ("policy_disabled",)
    assert all(
        "secret-value" not in reason
        for item in explanation.policy_evaluations
        for reason in item.reasons
    )


def test_explain_preserves_deny_tie_and_audits_once(
    principal: Principal,
    resource: Resource,
) -> None:
    sink = InMemoryAuditSink()
    engine = AuthorizationEngine(
        [
            Policy("allow", "allow", priority=4),
            Policy("deny", "deny", priority=4),
        ],
        audit_sink=sink,
    )

    explanation = engine.explain(
        principal=principal,
        action=Action("document:read"),
        resource=resource,
    )

    assert not explanation.decision.allowed
    assert explanation.decision.reason == "policy_denied"
    assert explanation.decision.matched_policy_ids == ("allow", "deny")
    assert len(sink.events) == 1


def test_explain_pre_policy_rejection_has_empty_trace_and_audits_once() -> None:
    sink = InMemoryAuditSink()
    engine = AuthorizationEngine([Policy("allow-all", "allow")], audit_sink=sink)
    principal = Principal("user-1", "tenant-a")
    foreign_resource = Resource("doc-2", "document", "tenant-b")

    explanation = engine.explain(
        principal=principal,
        action=Action("document:read"),
        resource=foreign_resource,
    )

    assert not explanation.decision.allowed
    assert explanation.decision.reason == "tenant_mismatch"
    assert explanation.policy_evaluations == ()
    assert len(sink.events) == 1
    assert sink.events[0].decision.reason == "tenant_mismatch"
