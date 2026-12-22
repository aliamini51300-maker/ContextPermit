from datetime import datetime, timedelta, timezone

import pytest

from contextpermit import Action, AuthorizationEngine, InMemoryAuditSink, Policy, Principal, Resource


@pytest.fixture
def principal() -> Principal:
    return Principal("user-1", "tenant-a", roles=frozenset({"reader"}))


@pytest.fixture
def resource() -> Resource:
    return Resource("doc-1", "document", "tenant-a")


def test_allow_policy_grants(principal: Principal, resource: Resource) -> None:
    engine = AuthorizationEngine([Policy("read", "allow", actions=frozenset({"document:read"}))])
    result = engine.authorize(principal=principal, action=Action("document:read"), resource=resource)
    assert result.allowed and result.reason == "policy_allowed"


def test_default_deny(principal: Principal, resource: Resource) -> None:
    result = AuthorizationEngine().authorize(
        principal=principal, action=Action("document:read"), resource=resource
    )
    assert not result.allowed and result.reason == "no_matching_policy"


def test_tenant_boundary_cannot_be_overridden(principal: Principal) -> None:
    foreign = Resource("secret", "document", "tenant-b")
    engine = AuthorizationEngine([Policy("all", "allow")])
    result = engine.authorize(
        principal=principal, action=Action("document:read"), resource=foreign
    )
    assert not result.allowed and result.reason == "tenant_mismatch"


@pytest.mark.parametrize(
    ("principal_revoked", "resource_revoked", "reason"),
    [(True, False, "principal_revoked"), (False, True, "resource_revoked")],
)
def test_revocation(principal_revoked: bool, resource_revoked: bool, reason: str) -> None:
    who = Principal("u", "t", revoked=principal_revoked)
    what = Resource("r", "doc", "t", revoked=resource_revoked)
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=who, action=Action("doc:read"), resource=what
    )
    assert not result.allowed and result.reason == reason


def test_expired_principal_denied(principal: Principal, resource: Resource) -> None:
    now = datetime.now(timezone.utc)
    expired = Principal("u", "tenant-a", expires_at=now - timedelta(seconds=1))
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=expired, action=Action("document:read"), resource=resource, now=now
    )
    assert not result.allowed and result.reason == "principal_expired"


def test_expired_resource_denied(principal: Principal) -> None:
    now = datetime.now(timezone.utc)
    expired = Resource("r", "document", "tenant-a", expires_at=now - timedelta(seconds=1))
    result = AuthorizationEngine([Policy("allow", "allow")]).authorize(
        principal=principal, action=Action("document:read"), resource=expired, now=now
    )
    assert not result.allowed and result.reason == "resource_expired"


def test_priority_and_deny_tie(principal: Principal, resource: Resource) -> None:
    engine = AuthorizationEngine([
        Policy("allow", "allow", priority=10), Policy("deny", "deny", priority=10)
    ])
    result = engine.authorize(principal=principal, action=Action("document:read"), resource=resource)
    assert not result.allowed and result.reason == "policy_denied"


def test_role_and_attribute_conditions(resource: Resource) -> None:
    who = Principal("u", "tenant-a", roles=frozenset({"reader"}), attributes={"team": "ops"})
    what = Resource("r", "document", "tenant-a", attributes={"level": "internal"})
    policy = Policy(
        "conditioned", "allow", required_roles=frozenset({"reader"}),
        principal_attributes={"team": "ops"}, resource_attributes={"level": "internal"},
    )
    assert AuthorizationEngine([policy]).authorize(
        principal=who, action=Action("document:read"), resource=what
    ).allowed


def test_naive_expiry_rejected() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        Principal("u", "t", expires_at=datetime(2026, 1, 1))


def test_audit_records_decisions(principal: Principal, resource: Resource) -> None:
    sink = InMemoryAuditSink()
    engine = AuthorizationEngine([
        Policy("allow-read", "allow", actions=frozenset({"document:read"}))
    ], audit_sink=sink)
    engine.authorize(principal=principal, action=Action("document:read"), resource=resource)
    engine.authorize(principal=principal, action=Action("document:write"), resource=resource)
    assert len(sink.events) == 2
    assert sink.events[0].decision.allowed
    assert not sink.events[1].decision.allowed
