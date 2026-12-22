from fastapi.testclient import TestClient

from contextpermit import AuthorizationEngine, Policy, Principal, Resource
from contextpermit.service import create_app


def test_service_resolves_identity_and_resource_from_trusted_callbacks() -> None:
    engine = AuthorizationEngine([Policy(
        "read-docs", "allow", actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
    )])
    actor = Principal("user-1", "tenant-a")
    resources = {"doc-1": Resource("doc-1", "document", "tenant-a")}
    app = create_app(
        engine,
        principal_resolver=lambda request: actor,
        resource_resolver=lambda resource_id: resources[resource_id],
    )
    response = TestClient(app).post(
        "/v1/authorize", json={"action": "document:read", "resource_id": "doc-1"}
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is True


def test_service_does_not_accept_client_supplied_identity() -> None:
    app = create_app(
        AuthorizationEngine([Policy("allow", "allow")]),
        principal_resolver=lambda request: Principal("trusted", "tenant-a"),
        resource_resolver=lambda resource_id: Resource(resource_id, "document", "tenant-a"),
    )
    response = TestClient(app).post(
        "/v1/authorize",
        json={
            "action": "document:read",
            "resource_id": "doc-1",
            "principal_id": "attacker",
            "tenant_id": "other-tenant",
        },
    )
    assert response.status_code == 422


def test_service_denies_cross_tenant_resource() -> None:
    app = create_app(
        AuthorizationEngine([Policy("allow", "allow")]),
        principal_resolver=lambda request: Principal("user", "tenant-a"),
        resource_resolver=lambda resource_id: Resource(resource_id, "document", "tenant-b"),
    )
    response = TestClient(app).post(
        "/v1/authorize", json={"action": "document:read", "resource_id": "secret"}
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is False
    assert response.json()["reason"] == "tenant_mismatch"
