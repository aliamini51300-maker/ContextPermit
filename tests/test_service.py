from fastapi.testclient import TestClient

from contextpermit import AuthorizationEngine, Policy, Principal, Resource
from contextpermit.service import create_app
from contextpermit.storage import SQLitePolicyStore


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


def test_policy_admin_api_requires_trusted_admin_and_revision(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "admin.db") as store:
        engine = AuthorizationEngine(policy_store=store)
        sessions = {"session-token-for-test": {"subject": "operator", "is_admin": True}}
        app = create_app(
            engine,
            principal_resolver=lambda request: Principal("user", "tenant-a"),
            resource_resolver=lambda resource_id: Resource(
                resource_id, "document", "tenant-a"
            ),
            policy_admin_authorizer=lambda request: (
                getattr(request.state, "verified_identity", {}).get("is_admin") is True
            ),
        )

        @app.middleware("http")
        async def verify_test_session(request, call_next):
            # Test stand-in for host authentication middleware: only a server-side
            # session lookup creates the trusted identity consumed by the callback.
            token = request.headers.get("x-test-session")
            request.state.verified_identity = sessions.get(token, {})
            return await call_next(request)

        client = TestClient(app)

        denied = client.get("/v1/policies", headers={"x-admin": "verified"})
        assert denied.status_code == 403

        headers = {"x-test-session": "session-token-for-test"}
        created = client.put(
            "/v1/policies/read-docs",
            headers=headers,
            json={
                "effect": "allow",
                "actions": ["document:read"],
                "resource_types": ["document"],
                "required_roles": ["reader"],
                "required_relations": ["viewer"],
                "expected_revision": 0,
            },
        )
        assert created.status_code == 200
        assert created.json()["revision"] == 1
        assert created.json()["policy"]["id"] == "read-docs"
        assert created.json()["policy"]["required_relations"] == ["viewer"]

        listed = client.get("/v1/policies", headers=headers)
        assert listed.status_code == 200
        assert listed.json()["revision"] == 1
        assert len(listed.json()["policies"]) == 1
        assert listed.json()["policies"][0]["required_relations"] == ["viewer"]

        stale = client.put(
            "/v1/policies/read-docs",
            headers=headers,
            json={
                "effect": "deny",
                "actions": ["document:read"],
                "resource_types": ["document"],
                "expected_revision": 0,
            },
        )
        assert stale.status_code == 409

        deleted = client.delete(
            "/v1/policies/read-docs",
            headers=headers,
            params={"expected_revision": 1},
        )
        assert deleted.status_code == 200
        assert deleted.json() == {"deleted": True, "revision": 2}


def test_policy_admin_api_is_disabled_without_authorizer() -> None:
    app = create_app(
        AuthorizationEngine(),
        principal_resolver=lambda request: Principal("user", "tenant-a"),
        resource_resolver=lambda resource_id: Resource(
            resource_id, "document", "tenant-a"
        ),
    )
    response = TestClient(app).get("/v1/policies")
    assert response.status_code == 403


def test_policy_admin_api_requires_persistent_store() -> None:
    app = create_app(
        AuthorizationEngine(),
        principal_resolver=lambda request: Principal("user", "tenant-a"),
        resource_resolver=lambda resource_id: Resource(
            resource_id, "document", "tenant-a"
        ),
        policy_admin_authorizer=lambda request: True,
    )
    response = TestClient(app).get("/v1/policies")
    assert response.status_code == 503


def test_policy_admin_api_rejects_unscoped_allow_policy(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "scope.db") as store:
        app = create_app(
            AuthorizationEngine(policy_store=store),
            principal_resolver=lambda request: Principal("user", "tenant-a"),
            resource_resolver=lambda resource_id: Resource(
                resource_id, "document", "tenant-a"
            ),
            policy_admin_authorizer=lambda request: True,
        )
        response = TestClient(app).put(
            "/v1/policies/too-broad",
            json={"effect": "allow", "expected_revision": 0},
        )
        assert response.status_code == 422


def test_explain_endpoint_returns_value_free_policy_reasons() -> None:
    engine = AuthorizationEngine(
        [
            Policy(
                "restricted-reader",
                "allow",
                actions=frozenset({"document:read"}),
                resource_types=frozenset({"document"}),
                required_roles=frozenset({"reader"}),
                principal_attributes={"clearance": "secret-value"},
            )
        ]
    )
    app = create_app(
        engine,
        principal_resolver=lambda request: Principal(
            "user-1",
            "tenant-a",
            roles=frozenset(),
            attributes={"clearance": "public-value"},
        ),
        resource_resolver=lambda resource_id: Resource(
            resource_id, "document", "tenant-a"
        ),
        explain_authorizer=lambda request: True,
    )
    response = TestClient(app).post(
        "/v1/explain",
        json={"action": "document:read", "resource_id": "doc-1"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["decision"]["allowed"] is False
    assert payload["policy_evaluations"] == [
        {
            "policy_id": "restricted-reader",
            "matched": False,
            "reasons": [
                "missing_roles:reader",
                "principal_attribute_mismatch:clearance",
            ],
        }
    ]
    serialized = response.text
    assert "secret-value" not in serialized
    assert "public-value" not in serialized



def test_explain_endpoint_is_disabled_without_trusted_authorizer() -> None:
    app = create_app(
        AuthorizationEngine([Policy("allow", "allow")]),
        principal_resolver=lambda request: Principal("user", "tenant-a"),
        resource_resolver=lambda resource_id: Resource(
            resource_id, "document", "tenant-a"
        ),
    )
    response = TestClient(app).post(
        "/v1/explain",
        json={"action": "document:read", "resource_id": "doc-1"},
    )
    assert response.status_code == 403
