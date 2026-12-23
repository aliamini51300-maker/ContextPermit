import pytest

from contextpermit import AuthorizationEngine, Policy, Principal, Resource
from contextpermit.rag import RAGAuthorizationError, RAGContextGuard


def _guard() -> RAGContextGuard[dict[str, str]]:
    engine = AuthorizationEngine([
        Policy(
            "employee-documents",
            "allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document_chunk"}),
            required_roles=frozenset({"employee"}),
            resource_attributes={"classification": "internal"},
        )
    ])
    return RAGContextGuard(
        engine,
        resource_resolver=lambda item: Resource(
            id=item["id"],
            type="document_chunk",
            tenant_id=item["tenant_id"],
            attributes={"classification": item["classification"]},
        ),
    )


def test_filter_returns_only_authorized_chunks_in_original_order() -> None:
    guard = _guard()
    actor = Principal("user-1", "tenant-a", roles=frozenset({"employee"}))
    chunks = [
        {"id": "allowed-1", "tenant_id": "tenant-a", "classification": "internal"},
        {"id": "cross-tenant", "tenant_id": "tenant-b", "classification": "internal"},
        {"id": "restricted", "tenant_id": "tenant-a", "classification": "restricted"},
        {"id": "allowed-2", "tenant_id": "tenant-a", "classification": "internal"},
    ]

    result = guard.filter(actor, chunks)

    assert tuple(item["id"] for item in result) == ("allowed-1", "allowed-2")


def test_require_raises_with_decision_for_denied_chunk() -> None:
    guard = _guard()
    actor = Principal("user-1", "tenant-a", roles=frozenset({"employee"}))
    chunk = {
        "id": "secret",
        "tenant_id": "tenant-b",
        "classification": "internal",
    }

    with pytest.raises(RAGAuthorizationError) as error:
        guard.require(actor, chunk)

    assert error.value.decision.reason == "tenant_mismatch"


def test_filter_fails_closed_when_resource_metadata_cannot_be_resolved() -> None:
    guard = RAGContextGuard(
        AuthorizationEngine(),
        resource_resolver=lambda _: None,  # type: ignore[return-value]
    )

    with pytest.raises(TypeError, match="must return a Resource"):
        guard.filter(Principal("user-1", "tenant-a"), [{"id": "untrusted"}])


def test_filter_rejects_unverified_principal_type() -> None:
    guard = _guard()

    with pytest.raises(TypeError, match="verified Principal"):
        guard.filter("user-1", [])  # type: ignore[arg-type]
