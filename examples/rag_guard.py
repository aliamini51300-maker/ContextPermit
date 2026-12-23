"""Authorize retrieved chunks before assembling model context."""
from contextpermit import (
    AuthorizationEngine,
    Policy,
    Principal,
    RAGContextGuard,
    Resource,
)


def build_guard(engine: AuthorizationEngine) -> RAGContextGuard[dict[str, object]]:
    return RAGContextGuard(
        engine,
        # In production, resolve tenant/classification from a trusted catalog.
        resource_resolver=lambda chunk: Resource(
            id=str(chunk["id"]),
            type="document_chunk",
            tenant_id=str(chunk["tenant_id"]),
            attributes={"classification": str(chunk["classification"])},
        ),
    )


if __name__ == "__main__":
    engine = AuthorizationEngine([
        Policy(
            "employee-docs",
            "allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document_chunk"}),
            required_roles=frozenset({"employee"}),
            resource_attributes={"classification": "internal"},
        )
    ])
    actor = Principal("user-7", "org-a", roles=frozenset({"employee"}))
    retrieved = [
        {"id": "a", "tenant_id": "org-a", "classification": "internal",
         "text": "Permitted"},
        {"id": "b", "tenant_id": "org-b", "classification": "internal",
         "text": "Must never reach the model"},
        {"id": "c", "tenant_id": "org-a", "classification": "restricted",
         "text": "Also must never reach the model"},
    ]

    guard = build_guard(engine)
    authorized = guard.filter(actor, retrieved)
    prompt_context = "\\n\\n".join(str(chunk["text"]) for chunk in authorized)
    print(prompt_context)
