"""Authorize retrieved chunks before assembling model context."""
from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource


def filter_context(engine: AuthorizationEngine, principal: Principal,
                   chunks: list[dict[str, object]]) -> list[dict[str, object]]:
    permitted = []
    for chunk in chunks:
        resource = Resource(
            id=str(chunk["id"]),
            type="document_chunk",
            tenant_id=str(chunk["tenant_id"]),
        )
        decision = engine.authorize(
            principal=principal, action=Action("document:read"), resource=resource
        )
        if decision.allowed:
            permitted.append(chunk)
    return permitted


if __name__ == "__main__":
    engine = AuthorizationEngine([Policy(
        "employee-docs", "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document_chunk"}),
        required_roles=frozenset({"employee"}),
    )])
    actor = Principal("user-7", "org-a", roles=frozenset({"employee"}))
    retrieved = [
        {"id": "a", "tenant_id": "org-a", "text": "Permitted"},
        {"id": "b", "tenant_id": "org-b", "text": "Must never reach the model"},
    ]
    print(filter_context(engine, actor, retrieved))
