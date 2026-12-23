"""Authorize a document using an explicit direct relationship."""

from contextpermit import (
    Action,
    AuthorizationEngine,
    InMemoryRelationshipStore,
    Policy,
    Principal,
    RelationshipTuple,
    Resource,
)

relationships = InMemoryRelationshipStore()
relationships.grant(
    RelationshipTuple(
        subject_id="agent-17",
        relation="viewer",
        object_type="document",
        object_id="handbook",
        tenant_id="acme",
    )
)

engine = AuthorizationEngine(
    policies=[
        Policy(
            id="document-viewers-read",
            effect="allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document"}),
            required_relations=frozenset({"viewer"}),
        )
    ],
    relationship_store=relationships,
)

decision = engine.authorize(
    principal=Principal("agent-17", "acme"),
    action=Action("document:read"),
    resource=Resource("handbook", "document", "acme"),
)
print(f"Allowed: {decision.allowed}")
print(f"Reason: {decision.reason}")

# Revoke the grant when the user's access is removed by the host application.
relationships.revoke(
    RelationshipTuple(
        subject_id="agent-17",
        relation="viewer",
        object_type="document",
        object_id="handbook",
        tenant_id="acme",
    )
)
