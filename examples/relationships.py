"""Authorize a document using an explicit direct relationship."""

import contextpermit as cp

relationships = cp.InMemoryRelationshipStore()
relationships.grant(
    cp.RelationshipTuple(
        subject_id="agent-17",
        relation="viewer",
        object_type="document",
        object_id="handbook",
        tenant_id="acme",
    )
)

engine = cp.AuthorizationEngine(
    policies=[
        cp.Policy(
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
    principal=cp.Principal("agent-17", "acme"),
    action=cp.Action("document:read"),
    resource=cp.Resource("handbook", "document", "acme"),
)
print(f"Allowed: {decision.allowed}")
print(f"Reason: {decision.reason}")

# Revoke the grant when the user's access is removed by the host application.
relationships.revoke(
    cp.RelationshipTuple(
        subject_id="agent-17",
        relation="viewer",
        object_type="document",
        object_id="handbook",
        tenant_id="acme",
    )
)
