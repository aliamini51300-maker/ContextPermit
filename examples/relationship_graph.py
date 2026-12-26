"""Authorize a document through nested group membership."""

import contextpermit as cp

tuples = cp.InMemoryRelationshipStore(
    (
        cp.RelationshipTuple("agent-17", "member", "group", "group:engineering", "acme"),
        cp.RelationshipTuple("group:engineering", "member", "group", "group:staff", "acme"),
        cp.RelationshipTuple("group:staff", "viewer", "document", "handbook", "acme"),
    )
)
relationships = cp.RelationshipGraphStore(
    tuples,
    membership_relation="member",
    group_object_type="group",
    max_depth=8,
    max_nodes=1_000,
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
print(f"Allowed through nested groups: {decision.allowed}")
