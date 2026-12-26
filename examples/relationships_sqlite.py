"""Persist and enforce a direct relationship with SQLite."""
# isort: skip_file

from pathlib import Path
from tempfile import TemporaryDirectory

import contextpermit as cp  # noqa: I001


with TemporaryDirectory() as directory:
    database = Path(directory) / "relationships.sqlite3"
    with cp.SQLiteRelationshipStore(database) as relationships:
        grant = cp.RelationshipTuple(
            subject_id="agent-17",
            relation="viewer",
            object_type="document",
            object_id="handbook",
            tenant_id="acme",
        )
        relationships.grant(grant)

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

        relationships.revoke(grant)
        after_revoke = engine.authorize(
            principal=cp.Principal("agent-17", "acme"),
            action=cp.Action("document:read"),
            resource=cp.Resource("handbook", "document", "acme"),
        )
        print(f"Allowed after revoke: {after_revoke.allowed}")
