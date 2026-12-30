"""Demonstrate transactional relationship mutation audit records.

Run with: python examples/relationship_mutation_audit.py
"""
from pathlib import Path
from tempfile import TemporaryDirectory

from contextpermit import RelationshipTuple, SQLiteRelationshipStore


def main() -> None:
    with TemporaryDirectory() as directory:
        database = Path(directory) / "relationships.db"
        relationship = RelationshipTuple(
            subject_id="user-42",
            relation="editor",
            object_type="document",
            object_id="design-spec",
            tenant_id="acme",
        )
        with SQLiteRelationshipStore(database) as store:
            # actor_id must come from the host application's verified identity.
            store.grant(
                relationship,
                actor_id="verified-admin-7",
                request_id="req-grant-001",
            )
            store.revoke(
                relationship,
                actor_id="verified-admin-7",
                request_id="req-revoke-002",
            )
            for record in store.read_mutation_events():
                event = record.event
                print(
                    record.id,
                    event.operation,
                    event.relationship.subject_id,
                    event.relationship.relation,
                    event.relationship.object_type,
                    event.relationship.object_id,
                    event.relationship.tenant_id,
                    event.actor_id,
                    event.request_id,
                    event.recorded_at.isoformat(),
                )


if __name__ == "__main__":
    main()
