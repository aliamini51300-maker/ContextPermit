"""Run authorization with durable policy and decision storage."""
from contextpermit import (
    Action,
    AuthorizationEngine,
    Policy,
    Principal,
    Resource,
    SQLiteAuditSink,
    SQLitePolicyStore,
)


def main() -> None:
    with (
        SQLitePolicyStore("./var/contextpermit-policies.db") as policy_store,
        SQLiteAuditSink("./var/contextpermit-audit.db") as audit_sink,
    ):
        engine = AuthorizationEngine(
            policy_store=policy_store,
            audit_sink=audit_sink,
        )
        engine.add_policy(
            Policy(
                id="staff-read-documents",
                effect="allow",
                actions=frozenset({"document:read"}),
                resource_types=frozenset({"document"}),
                required_roles=frozenset({"staff"}),
            )
        )

        decision = engine.authorize(
            principal=Principal(
                id="user-1",
                tenant_id="tenant-a",
                roles=frozenset({"staff"}),
            ),
            action=Action("document:read"),
            resource=Resource(
                id="handbook",
                type="document",
                tenant_id="tenant-a",
            ),
        )
        print(f"allowed={decision.allowed}; reason={decision.reason}")

        for record in audit_sink.read_events(limit=20):
            print(record.id, record.event.decision.reason)


if __name__ == "__main__":
    main()
