"""Run ContextPermit with shared PostgreSQL policy and audit storage."""
import os

from contextpermit import (
    Action,
    AuthorizationEngine,
    Policy,
    PostgresAuditSink,
    PostgresPolicyStore,
    Principal,
    Resource,
)


def main() -> None:
    conninfo = os.environ["CONTEXTPERMIT_DATABASE_URL"]
    with (
        PostgresPolicyStore(conninfo, min_size=1, max_size=5) as policies,
        PostgresAuditSink(conninfo, min_size=1, max_size=5) as audit,
    ):
        if policies.snapshot().revision == 0:
            policies.save(
                Policy(
                    id="employees-read-documents",
                    effect="allow",
                    actions=frozenset({"document:read"}),
                    resource_types=frozenset({"document"}),
                    required_roles=frozenset({"employee"}),
                ),
                expected_revision=0,
            )

        engine = AuthorizationEngine(
            policy_store=policies,
            audit_sink=audit,
        )
        decision = engine.authorize(
            principal=Principal(
                id="user-42",
                tenant_id="acme",
                roles=frozenset({"employee"}),
            ),
            action=Action("document:read"),
            resource=Resource(
                id="handbook",
                type="document",
                tenant_id="acme",
            ),
        )
        print(f"allowed={decision.allowed} reason={decision.reason}")
        print(f"audit_chain_valid={audit.verify_chain()}")


if __name__ == "__main__":
    main()
