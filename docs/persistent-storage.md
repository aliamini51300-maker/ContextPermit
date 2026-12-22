# Persistent policy storage

ContextPermit includes versioned SQLite policy storage and a durable SQLite audit sink using only the Python standard library. They are intended for local development and single-host deployments.

## Quick start

```python
from contextpermit import (
    Action,
    AuthorizationEngine,
    Policy,
    Principal,
    Resource,
    SQLitePolicyStore,
)

with SQLitePolicyStore("./var/contextpermit.db") as store:
    engine = AuthorizationEngine(policy_store=store)
    engine.add_policy(
        Policy(
            id="employees-read",
            effect="allow",
            actions=frozenset({"document:read"}),
            required_roles=frozenset({"employee"}),
        )
    )

    decision = engine.authorize(
        principal=Principal(
            id="user-1",
            tenant_id="tenant-a",
            roles=frozenset({"employee"}),
        ),
        action=Action("document:read"),
        resource=Resource("doc-1", "document", "tenant-a"),
    )
    assert decision.allowed
```

The parent directory is created automatically. The application must ensure that the database file and its backups are protected with appropriate operating-system permissions and encryption-at-rest controls where required.

## Consistency and revisions

- Every successful create/update and delete is committed with an incremented global revision.
- Each mutation and its history record are written in one SQLite transaction.
- `store.snapshot()` reads the revision and complete policy set in one SQLite read transaction, preventing mixed-revision snapshots.
- An engine configured with `policy_store` refreshes its policy snapshot before each authorization decision. A policy change committed by another engine instance is therefore observed on that instance's next authorization request.
- A delete of a missing policy is idempotent and does not increment the revision.
- Optional `expected_revision` checks reject stale writes with `PolicyConflictError`, preventing administrators from silently overwriting a newer policy set.
- `store.history(after_revision=...)` returns ordered policy mutations for audit and synchronization workflows.

Policy attributes persisted by this backend must be JSON-compatible values. Arbitrary Python objects, custom classes, NaN, and infinity are rejected rather than silently stringified.

## Durable authorization audit

Use `SQLiteAuditSink` when authorization decisions must survive process restarts:

```python
from contextpermit import AuthorizationEngine, SQLiteAuditSink

with SQLiteAuditSink("./var/contextpermit-audit.db") as audit:
    engine = AuthorizationEngine(policies, audit_sink=audit)
    # Every completed authorization decision is appended to the audit database.
    records = audit.read_events(after_id=0, limit=100)
```

The sink stores the decision, reason, principal/resource identifiers, action, matched policy IDs, evaluation timestamp, and recording timestamp. Use `read_events(after_id=...)` for bounded sequential reads. Protect this database and its backups as sensitive operational data: identifiers and access patterns can themselves be confidential.

This is durable logging, not cryptographic proof. A database administrator can still alter the file. Export records to a separately controlled append-only or tamper-evident system when stronger audit guarantees are required.

## Operational boundaries

SQLite is not a distributed database. These backends are not intended for multiple application hosts sharing a network filesystem, high-write multi-region deployments, or environments requiring distributed consensus. For those cases, implement the same `PolicyStore` contract with a server database such as PostgreSQL.

The current implementation refreshes a full policy snapshot for each authorization request. This favors straightforward revocation visibility and correctness over throughput. Benchmark with your policy count and workload before production use.

The policy history is append-only through the public API, but the database owner can still alter the SQLite file. It is not a cryptographically tamper-evident audit log. For regulated environments, export history to a separately controlled append-only audit system.
