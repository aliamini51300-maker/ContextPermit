# PostgreSQL policy storage

`PostgresPolicyStore` is the multi-process/multi-host policy backend. Install it with:

```bash
python -m pip install "contextpermit[postgres]"
```

Create a store from a PostgreSQL connection string and pass it to the engine:

```python
import os
from contextpermit import AuthorizationEngine, PostgresPolicyStore

with PostgresPolicyStore(
    os.environ["CONTEXTPERMIT_DATABASE_URL"],
    min_size=2,
    max_size=12,
) as policy_store:
    engine = AuthorizationEngine(policy_store=policy_store)
    # Provision policies through the trusted administrative path.
```

Keep the connection string in a secret manager or environment variable. Do not
commit credentials. Use a dedicated database role with only the permissions
needed to create/upgrade the ContextPermit tables and read/write those tables.
For locked-down production deployments, initialize the schema in a controlled
deployment step, then construct both stores in the application with
`initialize_schema=False` under a restricted runtime role. The runtime role
should receive only the required SELECT/INSERT/UPDATE/DELETE privileges on the
ContextPermit tables; it does not need CREATE privileges. For example:

```python
# Deployment/bootstrap identity: run when provisioning or upgrading the schema.
PostgresPolicyStore(conninfo).close()
PostgresAuditSink(conninfo).close()

# Application identity: no DDL at service startup.
policy_store = PostgresPolicyStore(conninfo, initialize_schema=False)
audit_sink = PostgresAuditSink(conninfo, initialize_schema=False)
```

## Consistency and concurrency

- Policies are stored as PostgreSQL `JSONB` documents.
- A single metadata row is locked with `SELECT ... FOR UPDATE` for each
  mutation. This serializes revision allocation across worker processes.
- The policy mutation, global revision increment, and history row commit in
  the same transaction.
- `expected_revision` provides optimistic concurrency control and raises
  `PolicyConflictError` on stale writes.
- Snapshots use a repeatable-read, read-only transaction so the revision and
  policy set are observed consistently.
- The connection pool is provided by psycopg 3's `psycopg_pool`.

The backend creates schema-migrations tables and records migration version 1.
Future schema changes must use forward-only migrations; do not edit an already
released migration in place. By default, constructors initialize schemas. Set
`initialize_schema=False` for restricted runtime credentials after a
deployment identity has initialized/upgraded both schemas.

## Configuration and operations

- `conninfo`: standard PostgreSQL connection string; source it from a secret.
- `min_size` / `max_size`: per-process pool bounds. Multiply `max_size` by
  the number of application processes when sizing database connections.
- `timeout`: maximum time to obtain a pooled connection.
- Close the store on application shutdown, or use its context manager.

PostgreSQL is the recommended backend when multiple application instances must
share policy state. SQLite remains supported for local development and
single-host deployments. The PostgreSQL integration suite runs against a real
PostgreSQL 16 service in GitHub Actions; local runs can enable it by setting
`CONTEXTPERMIT_TEST_POSTGRES_DSN` and installing the `postgres` extra.

This backend does not itself provide database high availability, backups,
network encryption, credential rotation, tenant-specific database schemas,
external audit checkpoint anchoring, or immutable/WORM retention. The hash chain
provides tamper evidence relative to its stored head, not protection against a
privileged database administrator rewriting the full database. Configure and
operate those additional controls at the database/platform layer. Authorization still depends on trusted identity
construction and correct placement of the authorization check before data
enters model-visible context.


## PostgreSQL authorization audit

The same optional `postgres` extra also provides `PostgresAuditSink`:

```python
import os
from contextpermit import PostgresAuditSink

audit = PostgresAuditSink(
    os.environ["CONTEXTPERMIT_DATABASE_URL"],
    min_size=2,
    max_size=12,
    initialize_schema=False,  # if schema was provisioned by deployment
)
# Pass audit as audit_sink when constructing AuthorizationEngine.
# Close it during application shutdown.
```

Audit events are stored as JSONB. Appends lock a single chain-head row and
atomically insert the event and advance the head hash. `verify_chain()`
recomputes the SHA-256 chain and checks the stored head; it returns false if
records are modified, removed, inserted, or reordered relative to that head.
Call `checkpoint()` to export the current `AuditCheckpoint(last_id, last_hash)`
to a separately administered system. Retain that value outside the audit
database (and sign it with an independently controlled key if authenticity is
required). Later, pass the retained value to `verify_chain(checkpoint)` or
`assert_chain_valid(checkpoint)`; the latter raises `AuditIntegrityError` on
any chain or checkpoint mismatch. A historical checkpoint remains verifiable
after later events are appended. The zero-event checkpoint uses id 0 and the
all-zero SHA-256 predecessor value.

Example:

```python
checkpoint = audit.checkpoint()
# Export checkpoint.last_id and checkpoint.last_hash to a separate trust domain.
# On a later audit/health check, reconstruct the trusted checkpoint:
from contextpermit import AuditCheckpoint

trusted = AuditCheckpoint(last_id=stored_id, last_hash=stored_hash)
audit.assert_chain_valid(trusted)  # raises AuditIntegrityError on mismatch
```

This library returns and verifies checkpoints but does not itself export,
sign, timestamp, or independently retain them. Protect the external checkpoint
store and signing key separately. Concurrent writers are serialized across
processes by PostgreSQL row locking.

**Security boundary:** a hash chain is tamper-evident, not tamper-proof. A
database administrator with unrestricted write access could rewrite every
event and recompute the chain. For stronger evidence, periodically export and
sign the head hash in an independently administered system, restrict database
roles to INSERT/SELECT for the runtime, and ship audit events to separately
controlled immutable storage. The library does not claim external anchoring,
WORM retention, or cryptographic non-repudiation.
