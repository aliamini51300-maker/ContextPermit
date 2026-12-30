# Direct relationship authorization (ReBAC)

ContextPermit supports direct, tenant-scoped relationship requirements on
policies. A policy can require that the authenticated principal has a named
relationship to the exact resource being authorized.

## Quick start

```python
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
        subject_id="user-42",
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
    principal=Principal("user-42", "acme"),
    action=Action("document:read"),
    resource=Resource("handbook", "document", "acme"),
)
assert decision.allowed
```

Every required relation must exist for the exact subject, relation, resource
type, resource ID, and tenant. If a policy requires multiple relations, all of
them must be present. The engine retrieves all required relations through one
batch lookup per policy; the built-in stores evaluate that batch under one
in-memory lock or one database statement, avoiding mixed results from separate
per-relation queries. Relationship tuples may have a timezone-aware
`expires_at`; expired tuples never grant access. `grant()` replaces an
existing tuple with the same subject/relation/object/tenant key, and
`revoke()` removes that exact tuple.

## Durable SQLite example

Run `python examples/relationships_sqlite.py` to see a relationship grant persisted through `SQLiteRelationshipStore`, used by the authorization engine, and then revoked. Run `python examples/relationship_mutation_audit.py` to inspect the transactional grant/revoke audit history and optional actor/request metadata. The example uses a temporary database and removes it when the process exits; use an application-managed path for durable production data.

## Nested group membership

The optional `RelationshipGraphStore` supports a deliberately small graph model: a subject belongs to a group through a tuple `(subject_id, membership_relation, group_object_type, group_id, tenant_id)`. A group is granted a resource relation through an ordinary tuple whose `subject_id` is a namespaced group ID (by default, `group:<id>`). Nested groups are represented by a namespaced group being the subject of another `member` tuple. The reserved prefix separates group identities from principal IDs and avoids accidental ID collisions. Host applications must ensure authenticated principal IDs never begin with that prefix; the resolver rejects such principal IDs. The example in `examples/relationship_graph.py` demonstrates two levels of group nesting.

Configure explicit traversal bounds:

```python
relationships = RelationshipGraphStore(
    backend,
    membership_relation="member",
    group_object_type="group",
    max_depth=8,
    max_nodes=1_000,
    max_queries=256,
    group_subject_prefix="group:",  # default; use a reserved namespace
)
```

`max_depth` is limited to 0–32, `max_nodes` to 1–100,000, and `max_queries` to 1–10,000 (default 256). Node and query budgets are shared across all requested relations in one `has_relationships()` batch, so adding policy relations cannot multiply the configured work ceiling. Cycles terminate through visited-group tracking. If the node or query budget is exceeded, the resolver raises and the authorization engine fails closed for the dependent policy. Expired and cross-tenant tuples do not contribute to a path. The graph wrapper delegates `grant()` and `revoke()` to its backend. Run `python examples/relationship_graph.py` for a runnable demonstration.

The resolver issues bounded reverse lookups per graph frontier. Built-in backends expose a snapshot context used once for the complete multi-relation authorization batch:

- `InMemoryRelationshipStore`: holds its re-entrant lock for the complete traversal, so local grants/revocations cannot interleave.
- `SQLiteRelationshipStore`: holds one read transaction for the complete traversal; SQLite provides a stable read view while concurrent committed writes become visible to the next decision.
- `PostgresRelationshipStore`: pins all frontier queries to one `REPEATABLE READ READ ONLY` transaction, so concurrent grants/revocations cannot produce a mixed graph view.

If a custom backend does not implement `snapshot()`, the graph wrapper retains the legacy per-query behavior; custom backends should provide a context manager yielding a read-only object with `subjects_for()` to guarantee snapshot consistency. Any snapshot acquisition or query error propagates to the authorization engine, which fails closed for the dependent policy. Snapshot consistency applies to relationship reads within one graph batch; it does not make policy-store reads and relationship-store reads part of one cross-database transaction. Parent-folder inheritance, wildcard subjects, arbitrary userset rewrites, relationship conditions, and distributed cache invalidation are not implemented.

## Security semantics

- **Default deny:** a missing relationship does not satisfy a policy.
- **Explicit graph mode:** `RelationshipGraphStore` optionally resolves nested group membership over a direct tuple backend. It does not infer folder inheritance, organization membership, or arbitrary relation rewrites.
- **Tenant-scoped lookup:** tenant ID is part of every tuple lookup. The
  engine independently rejects principal/resource tenant mismatches before
  policy evaluation.
- **Fail closed:** a policy that requires relationships cannot match if no
  relationship store is configured or its lookup raises an error.
- **Policy composition:** relation requirements are additional conditions;
  action, resource type, role, and attribute checks still apply. Other
  independently matching policies retain the engine's normal priority and
  deny-tie semantics.
- **Explain traces:** missing relations and unavailable/erroring stores are
  reported as reason codes. They do not expose tuple contents.

## Storage and deployment

The `RelationshipStore` protocol requires both single-relation and atomic
multi-relation lookups. Custom backends must return only the relations that
exist and are unexpired for the complete tenant-scoped key.

Three built-in direct-tuple backends implement this contract:

- `InMemoryRelationshipStore`: thread-safe, process-local, and volatile.
- `SQLiteRelationshipStore`: durable and thread-safe for a single host.
- `PostgresRelationshipStore`: shared across processes and hosts through a
  PostgreSQL connection pool.

All three support `grant()`, exact `revoke()`, expiry-aware lookups, and reverse `subjects_for()` queries used by graph mode.
SQLite and PostgreSQL use a composite key over subject, relation, object type,
object ID, and tenant. PostgreSQL makes grants and revocations visible to
other instances through the shared database. Every successful `grant()` and effective `revoke()` writes a corresponding mutation event atomically with the tuple change: under the same lock in memory and in the same database transaction for SQLite/PostgreSQL. If a durable audit insert fails, the relationship change rolls back. No-op revocations do not create events. `read_mutation_events(after_id=..., limit=...)` provides bounded pagination over the mutation history; the graph wrapper delegates this method to its backend. Each event records operation, full tenant-scoped tuple, optional actor ID, optional request ID, and timestamp. Supply `actor_id` only from a host-verified identity; ContextPermit does not authenticate or authorize the actor. Treat mutation-history reads as privileged because records include relationship identifiers from their tenants; apply host-level operator authorization and tenant scoping before exposing them. The application remains responsible for database access controls, backups, availability, and safe grant/revoke workflows. For restricted runtime database roles, provision both PostgreSQL tables (`contextpermit_relationships` and `contextpermit_relationship_mutations`) with a deployment role and construct `PostgresRelationshipStore(..., initialize_schema=False)`. The runtime role needs the permissions required for tuple reads/mutations and mutation-event inserts/reads.

The minimum PostgreSQL schema used by the relationship store is:

```sql
CREATE TABLE contextpermit_relationships (
    subject_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (subject_id, relation, object_type, object_id, tenant_id)
);

CREATE TABLE contextpermit_relationship_mutations (
    id BIGSERIAL PRIMARY KEY,
    operation TEXT NOT NULL CHECK (operation IN ('grant', 'revoke')),
    subject_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    expires_at TIMESTAMPTZ,
    actor_id TEXT,
    request_id TEXT,
    recorded_at TIMESTAMPTZ NOT NULL
);
``` Mutation history is stored in a separate append-only-by-API table and is not part of the PostgreSQL authorization-decision hash chain. A database administrator with full write access can alter both tuples and mutation history; export events to an independently controlled system if stronger tamper evidence or retention is required. The direct stores do not themselves interpret graph semantics. Wrap one with `RelationshipGraphStore` to enable bounded group traversal. The resolver uses live, tenant-scoped reverse lookups and does not cache decisions.

The FastAPI policy administration API can persist `required_relations` as
part of policies. Relationship mutation history is currently exposed through
the Python storage API, not through a built-in HTTP endpoint. It does not expose relationship grant/revoke endpoints:
those operations must be integrated with the host application's trusted
membership/ownership lifecycle. Never accept relationship grants directly
from an untrusted LLM or caller without checking the host's authority to grant
that relation.

## Scope

This remains a deliberately bounded graph subset, not a replacement for full graph authorization systems such as OpenFGA or SpiceDB. It supports nested group membership only; recursive userset rewrites, parent-folder inheritance, wildcard subjects, and relationship conditions remain out of scope.
