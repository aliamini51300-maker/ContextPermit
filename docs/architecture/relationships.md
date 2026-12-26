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

Run `python examples/relationships_sqlite.py` to see a relationship grant persisted through `SQLiteRelationshipStore`, used by the authorization engine, and then revoked. The example uses a temporary database and removes it when the process exits; use an application-managed path for durable production data.

## Security semantics

- **Default deny:** a missing relationship does not satisfy a policy.
- **No implicit inheritance:** this release evaluates direct tuples only. It
  does not traverse groups, parent folders, organization membership, or
  recursive relation graphs.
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

Three built-in backends implement this contract:

- `InMemoryRelationshipStore`: thread-safe, process-local, and volatile.
- `SQLiteRelationshipStore`: durable and thread-safe for a single host.
- `PostgresRelationshipStore`: shared across processes and hosts through a
  PostgreSQL connection pool.

All three support `grant()`, exact `revoke()`, and expiry-aware lookups.
SQLite and PostgreSQL use a composite key over subject, relation, object type,
object ID, and tenant. PostgreSQL makes grants and revocations visible to
other instances through the shared database. The application remains
responsible for database access controls, backups, availability, and safe
grant/revoke workflows. For restricted runtime database roles, provision the
PostgreSQL table with a deployment role and construct
`PostgresRelationshipStore(..., initialize_schema=False)` so the runtime role
needs only the permissions required for tuple reads and mutations. The stores do not implement recursive graph traversal
or distributed cache invalidation because the current engine performs live
lookups rather than caching relationship decisions.

The FastAPI policy administration API can persist `required_relations` as
part of policies. It does not expose relationship grant/revoke endpoints:
those operations must be integrated with the host application's trusted
membership/ownership lifecycle. Never accept relationship grants directly
from an untrusted LLM or caller without checking the host's authority to grant
that relation.

## Scope

This is a direct-relationship MVP, not a replacement for graph authorization
systems such as OpenFGA or SpiceDB. Recursive usersets, group inheritance,
wildcard subjects, relationship conditions, batch graph traversal, and
persistent/distributed tuple stores remain future work.
