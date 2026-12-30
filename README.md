# ContextPermit

[![CI](https://github.com/aliamini51300-maker/ContextPermit/actions/workflows/ci.yml/badge.svg)](https://github.com/aliamini51300-maker/ContextPermit/actions/workflows/ci.yml)
[![CodeQL](https://github.com/aliamini51300-maker/ContextPermit/actions/workflows/codeql.yml/badge.svg)](https://github.com/aliamini51300-maker/ContextPermit/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/aliamini51300-maker/ContextPermit?style=social)](https://github.com/aliamini51300-maker/ContextPermit/stargazers)
[![Python versions](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)

**The authorization boundary for AI context.**

Project website: **[ContextPermit](https://aliamini51300-maker.github.io/ContextPermit/)** · [Star the repository](https://github.com/aliamini51300-maker/ContextPermit) · [Open an issue](https://github.com/aliamini51300-maker/ContextPermit/issues/new/choose)

ContextPermit is an open-source authorization engine for AI agents, retrieval-augmented generation (RAG), and applications that work with sensitive data. It evaluates access **before a retrieved resource is placed in a model prompt or tool context**.

> Retrieval is not authorization. A vector database finding a document does not mean an agent is allowed to see it.

## Why it matters

AI applications increasingly combine documents, APIs, memory, and tools across users and organizations. A missing tenant filter or an overly broad retrieval query can expose information across those boundaries. ContextPermit provides an explicit decision point that applications can call before content reaches a model.

- **Default deny:** no matching policy means no access.
- **Tenant isolation:** cross-tenant access is rejected before policy evaluation.
- **Deterministic policies:** explicit allow/deny rules, role and attribute conditions, and priority.
- **Expiry and revocation:** inactive principals and resources are denied.
- **Auditable decisions:** structured outcomes include a reason and matched policy identifiers.
- **Relationship-aware:** policies can require exact, tenant-scoped direct relationships such as viewer or editor, with in-memory, SQLite, and PostgreSQL stores; optional bounded nested-group traversal uses one consistent relationship snapshot per authorization batch on built-in backends. Successful grants and revocations are recorded transactionally with optional verified actor/request metadata. See the [ReBAC architecture guide](docs/architecture/relationships.md), [durable SQLite example](examples/relationships_sqlite.py), [nested-group example](examples/relationship_graph.py), and [mutation audit example](examples/relationship_mutation_audit.py).
- **Framework-neutral:** a small Python core that can be used with any RAG or agent stack.

## Quick start

Requires Python 3.11 or newer.

    git clone https://github.com/aliamini51300-maker/ContextPermit.git
    cd ContextPermit
    python -m pip install .  # Install from the cloned source; PyPI release is not available yet.

    from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource

    engine = AuthorizationEngine([
        Policy(
            id="employees-read-documents",
            effect="allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document"}),
            required_roles=frozenset({"employee"}),
        )
    ])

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
            attributes={"classification": "internal"},
        ),
    )

    if decision.allowed:
        # Only now add the resource content to the model context.
        print("Authorized")
    else:
        print("Denied:", decision.reason)

Direct and bounded nested-group authorization are documented in [the ReBAC guide](docs/architecture/relationships.md), with in-memory, durable SQLite, and shared PostgreSQL backends plus runnable [direct](examples/relationships.py), [SQLite](examples/relationships_sqlite.py), and [nested-group](examples/relationship_graph.py) examples. The [policy explain trace](docs/architecture/authorization-explain.md) exposes value-minimizing reasons for each policy match or mismatch; run [the explain example](examples/explain.py) to see it in action. The [RAG context guard](docs/integrations/rag.md) and [runnable example](examples/rag_guard.py) authorize each retrieved chunk before prompt assembly. The optional HTTP API (including value-free per-policy explain traces) is covered in the [FastAPI integration guide](docs/integrations/fastapi.md), and the framework-neutral MCP tool guard is covered in the [MCP integration guide](docs/integrations/mcp.md). Persistent policy storage is described in [the storage guide](docs/persistent-storage.md) and the [PostgreSQL deployment guide](docs/architecture/postgresql.md). [Ed25519 policy signing and key rotation](docs/architecture/policy-signing.md) are documented separately, with runnable [SQLite persistence](examples/persistent.py) and [PostgreSQL multi-instance storage](examples/postgres.py) examples.

## Security model

| Object | Purpose |
|---|---|
| Principal | Authenticated user, service, or agent |
| Action | Namespaced operation, such as document:read |
| Resource | Document, record, tool, or other protected object |
| RelationshipTuple | Tenant-scoped, optionally expiring subject-to-object relation; can represent direct grants and group membership |
| Policy | Explicit allow or deny rule |
| Decision | Deterministic outcome with reason and audit metadata |

### Evaluation order

1. Reject revoked principals and resources.
2. Reject expired principals and resources.
3. Reject tenant mismatches.
4. Find enabled policies matching action, resource type, roles, required direct relationships (or bounded nested-group paths when `RelationshipGraphStore` is configured), and exact attribute conditions. An empty action or resource-type set is a wildcard in policies created directly through the Python API; use explicit scopes for least privilege. The administrative HTTP API rejects empty action/resource scopes.
5. Deny if no policy matches.
6. Apply the highest matching priority; deny wins a tie.

**Attribute safety:** principal, resource, and policy attributes accept only JSON-compatible values (objects with string keys, arrays, strings, finite numbers, booleans, and null). Arbitrary Python objects, sets, non-string keys, and non-finite numbers are rejected so in-memory models remain safely detached and persistent/signed policy representations stay deterministic.

**Important integration rule:** ContextPermit does not authenticate users. Your application must construct Principal objects from trusted identity and tenant claims. Never let an LLM decide its own identity, roles, or tenant. Enforce authorization before content enters prompts, tool outputs, caches, traces, or model-visible logs.

## Project status

This is an early Python core (0.1.0) with an optional FastAPI adapter, admin-gated policy management, versioned SQLite and PostgreSQL policy stores, and durable SQLite/PostgreSQL authorization audit sinks. It includes defensively copied and recursively frozen, strictly JSON-compatible attribute containers, deterministic policy evaluation, trusted identity/resource resolver hooks, durable policy history, cross-instance policy refresh, and transactional relationship mutation audit records, tests, and CI configuration.

It supports optional Ed25519-signed policy bundles with key IDs, public-key trust maps, optional age limits, and caller-supplied rollback floors. It does not manage signing keys, persist rollback floors, automatically apply signed bundles to policy stores, or provide managed immutable audit retention. PostgreSQL audit events use a SHA-256 hash chain and exportable checkpoints. The library can verify a retained checkpoint, but independent storage/signing of that checkpoint must be implemented by the deploying application. A database administrator able to rewrite the entire database can also rewrite the chain and its in-database head. SQLite is intended for single-host use; PostgreSQL is available for shared multi-instance policy and audit state. The in-memory audit sink is not durable. Do not treat this initial release as a complete enterprise security boundary without reviewing and hardening the surrounding application architecture.

## Development

A reproducible in-process benchmark is available in [docs/benchmarking.md](docs/benchmarking.md) and `benchmarks/authorize.py`.

    python -m pip install -e ".[dev,api,postgres,langchain]"
    pytest
    ruff check .
    mypy src

## Roadmap

- [x] Core authorization decision model
- [x] Default-deny evaluation and tenant boundary checks
- [x] Role/attribute conditions, expiry, and revocation
- [x] In-memory and durable SQLite audit sinks with security regression tests
- [x] Value-minimizing policy explain/trace tooling
- [x] Direct tenant-scoped relationship requirements with expiry-aware in-memory, SQLite, and PostgreSQL stores and fail-closed evaluation
- [x] Bounded nested-group relationship traversal with cycle detection, tenant/expiry checks, reserved group IDs, and depth/node/query budgets
- [ ] General userset rewrites, folder inheritance, and transaction-wide graph snapshots
- [x] Versioned SQLite policy store with mutation history, optimistic concurrency, and per-request refresh
- [x] PostgreSQL policy backend with pooled connections, transactional revisions, history, and concurrency integration tests
- [x] PostgreSQL audit sink with hash-chain integrity verification
- [x] Exportable audit checkpoints and strict integrity assertions
- [x] Ed25519-signed policy bundles with key IDs, rotation/revocation through the trusted key map, and rollback-floor verification
- [ ] Independent audit checkpoint storage/signing and automated signed-bundle deployment
- [x] FastAPI authorization API and optional admin-gated policy management endpoints
- [x] Framework-neutral RAG context guard with per-chunk authorization, fail-closed metadata resolution, and regression tests
- [x] Framework-neutral MCP tool authorization guard (handler-level integration)
- [x] Optional LangChain retriever adapter with sync/async authorization filtering
- [x] Initial architecture, threat-model, and persistent-storage documentation
- [x] Reproducible in-process authorization microbenchmark harness
- [ ] Workload-specific performance baselines and independent security review
- [ ] First PyPI release (requires Trusted Publisher setup)

## Community and adoption

If ContextPermit solves a real problem in your AI or RAG stack, consider starring the repository so other developers can discover it. Stars are most useful when paired with real usage feedback, reproducible bug reports, and focused contributions. See the [examples](examples/), [contribution guide](CONTRIBUTING.md), [release process](docs/releasing.md), and [support channels](SUPPORT.md).

## Contributing and security

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [SUPPORT.md](SUPPORT.md), and [SECURITY.md](SECURITY.md). Please report suspected vulnerabilities privately through GitHub Security Advisories rather than public issues.

## License

MIT. See [LICENSE](LICENSE).
