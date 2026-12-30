# Changelog

## Unreleased

- Add relationship mutation audit records for successful grants and effective revocations across in-memory, SQLite, and PostgreSQL stores. Durable tuple changes and audit rows commit atomically; failed audit writes roll back the mutation. Add actor/request metadata, paginated reads, and regression tests.

- Make bounded ReBAC group-graph evaluation snapshot-consistent across the full authorization batch: in-memory locking, SQLite read transactions, and PostgreSQL `REPEATABLE READ READ ONLY` snapshots. Add concurrent-mutation regression tests and document the custom-backend snapshot contract and cross-database limitation.

- Apply relationship graph node and query budgets across the entire multi-relation authorization batch, preventing policy relation counts from multiplying the configured traversal ceiling; add regression coverage and document the aggregate limit.
- Add a CI smoke test that installs the built wheel into an isolated target and imports the public authorization API, catching packaging defects beyond source-tree tests.
- Add an OIDC-based PyPI Trusted Publishing workflow and document the one-time publisher setup and release safety checklist. PyPI publication remains pending trusted-publisher configuration and a reviewed release.
- Clarify nested-group support and runnable examples in the README; add a scoped good-first-issue proposal for an optional, security-tested LangChain retriever adapter.

- Added opt-in bounded nested-group relationship traversal over in-memory, SQLite, and PostgreSQL tuple backends, with cycle detection, reserved group-ID namespace, tenant and expiry filtering, configurable depth/node/query budgets, fail-closed budget errors, documentation, examples, and regression tests. This is a bounded group-membership subset, not full userset/folder inheritance semantics.

- Added `POST /v1/explain` to the FastAPI adapter, returning the authorization decision and value-free per-policy reasons. The endpoint is disabled by default and requires a separate trusted authorizer to reduce policy-structure disclosure; regression tests verify the access gate and that attribute values are not exposed.

- Added strict validation that custom relationship stores cannot satisfy a policy with unrequested relation names; added regression tests for invalid backend output and the 100-relation policy bound.
- Added a runnable SQLite-backed relationship example demonstrating durable grants, authorization, and revocation.

- Added direct tenant-scoped relationship tuples, in-memory/SQLite/PostgreSQL relationship stores, atomic batch checks for multi-relation policies, expiry-aware lookup, fail-closed store handling, FastAPI policy serialization, SQLite/PostgreSQL policy and signed-bundle compatibility, tests, documentation, and a runnable example. Recursive graph traversal is not included.

- Added a reusable RAG context guard that authorizes every retrieved item before prompt assembly, preserves retrieval order, fails closed on invalid trusted metadata, and exposes denial decisions. Added regression tests, an integration guide, and an updated runnable example.

- Reject malformed PostgreSQL audit payloads instead of coercing invalid booleans, identifiers, timestamps, or policy ID lists during decoding.
- Reject non-object principal, resource, and policy attribute containers at construction time, preventing invalid runtime models from failing later during authorization.
- Hardened authorization attribute immutability by rejecting arbitrary Python objects, non-string mapping keys, sets, and non-finite numbers; only strict JSON-compatible values are accepted.
- Hardened signed policy bundle parsing to reject duplicate JSON object keys, avoiding ambiguous last-value-wins parsing.
- Added regression tests for invalid attribute values and duplicate signed-bundle keys; documented the strict attribute contract.

- Added a reproducible in-process policy-evaluation benchmark harness and documented what it measures and excludes.

- Added optional Ed25519-signed policy bundles with canonical serialization, key IDs, public-key trust maps, age checks, and caller-maintained rollback floors.
- Added signing/verification tests for serialization, tampering, untrusted/revoked keys, rollback, expiration, and duplicate policy IDs.
- Documented safe key storage, rotation, revocation, and the requirement to persist accepted revisions outside the bundle trust boundary.
- Added a framework-neutral MCP tool authorization guard and integration guide.
- Defensively copy and recursively freeze nested JSON-like authorization attribute containers and test resistance to caller-side mutation.

- Recursively detach and freeze nested principal, resource, and policy attributes to prevent caller-side mutation after authorization objects are constructed.
- Added a framework-neutral MCP tool guard with trusted identity/resource resolvers, default-deny enforcement, tenant isolation, and handler-level integration documentation.
- Tightened the FastAPI admin example/tests to authorize from verified server-side identity state rather than trusting a client-supplied admin header.
- Clarified installation instructions, wildcard policy semantics, and removed duplicate roadmap entries.

- Added exportable PostgreSQL audit checkpoints, historical checkpoint verification, and `assert_chain_valid()` with explicit `AuditIntegrityError` failures.
- Added regression coverage for checkpoint persistence across appends, invalid checkpoints, and tampering detected against a retained checkpoint.
- Documented independent checkpoint retention/signing requirements and clarified that external anchoring is not performed by the library.

- Added a pooled PostgreSQL audit sink with transactional SHA-256 hash chaining, pagination, and chain verification; documented its tamper-evidence limits and external anchoring requirements.
- Added PostgreSQL integration tests for audit persistence, concurrent policy writers, and detection of modified audit payloads.

- Added an optional psycopg 3 PostgreSQL policy store with JSONB policy documents, pooled connections, repeatable-read snapshots, row-locked revision allocation, optimistic concurrency, and transactional change history.
- Added real PostgreSQL integration and concurrent-writer tests to GitHub Actions using PostgreSQL 16.
- Documented multi-instance deployment, connection-pool sizing, migration versioning, and operational boundaries.

All notable changes to ContextPermit are documented here.

- Initial authorization engine with default-deny evaluation.
- Tenant boundary, expiry, revocation, role, and attribute checks.
- Priority-based policy resolution with deny winning ties.
- In-memory and durable SQLite authorization audit sinks with timestamp validation.
- Versioned SQLite policy store with atomic mutation history, optimistic concurrency, and cross-instance refresh.
- Optional FastAPI adapter using trusted identity and resource resolvers.
- Admin-gated policy listing, upsert, and deletion endpoints with optimistic revision checks.
- RAG and persistent-storage examples, architecture, threat-model, and storage documentation.
- CI, CodeQL, Dependabot, contribution templates, and security reporting guidance.
