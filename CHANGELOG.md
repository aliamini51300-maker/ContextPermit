# Changelog

## Unreleased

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
