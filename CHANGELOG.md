# Changelog

All notable changes to ContextPermit are documented here.

## Unreleased

- Initial authorization engine with default-deny evaluation.
- Tenant boundary, expiry, revocation, role, and attribute checks.
- Priority-based policy resolution with deny winning ties.
- In-memory and durable SQLite authorization audit sinks with timestamp validation.
- Versioned SQLite policy store with atomic mutation history, optimistic concurrency, and cross-instance refresh.
- Optional FastAPI adapter using trusted identity and resource resolvers.
- Admin-gated policy listing, upsert, and deletion endpoints with optimistic revision checks.
- RAG and persistent-storage examples, architecture, threat-model, and storage documentation.
- CI, CodeQL, Dependabot, contribution templates, and security reporting guidance.
