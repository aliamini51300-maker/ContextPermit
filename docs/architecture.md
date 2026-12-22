# Architecture

## Request path

An application authenticates a caller and constructs a trusted Principal. A retrieval layer discovers candidate resources, but candidates remain untrusted and must not enter model-visible state. The application constructs a Resource for each candidate and asks AuthorizationEngine to authorize the requested Action. Only an allowed Decision permits the application to fetch, hydrate, cache, or include protected content.

    Identity provider
         |
         v
    Trusted Principal
         |
    Retrieval -> candidate resource metadata
         |
         v
    ContextPermit authorization decision
         |
       /   \
    allow  deny
      |      |
    fetch   discard
      |
    assemble model context

## Core boundaries

- Authentication and identity proof are outside the library.
- Policy distribution and persistence are outside the in-process core.
- The calling application is responsible for enforcing the decision before exposing content.
- AuditSink is an extension point; the included in-memory sink is for tests and local development only.

## Policy semantics

A policy matches when it is enabled and all configured selectors match. Empty selector sets are wildcards. Attribute selectors use exact equality. The engine considers matching policies at the greatest priority; a deny wins among policies tied at that priority. No match is a deny.

## Concurrency

Policy collection access is protected by a re-entrant lock. Each authorization call evaluates a snapshot of the policy collection. This provides in-process consistency for a single evaluation, not distributed consistency or atomic policy rollout across multiple workers.
