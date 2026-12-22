# Initial Threat Model

This document describes the intended security boundary of the initial in-process core. It is not a certification or a substitute for a deployment-specific review.

## Assets

- Tenant-isolated documents and records.
- User, service, and agent identities.
- Authorization policies and policy changes.
- Decision and audit metadata.

## Threats in scope

| Threat | Core mitigation | Application responsibility |
|---|---|---|
| Cross-tenant retrieval result | Tenant mismatch is denied before policy evaluation | Supply trusted tenant IDs and enforce every decision |
| Missing policy | Default deny | Define least-privilege policies |
| Expired or revoked subject/resource | Explicit expiry and revocation checks | Keep state current and authoritative |
| Conflicting policies | Priority ordering; deny wins ties | Govern priority and policy changes |
| Model prompt injection claiming elevated identity | Core accepts explicit Principal objects, not model claims | Never derive identity or roles from model output |
| Sensitive content in logs | Audit events contain decision metadata, not resource bodies | Protect audit storage and avoid logging secrets |

## Out of scope for the initial release

- Authentication, session security, and credential issuance.
- Distributed consistency, remote policy storage, and revocation propagation.
- Arbitrary policy expression languages and sandboxing.
- Side-channel resistance and denial-of-service controls.
- Secure retrieval implementation, cache isolation, and model-provider data handling.
- Independent penetration testing or formal verification.

## Security assumptions

1. The caller constructs Principal from a trusted identity provider or verified service identity.
2. Tenant membership and roles cannot be modified by untrusted users or an LLM.
3. The caller checks Decision.allowed before exposing content to a model.
4. Production deployments replace the in-memory audit sink with an appropriately protected durable sink.
5. Policy changes are reviewed and deployed through a trusted channel.

## Reporting

Use the private vulnerability reporting process described in the repository SECURITY.md.
