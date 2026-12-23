# RAG context authorization

ContextPermit's RAGContextGuard is a framework-neutral enforcement point
between retrieval and prompt/context assembly. It evaluates each candidate
document chunk and returns only authorized items. It does not replace the
retrieval system, identity provider, vector-store tenant filters, or model
provider controls.

## Install

Install from a local checkout (Python 3.11+):

\`\`\`bash
git clone https://github.com/aliamini51300-maker/ContextPermit.git
cd ContextPermit
python -m pip install .
\`\`\`

## Configure the guard

\`\`\`python
from contextpermit import (
    AuthorizationEngine,
    Policy,
    Principal,
    RAGContextGuard,
    Resource,
)

engine = AuthorizationEngine([
    Policy(
        id="employees-read-internal-chunks",
        effect="allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document_chunk"}),
        required_roles=frozenset({"employee"}),
        resource_attributes={"classification": "internal"},
    )
])

guard = RAGContextGuard(
    engine,
    # Resolve tenant and classification from your trusted document catalog.
    # Do not trust tenant IDs or access labels embedded in retrieved text.
    resource_resolver=lambda chunk: Resource(
        id=chunk.id,
        type="document_chunk",
        tenant_id=document_catalog.tenant_for(chunk.id),
        attributes={
            "classification": document_catalog.classification_for(chunk.id)
        },
    ),
)
\`\`\`

## Filter before building the prompt

\`\`\`python
def build_prompt(question: str, retrieved_chunks: list[Chunk], principal: Principal):
    authorized_chunks = guard.filter(principal, retrieved_chunks)
    # Only authorized_chunks may be serialized into model-visible context.
    context = "\\n\\n".join(chunk.text for chunk in authorized_chunks)
    return f"Context:\\n{context}\\n\\nQuestion: {question}"
\`\`\`

filter() preserves retrieval order and returns an immutable tuple containing
only permitted items. Each candidate is evaluated independently, and decisions
are written to the engine's configured audit sink. If trusted resource metadata
cannot be resolved or is malformed, the call raises rather than silently
returning a partial result. Use require() when a single item must be
authorized or rejected with a RAGAuthorizationError carrying the decision.

## Security responsibilities

- Build Principal from verified authentication/session state. Never derive
  identity, roles, or tenant membership from the prompt, retrieved text, or
  model-generated tool arguments.
- Resolve document tenant ownership and classification from an authoritative
  catalog or trusted database, not from untrusted chunk metadata.
- Call filter() after retrieval and before prompt construction, summarization,
  reranking that exposes text to an external model, caching, tracing, or logs
  visible to a model or another tenant.
- Keep vector-store tenant filters as defense in depth; they do not replace
  per-resource authorization.
- Re-authorize when serving cached content and scope cache keys by tenant and
  relevant identity/policy context. Do not treat a prior allow decision as
  permanent.
- Do not pass denied chunks, their text, or sensitive denial details to the
  model. Protect audit storage and avoid logging document bodies.

The guard cannot prevent bypasses in application paths that do not call it,
cannot secure downstream model-provider retention, and does not authenticate
users or validate the retrieval backend. The host application must ensure
every model-visible path passes through the guard.
