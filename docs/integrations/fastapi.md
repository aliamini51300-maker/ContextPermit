# FastAPI integration

From a cloned repository, install the API extra:

    python -m pip install -e ".[api]"

A PyPI release is planned but has not been published yet.

The adapter is created with two trusted callbacks: one resolves an authenticated Principal from the incoming request, and the other loads a Resource (including its tenant ID and status) from trusted application storage.

    from fastapi import Request
    from contextpermit import AuthorizationEngine, Principal, Resource
    from contextpermit.service import create_app

    def resolve_principal(request: Request) -> Principal:
        # Validate your session/JWT with your identity provider here.
        # Never trust role or tenant claims supplied by an LLM.
        identity = request.state.verified_identity
        return Principal(
            id=identity.subject,
            tenant_id=identity.tenant_id,
            roles=frozenset(identity.roles),
        )

    def resolve_resource(resource_id: str) -> Resource:
        # Load the tenant and status from your database, not the request body.
        row = database.documents.get(resource_id)
        if row is None:
            raise LookupError(resource_id)
        return Resource(
            id=row.id,
            type="document",
            tenant_id=row.tenant_id,
            attributes={"classification": row.classification},
            revoked=row.revoked,
        )

    app = create_app(
        AuthorizationEngine(policies),
        principal_resolver=resolve_principal,
        resource_resolver=resolve_resource,
    )

The adapter exposes GET /health and POST /v1/authorize. Its request schema accepts only action and resource_id. Identity, roles, and resource tenant metadata are deliberately resolved server-side.

The caller must enforce an allowed response before reading protected content into prompts, model tool outputs, caches, or traces. Protect the endpoint with your normal service authentication and network controls; the adapter is not an authentication provider.
