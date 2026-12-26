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

The adapter exposes GET /health, POST /v1/authorize, and POST /v1/explain. Both authorization requests accept only action and resource_id. Identity, roles, and resource tenant metadata are deliberately resolved server-side. The explain endpoint returns the decision plus per-policy match status and value-free reason codes; it never includes principal or resource attribute values. Because policy IDs and condition names can still reveal internal authorization structure, the endpoint is disabled by default and requires a separate trusted `explain_authorizer` callback. Use verified operator/developer permissions for this callback rather than exposing explanations to ordinary end users.

```python
def can_inspect_explanations(request: Request) -> bool:
    identity = request.state.verified_identity
    return identity.is_active and "policy:debug" in identity.permissions

app = create_app(
    engine,
    principal_resolver=resolve_principal,
    resource_resolver=resolve_resource,
    explain_authorizer=can_inspect_explanations,
)
```

Keep this permission separate from ordinary authorization access and policy mutation rights.

## Optional policy administration

Policy administration routes are available only when you provide a trusted `policy_admin_authorizer` callback and configure the engine with a persistent policy store. The callback must validate the administrator using verified session/token state established by your application middleware; do not authorize based on an unverified header, query parameter, request body, or LLM output.

```python
from fastapi import Request
from contextpermit import AuthorizationEngine, SQLitePolicyStore
from contextpermit.service import create_app

def is_verified_policy_admin(request: Request) -> bool:
    identity = request.state.verified_identity
    return identity.is_active and "policy:admin" in identity.permissions

with SQLitePolicyStore("./var/contextpermit.db") as store:
    engine = AuthorizationEngine(policy_store=store)
    app = create_app(
        engine,
        principal_resolver=resolve_principal,
        resource_resolver=resolve_resource,
        policy_admin_authorizer=is_verified_policy_admin,
    )
```

The optional routes are:

- `GET /v1/policies` — list policies and the current global revision.
- `PUT /v1/policies/{policy_id}` — create or replace a policy. The JSON body must include the `expected_revision` returned by the list endpoint.
- `DELETE /v1/policies/{policy_id}?expected_revision=N` — delete a policy using the revision observed by the administrator.

Each policy must declare at least one action and one resource type; broad wildcard policies cannot be created through this HTTP API. A stale revision returns HTTP 409 instead of silently overwriting a newer change. Policy administration is disabled with HTTP 403 when no admin callback is configured, and returns HTTP 503 when the engine has no persistent policy store. The API does not expose a built-in authentication provider or role-management system.

The caller must enforce an allowed response before reading protected content into prompts, model tool outputs, caches, or traces. Protect the endpoint with your normal service authentication and network controls; the adapter is not an authentication provider.

Policy administration also accepts an optional `required_relations` string array on each policy. These requirements are persisted with the policy and evaluated by the engine's configured `RelationshipStore`. The API intentionally does not create relationship grants: connect grants and revocations to trusted application membership/ownership workflows. See the [direct relationship authorization guide](../architecture/relationships.md) for the store contract and deployment choices.