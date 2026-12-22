"""Optional FastAPI adapter.

The host application must resolve authenticated principals and trusted resource
metadata. This API deliberately does not accept identity, role, or tenant claims
from the request body.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from contextpermit.engine import AuthorizationEngine
from contextpermit.models import Action, Decision, Principal, Resource


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(min_length=3, max_length=200, pattern=r"^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+$")
    resource_id: str = Field(min_length=1, max_length=500)


class AuthorizationResponse(BaseModel):
    allowed: bool
    reason: str
    principal_id: str
    resource_id: str
    action: str
    matched_policy_ids: list[str]
    evaluated_at: str

    @classmethod
    def from_decision(cls, decision: Decision) -> "AuthorizationResponse":
        return cls(
            allowed=decision.allowed,
            reason=decision.reason,
            principal_id=decision.principal_id,
            resource_id=decision.resource_id,
            action=decision.action,
            matched_policy_ids=list(decision.matched_policy_ids),
            evaluated_at=decision.evaluated_at.isoformat(),
        )


PrincipalResolver = Callable[[Request], Principal]
ResourceResolver = Callable[[str], Resource]


def create_app(
    engine: AuthorizationEngine,
    *,
    principal_resolver: PrincipalResolver,
    resource_resolver: ResourceResolver,
) -> FastAPI:
    """Create an API app with trusted identity and resource resolver callbacks.

    Resolvers are infrastructure boundaries owned by the integrating service.
    They must verify authentication and load resource tenant metadata from a
    trusted source. They should raise HTTPException for expected lookup failures.
    """
    app = FastAPI(
        title="ContextPermit",
        version="0.1.0",
        description="Authorization decisions for AI context and retrieval systems.",
    )

    def get_principal(request: Request) -> Principal:
        try:
            principal = principal_resolver(request)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unable to resolve authenticated principal",
            ) from exc
        if not isinstance(principal, Principal):
            raise HTTPException(status_code=401, detail="Invalid principal resolver result")
        return principal

    def get_resource(resource_id: str) -> Resource:
        try:
            resource = resource_resolver(resource_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=404, detail="Resource not found") from exc
        if not isinstance(resource, Resource) or resource.id != resource_id:
            raise HTTPException(status_code=404, detail="Resource not found")
        return resource

    @app.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "contextpermit"}

    @app.post(
        "/v1/authorize",
        response_model=AuthorizationResponse,
        tags=["authorization"],
    )
    def authorize(
        body: AuthorizationRequest,
        principal: Annotated[Principal, Depends(get_principal)],
    ) -> AuthorizationResponse:
        resource = get_resource(body.resource_id)
        decision = engine.authorize(
            principal=principal,
            action=Action(body.action),
            resource=resource,
        )
        return AuthorizationResponse.from_decision(decision)

    return app
