"""Optional FastAPI adapter with trusted authorization and admin boundaries.

The host application must resolve authenticated principals and trusted resource
metadata. This API deliberately does not accept identity, role, or tenant claims
from authorization request bodies. Policy administration is disabled unless a
trusted admin authorizer callback is explicitly configured.
"""
from collections.abc import Callable
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from contextpermit.engine import AuthorizationEngine
from contextpermit.models import (
    Action,
    AuthorizationExplanation,
    Decision,
    Effect,
    Policy,
    Principal,
    Resource,
    _thaw,
)
from contextpermit.storage import PolicyConflictError


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(
        min_length=3,
        max_length=200,
        pattern=r"^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+$",
    )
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


class PolicyEvaluationResponse(BaseModel):
    policy_id: str
    matched: bool
    reasons: list[str]


class AuthorizationExplanationResponse(BaseModel):
    decision: AuthorizationResponse
    policy_evaluations: list[PolicyEvaluationResponse]

    @classmethod
    def from_explanation(
        cls, explanation: AuthorizationExplanation
    ) -> "AuthorizationExplanationResponse":
        return cls(
            decision=AuthorizationResponse.from_decision(explanation.decision),
            policy_evaluations=[
                PolicyEvaluationResponse(
                    policy_id=item.policy_id,
                    matched=item.matched,
                    reasons=list(item.reasons),
                )
                for item in explanation.policy_evaluations
            ],
        )


class PolicyWriteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    effect: Literal["allow", "deny"]
    actions: list[
        Annotated[
            str,
            Field(
                min_length=3,
                max_length=200,
                pattern=r"^[a-zA-Z0-9_.-]+:[a-zA-Z0-9_.-]+$",
            ),
        ]
    ] = Field(min_length=1, max_length=100)
    resource_types: list[Annotated[str, Field(min_length=1, max_length=100)]] = Field(
        min_length=1,
        max_length=100,
    )
    required_roles: list[str] = Field(default_factory=list, max_length=100)
    required_relations: list[str] = Field(default_factory=list, max_length=100)
    principal_attributes: dict[str, Any] = Field(default_factory=dict)
    resource_attributes: dict[str, Any] = Field(default_factory=dict)
    priority: int = Field(default=0, ge=-1_000_000, le=1_000_000)
    enabled: bool = True
    expected_revision: int = Field(ge=0)


class PolicyResponse(BaseModel):
    id: str
    effect: str
    actions: list[str]
    resource_types: list[str]
    required_roles: list[str]
    required_relations: list[str]
    principal_attributes: dict[str, Any]
    resource_attributes: dict[str, Any]
    priority: int
    enabled: bool

    @classmethod
    def from_policy(cls, policy: Policy) -> "PolicyResponse":
        return cls(
            id=policy.id,
            effect=Effect(policy.effect).value,
            actions=sorted(policy.actions),
            resource_types=sorted(policy.resource_types),
            required_roles=sorted(policy.required_roles),
            required_relations=sorted(policy.required_relations),
            principal_attributes=_thaw(policy.principal_attributes),
            resource_attributes=_thaw(policy.resource_attributes),
            priority=policy.priority,
            enabled=policy.enabled,
        )


class PolicyListResponse(BaseModel):
    revision: int
    policies: list[PolicyResponse]


class PolicyMutationResponse(BaseModel):
    revision: int
    policy: PolicyResponse


class PolicyDeleteResponse(BaseModel):
    deleted: bool
    revision: int


PrincipalResolver = Callable[[Request], Principal]
ResourceResolver = Callable[[str], Resource]
PolicyAdminAuthorizer = Callable[[Request], bool]
ExplainAuthorizer = Callable[[Request], bool]


def create_app(
    engine: AuthorizationEngine,
    *,
    principal_resolver: PrincipalResolver,
    resource_resolver: ResourceResolver,
    policy_admin_authorizer: PolicyAdminAuthorizer | None = None,
    explain_authorizer: ExplainAuthorizer | None = None,
) -> FastAPI:
    """Create an API app with trusted identity, resource, and admin callbacks.

    Resolvers are infrastructure boundaries owned by the integrating service.
    They must verify authentication and load resource tenant metadata from a
    trusted source. The optional policy admin callback must authorize a verified
    administrator from trusted session/token state, never from request body data.
    Policy management requires a persistent policy store for revision checks.
    Detailed policy explanations are disabled unless a separate trusted
    explain_authorizer callback approves the request.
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

    def require_policy_admin(request: Request) -> None:
        if policy_admin_authorizer is None:
            raise HTTPException(status_code=403, detail="Policy administration is disabled")
        try:
            authorized = policy_admin_authorizer(request)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=403,
                detail="Unable to verify policy administrator",
            ) from exc
        if not authorized:
            raise HTTPException(status_code=403, detail="Policy administrator required")

    def require_explain_access(request: Request) -> None:
        if explain_authorizer is None:
            raise HTTPException(status_code=403, detail="Authorization explanations are disabled")
        try:
            authorized = explain_authorizer(request)
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(
                status_code=403,
                detail="Unable to verify explanation access",
            ) from exc
        if not authorized:
            raise HTTPException(status_code=403, detail="Authorization explanation access required")

    def require_persistent_store() -> int:
        revision = engine.policy_revision
        if revision is None:
            raise HTTPException(
                status_code=503,
                detail="Policy administration requires a persistent policy store",
            )
        return revision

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

    @app.post(
        "/v1/explain",
        response_model=AuthorizationExplanationResponse,
        tags=["authorization"],
        dependencies=[Depends(require_explain_access)],
    )
    def explain_authorization(
        body: AuthorizationRequest,
        principal: Annotated[Principal, Depends(get_principal)],
    ) -> AuthorizationExplanationResponse:
        resource = get_resource(body.resource_id)
        explanation = engine.explain(
            principal=principal,
            action=Action(body.action),
            resource=resource,
        )
        return AuthorizationExplanationResponse.from_explanation(explanation)

    @app.get(
        "/v1/policies",
        response_model=PolicyListResponse,
        tags=["policy administration"],
        dependencies=[Depends(require_policy_admin)],
    )
    def list_policies() -> PolicyListResponse:
        snapshot = engine.policy_snapshot
        if snapshot is None:
            raise HTTPException(
                status_code=503,
                detail="Policy administration requires a persistent policy store",
            )
        return PolicyListResponse(
            revision=snapshot.revision,
            policies=[
                PolicyResponse.from_policy(policy)
                for policy in snapshot.policies
            ],
        )

    @app.put(
        "/v1/policies/{policy_id}",
        response_model=PolicyMutationResponse,
        tags=["policy administration"],
        dependencies=[Depends(require_policy_admin)],
    )
    def upsert_policy(
        body: PolicyWriteRequest,
        policy_id: Annotated[str, Path(min_length=1, max_length=200)],
    ) -> PolicyMutationResponse:
        require_persistent_store()
        try:
            policy = Policy(
                id=policy_id,
                effect=body.effect,
                actions=frozenset(body.actions),
                resource_types=frozenset(body.resource_types),
                required_roles=frozenset(body.required_roles),
                required_relations=frozenset(body.required_relations),
                principal_attributes=body.principal_attributes,
                resource_attributes=body.resource_attributes,
                priority=body.priority,
                enabled=body.enabled,
            )
            revision = engine.add_policy(
                policy,
                expected_revision=body.expected_revision,
            )
        except PolicyConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if revision is None:
            raise HTTPException(status_code=503, detail="Persistent policy store unavailable")
        return PolicyMutationResponse(
            revision=revision,
            policy=PolicyResponse.from_policy(policy),
        )

    @app.delete(
        "/v1/policies/{policy_id}",
        response_model=PolicyDeleteResponse,
        tags=["policy administration"],
        dependencies=[Depends(require_policy_admin)],
    )
    def delete_policy(
        policy_id: Annotated[str, Path(min_length=1, max_length=200)],
        expected_revision: Annotated[int, Query(ge=0)],
    ) -> PolicyDeleteResponse:
        require_persistent_store()
        try:
            deleted = engine.remove_policy(
                policy_id,
                expected_revision=expected_revision,
            )
        except PolicyConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        revision = engine.policy_revision
        if revision is None:
            raise HTTPException(status_code=503, detail="Persistent policy store unavailable")
        if not deleted:
            raise HTTPException(status_code=404, detail="Policy not found")
        return PolicyDeleteResponse(deleted=True, revision=revision)

    return app
