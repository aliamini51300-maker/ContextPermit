"""Framework-neutral authorization guard for MCP tool handlers.

Call the guard inside each trusted MCP tool handler before reading or returning
protected data. Identity and resource resolvers belong to the host application.
"""
from collections.abc import Callable
from typing import Any

from contextpermit.engine import AuthorizationEngine
from contextpermit.models import Action, Decision, Principal, Resource


class MCPAuthorizationError(PermissionError):
    """Raised when a tool invocation is not authorized."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"MCP tool call denied: {decision.reason}")


PrincipalResolver = Callable[[Any], Principal]
ResourceResolver = Callable[[str, Any], Resource]


class MCPToolGuard:
    """Evaluate ContextPermit policy before an MCP tool handler executes.

    principal_resolver must return an identity built from verified host
    authentication state. resource_resolver must load tenant and attributes from
    trusted server configuration, not from model-supplied data.
    """

    def __init__(
        self,
        engine: AuthorizationEngine,
        *,
        principal_resolver: PrincipalResolver,
        resource_resolver: ResourceResolver,
        action: str = "mcp:call",
    ) -> None:
        self._engine = engine
        self._principal_resolver = principal_resolver
        self._resource_resolver = resource_resolver
        self._action = Action(action)

    def authorize(self, tool_name: str, context: Any) -> Decision:
        """Return the authorization decision for one tool invocation."""
        if not tool_name.strip():
            raise ValueError("tool_name must be non-empty")
        principal = self._principal_resolver(context)
        if not isinstance(principal, Principal):
            raise TypeError("principal_resolver must return a Principal")
        resource = self._resource_resolver(tool_name, context)
        if not isinstance(resource, Resource):
            raise TypeError("resource_resolver must return a Resource")
        if resource.id != tool_name:
            raise ValueError("resource_resolver must return the requested tool resource")
        if resource.type != "mcp_tool":
            raise ValueError("resource_resolver must return a resource of type mcp_tool")
        return self._engine.authorize(
            principal=principal,
            action=self._action,
            resource=resource,
        )

    def require(self, tool_name: str, context: Any) -> Decision:
        """Return an allowed decision or raise MCPAuthorizationError."""
        decision = self.authorize(tool_name, context)
        if not decision.allowed:
            raise MCPAuthorizationError(decision)
        return decision
