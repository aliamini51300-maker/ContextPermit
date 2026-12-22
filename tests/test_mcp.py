from __future__ import annotations

import pytest

from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource
from contextpermit.mcp import MCPAuthorizationError, MCPToolGuard


def _guard(policies: list[Policy], tenant: str = "tenant-a") -> MCPToolGuard:
    return MCPToolGuard(
        AuthorizationEngine(policies),
        principal_resolver=lambda context: Principal("agent-1", context["tenant"]),
        resource_resolver=lambda name, context: Resource(
            name, "mcp_tool", context["tenant"]
        ),
    )


def test_mcp_guard_allows_authorized_tool_before_handler() -> None:
    guard = _guard([
        Policy(
            "tool-read",
            "allow",
            actions=frozenset({"mcp:call"}),
            resource_types=frozenset({"mcp_tool"}),
            required_roles=frozenset({"operator"}),
        )
    ])
    context = {"tenant": "tenant-a"}
    # The host resolver supplies trusted identity; caller input does not set roles.
    guard._principal_resolver = lambda _: Principal(
        "agent-1", "tenant-a", roles=frozenset({"operator"})
    )
    assert guard.require("search_records", context).allowed


def test_mcp_guard_denies_by_default() -> None:
    guard = _guard([])
    with pytest.raises(MCPAuthorizationError) as error:
        guard.require("delete_records", {"tenant": "tenant-a"})
    assert error.value.decision.reason == "no_matching_policy"


def test_mcp_guard_cannot_cross_tenant_boundary() -> None:
    guard = _guard([Policy("broad", "allow")])
    context = {"tenant": "tenant-b"}
    guard._principal_resolver = lambda _: Principal("agent-1", "tenant-a")
    decision = guard.authorize("read_secret", context)
    assert not decision.allowed
    assert decision.reason == "tenant_mismatch"


def test_mcp_guard_rejects_mismatched_resource_identity() -> None:
    guard = MCPToolGuard(
        AuthorizationEngine(),
        principal_resolver=lambda _: Principal("agent", "tenant-a"),
        resource_resolver=lambda name, _: Resource("different-tool", "mcp_tool", "tenant-a"),
    )
    with pytest.raises(ValueError, match="requested tool resource"):
        guard.authorize("expected-tool", {})


def test_mcp_guard_rejects_invalid_resolver_result() -> None:
    guard = MCPToolGuard(
        AuthorizationEngine(),
        principal_resolver=lambda _: "not-a-principal",  # type: ignore[return-value]
        resource_resolver=lambda name, _: Resource(name, "mcp_tool", "tenant-a"),
    )
    with pytest.raises(TypeError, match="Principal"):
        guard.authorize("tool", {})
