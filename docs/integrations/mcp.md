# MCP tool authorization

ContextPermit provides a framework-neutral guard for MCP server tool handlers.
It does not replace MCP transport, authentication, input validation, or tool
registration. It gives the host server a consistent authorization check to run
before a handler accesses protected data or performs a side effect.

## Install

Install ContextPermit from a local checkout (Python 3.11+):

```bash
git clone https://github.com/aliamini51300-maker/ContextPermit.git
cd ContextPermit
python -m pip install .
```

## Configure a guard

```python
from contextpermit import (
    AuthorizationEngine,
    MCPToolGuard,
    Policy,
    Principal,
    Resource,
)

engine = AuthorizationEngine([
    Policy(
        id="analyst-search-tool",
        effect="allow",
        actions=frozenset({"mcp:call"}),
        resource_types=frozenset({"mcp_tool"}),
        required_roles=frozenset({"analyst"}),
        resource_attributes={"risk": "read-only"},
    )
])

guard = MCPToolGuard(
    engine,
    # Resolve identity from verified session/token state owned by your host.
    principal_resolver=lambda context: context.authenticated_principal,
    # Resolve tenant and tool metadata from trusted server configuration.
    resource_resolver=lambda tool_name, context: Resource(
        id=tool_name,
        type="mcp_tool",
        tenant_id=context.tool_tenants[tool_name],
        attributes={"risk": context.tool_risk[tool_name]},
    ),
)
```

## Enforce before the tool body

Call guard.require() as the first operation in each protected handler:

```python
async def search_records(arguments, context):
    guard.require("search_records", context)
    # Only after authorization: access data or perform the tool operation.
    return await records.search(arguments["query"])
```

An unauthorized call raises `MCPAuthorizationError`, which includes the
ContextPermit decision. Translate it to the error format expected by your MCP
server SDK. Do not catch the exception and continue executing the tool.

## Security requirements

- The principal resolver must use verified host identity; never trust identity,
  roles, or tenant claims supplied by the model or tool arguments.
- The resource resolver must load tenant ownership and tool attributes from
  trusted server configuration or an authoritative registry.
- Every protected tool must call the guard before reading sensitive data or
  causing side effects. One missed handler is an authorization bypass.
- Keep tool resource IDs stable and unique within the tenant. The guard checks
  that the resolver returns the requested tool ID and the resource type `mcp_tool`.
- Define narrow policies for `mcp:call` and `mcp_tool`; the engine denies by
  default and enforces tenant isolation independently of policy priority.
- This helper is not a full MCP SDK middleware and does not authenticate the
  MCP client, validate arguments, rate-limit calls, or secure downstream APIs.

## Testing

The repository includes unit tests for allow, default-deny, tenant mismatch,
resolver validation, and tool-resource identity matching in `tests/test_mcp.py`.
