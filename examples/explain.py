"""Show why ContextPermit allowed or denied an action."""

import contextpermit


engine = contextpermit.AuthorizationEngine(
    [
        contextpermit.Policy(
            id="employees-read-internal",
            effect="allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document"}),
            required_roles=frozenset({"employee"}),
            resource_attributes={"classification": "internal"},
        ),
        contextpermit.Policy(
            id="deny-document-delete",
            effect="deny",
            actions=frozenset({"document:delete"}),
            resource_types=frozenset({"document"}),
        ),
    ]
)

principal = contextpermit.Principal(
    id="agent-17",
    tenant_id="acme",
    roles=frozenset({"employee"}),
)
resource = contextpermit.Resource(
    id="handbook",
    type="document",
    tenant_id="acme",
    attributes={"classification": "confidential"},
)

explanation = engine.explain(
    principal=principal,
    action=contextpermit.Action("document:read"),
    resource=resource,
)

print(f"Allowed: {explanation.decision.allowed}")
print(f"Decision: {explanation.decision.reason}")
for evaluation in explanation.policy_evaluations:
    status = "MATCH" if evaluation.matched else "NO MATCH"
    print(f"{evaluation.policy_id}: {status}")
    for reason in evaluation.reasons:
        print(f"  - {reason}")

# Never expose the resource to the model unless the decision allows it.
if explanation.decision.allowed:
    print("The caller may now add the resource content to the model context.")
else:
    print("Keep the resource out of prompts, tool outputs, and model-visible logs.")
