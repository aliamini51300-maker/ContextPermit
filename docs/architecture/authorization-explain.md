# Authorization explain traces

ContextPermit exposes `AuthorizationEngine.explain(...)` for a deterministic,
value-minimizing explanation of an authorization decision.

Run the complete example with `python examples/explain.py`.

```python
explanation = engine.explain(
    principal=principal,
    action=Action("document:read"),
    resource=resource,
)

print(explanation.decision.allowed)
for item in explanation.policy_evaluations:
    print(item.policy_id, item.matched, item.reasons)
```

Each policy evaluation reports whether the policy matched and a tuple of
reason codes when it did not. Current reason codes include:

- `policy_disabled`
- `action_mismatch`
- `resource_type_mismatch`
- `missing_roles:<role names>`
- `principal_attribute_mismatch:<attribute key>`
- `resource_attribute_mismatch:<attribute key>`
- `missing_relationship:<relation>`
- `relationship_store_unavailable`
- `relationship_store_error`

The explanation intentionally does not include expected or observed attribute
values. Attribute keys and role names may themselves be sensitive in some
deployments, so callers should still apply access controls before exposing
explanations to end users or external tenants.

Pre-policy rejection reasons (revocation, expiry, and tenant mismatch) are
available through `explanation.decision.reason`; in those cases the policy
trace is empty because policy evaluation was not reached.

Calling `explain` evaluates authorization once and emits exactly one audit
event when an audit sink is configured. It does not grant access or replace
the caller's obligation to enforce the returned decision before exposing
content to a model or tool.
