from __future__ import annotations

import pytest

from contextpermit import Policy, Principal, Resource
from contextpermit.storage import SQLitePolicyStore


def test_principal_attributes_are_recursively_detached_and_immutable() -> None:
    source = {"profile": {"teams": ["ops", "security"]}}
    principal = Principal("user", "tenant", attributes=source)

    source["profile"]["teams"].append("attacker")
    assert principal.attributes["profile"]["teams"] == ("ops", "security")

    with pytest.raises(TypeError):
        principal.attributes["profile"]["new"] = "value"
    with pytest.raises(AttributeError):
        principal.attributes["profile"]["teams"].append("attacker")


def test_resource_attributes_are_recursively_detached_and_immutable() -> None:
    source = {"labels": [{"name": "confidential"}]}
    resource = Resource("doc", "document", "tenant", attributes=source)

    source["labels"][0]["name"] = "public"
    assert resource.attributes["labels"][0]["name"] == "confidential"

    with pytest.raises(TypeError):
        resource.attributes["labels"][0]["name"] = "public"


def test_policy_attributes_remain_json_serializable_after_freezing(tmp_path) -> None:
    policy = Policy(
        "nested",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        resource_attributes={"metadata": {"labels": ["internal", "reviewed"]}},
    )
    with SQLitePolicyStore(tmp_path / "nested.db") as store:
        store.save(policy)
        restored = store.snapshot().policies[0]

    assert restored.resource_attributes["metadata"]["labels"] == (
        "internal",
        "reviewed",
    )


def test_attributes_reject_non_json_values() -> None:
    with pytest.raises(ValueError, match="keys must be strings"):
        Principal("user", "tenant", attributes={1: "invalid"})  # type: ignore[dict-item]

    with pytest.raises(ValueError, match="JSON-compatible"):
        Resource("doc", "document", "tenant", attributes={"value": object()})

    with pytest.raises(ValueError, match="finite"):
        Policy("bad-number", "allow", principal_attributes={"risk": float("nan")})


def test_attribute_fields_must_be_json_objects() -> None:
    with pytest.raises(ValueError, match="JSON object"):
        Principal("user", "tenant", attributes=["not", "an", "object"])  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="JSON object"):
        Resource("doc", "document", "tenant", attributes="not-an-object")  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="JSON object"):
        Policy("invalid", "allow", principal_attributes=[("role", "admin")])  # type: ignore[arg-type]
