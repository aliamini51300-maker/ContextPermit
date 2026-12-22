import pytest

from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource
from contextpermit.storage import PolicyConflictError, SQLitePolicyStore


def sample_policy() -> Policy:
    return Policy(
        "read-documents",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        required_roles=frozenset({"reader"}),
        principal_attributes={"department": "legal"},
        resource_attributes={"classification": "internal"},
    )


def test_sqlite_store_round_trips_policy_and_revision(tmp_path) -> None:
    database = tmp_path / "policies.db"
    with SQLitePolicyStore(database) as store:
        assert store.snapshot().revision == 0
        revision = store.save(sample_policy())
        assert revision == 1
        snapshot = store.snapshot()
        assert snapshot.revision == 1
        assert snapshot.policies == (sample_policy(),)

    with SQLitePolicyStore(database) as reopened:
        assert reopened.snapshot().revision == 1
        assert reopened.snapshot().policies == (sample_policy(),)


def test_sqlite_store_records_atomic_change_history(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "history.db") as store:
        store.save(sample_policy())
        changed = Policy("read-documents", "deny", priority=3)
        store.save(changed)
        assert store.delete("read-documents") == (True, 3)
        assert store.delete("read-documents") == (False, 3)

        history = store.history()
        assert [item.revision for item in history] == [1, 2, 3]
        assert [item.operation for item in history] == ["upsert", "upsert", "delete"]
        assert history[1].policy == changed
        assert history[2].policy is None


def test_engine_uses_persistent_store_and_refreshes_external_changes(tmp_path) -> None:
    database = tmp_path / "shared.db"
    with SQLitePolicyStore(database) as store_a, SQLitePolicyStore(database) as store_b:
        engine_a = AuthorizationEngine(policy_store=store_a)
        engine_b = AuthorizationEngine(policy_store=store_b)
        principal = Principal(
            "user",
            "tenant-a",
            roles=frozenset({"reader"}),
            attributes={"department": "legal"},
        )
        resource = Resource(
            "doc",
            "document",
            "tenant-a",
            attributes={"classification": "internal"},
        )
        action = Action("document:read")

        engine_a.add_policy(sample_policy())
        assert engine_b.authorize(
            principal=principal, action=action, resource=resource
        ).allowed

        assert engine_a.remove_policy("read-documents")
        decision = engine_b.authorize(
            principal=principal, action=action, resource=resource
        )
        assert not decision.allowed
        assert decision.reason == "no_matching_policy"


def test_store_rejects_non_json_policy_attributes(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "invalid.db") as store:
        policy = Policy(
            "bad",
            "allow",
            principal_attributes={"created": object()},
        )
        with pytest.raises(ValueError, match="JSON-compatible"):
            store.save(policy)


def test_stale_policy_writes_are_rejected(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "conflict.db") as store:
        first_revision = store.save(sample_policy())
        assert first_revision == 1
        store.save(Policy("other", "deny"))
        with pytest.raises(PolicyConflictError, match="expected policy revision 1"):
            store.save(Policy("read-documents", "deny"), expected_revision=1)
        with pytest.raises(PolicyConflictError, match="found 2"):
            store.delete("read-documents", expected_revision=1)
        assert store.snapshot().policies == (Policy("other", "deny"), sample_policy())


def test_history_validates_pagination(tmp_path) -> None:
    with SQLitePolicyStore(tmp_path / "history.db") as store:
        with pytest.raises(ValueError):
            store.history(after_revision=-1)
        with pytest.raises(ValueError):
            store.history(limit=1001)


def test_engine_rejects_ambiguous_initial_policies_with_store(tmp_path) -> None:
    with (
        SQLitePolicyStore(tmp_path / "ambiguous.db") as store,
        pytest.raises(ValueError, match="add initial policies to the store first"),
    ):
        AuthorizationEngine([sample_policy()], policy_store=store)
