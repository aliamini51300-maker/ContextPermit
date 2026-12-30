import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest

import contextpermit as cp


def _policy(*, relations: frozenset[str] = frozenset()) -> cp.Policy:
    return cp.Policy(
        "document-reader",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        required_relations=relations,
    )


def _tuple(
    *,
    relation: str = "viewer",
    tenant_id: str = "tenant-a",
    expires_at: datetime | None = None,
) -> cp.RelationshipTuple:
    return cp.RelationshipTuple(
        subject_id="user-1",
        relation=relation,
        object_type="document",
        object_id="doc-1",
        tenant_id=tenant_id,
        expires_at=expires_at,
    )


def test_required_relationship_is_fail_closed_without_store() -> None:
    engine = cp.AuthorizationEngine([_policy(relations=frozenset({"viewer"}))])
    decision = engine.authorize(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not decision.allowed
    assert decision.reason == "no_matching_policy"


def test_relationship_grant_allows_and_revoke_denies() -> None:
    store = cp.InMemoryRelationshipStore()
    relationship = _tuple()
    store.grant(relationship)
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=store,
    )
    arguments = {
        "principal": cp.Principal("user-1", "tenant-a"),
        "action": cp.Action("document:read"),
        "resource": cp.Resource("doc-1", "document", "tenant-a"),
    }
    assert engine.authorize(**arguments).allowed
    assert store.revoke(relationship)
    denied = engine.explain(**arguments)
    assert not denied.decision.allowed
    assert denied.policy_evaluations[0].reasons == ("missing_relationship:viewer",)


def test_relationship_is_tenant_scoped() -> None:
    store = cp.InMemoryRelationshipStore((_tuple(tenant_id="tenant-b"),))
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=store,
    )
    decision = engine.authorize(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not decision.allowed


def test_expired_relationship_does_not_grant_access() -> None:
    now = datetime(2026, 12, 23, tzinfo=UTC)
    store = cp.InMemoryRelationshipStore(
        (_tuple(expires_at=now - timedelta(seconds=1)),)
    )
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=store,
    )
    decision = engine.authorize(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
        now=now,
    )
    assert not decision.allowed


def test_all_required_relationships_grant_when_present() -> None:
    store = cp.InMemoryRelationshipStore(
        (_tuple(relation="viewer"), _tuple(relation="editor"))
    )
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer", "editor"}))],
        relationship_store=store,
    )
    decision = engine.authorize(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert decision.allowed


def test_all_required_relationships_must_exist() -> None:
    store = cp.InMemoryRelationshipStore((_tuple(relation="viewer"),))
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer", "editor"}))],
        relationship_store=store,
    )
    explanation = engine.explain(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not explanation.decision.allowed
    assert explanation.policy_evaluations[0].reasons == ("missing_relationship:editor",)


def test_disabled_policy_does_not_query_relationship_store() -> None:
    class BrokenStore:
        def has_relationships(self, **kwargs: object) -> frozenset[str]:
            raise AssertionError("disabled policy must not query relationship store")

        def has_relationship(self, **kwargs: object) -> bool:
            raise AssertionError("disabled policy must not query relationship store")

    policy = cp.Policy(
        "disabled",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        required_relations=frozenset({"viewer"}),
        enabled=False,
    )
    explanation = cp.AuthorizationEngine(
        [policy],
        relationship_store=BrokenStore(),
    ).explain(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not explanation.decision.allowed
    assert explanation.policy_evaluations[0].reasons == ("policy_disabled",)


def test_relationship_store_failure_is_fail_closed_for_dependent_policy() -> None:
    class BrokenStore:
        def has_relationships(self, **kwargs: object) -> frozenset[str]:
            raise RuntimeError("backend unavailable")

        def has_relationship(self, **kwargs: object) -> bool:
            raise RuntimeError("backend unavailable")

    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=BrokenStore(),
    )
    explanation = engine.explain(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not explanation.decision.allowed
    assert explanation.policy_evaluations[0].reasons == ("relationship_store_error",)


def test_policy_relationship_requirements_round_trip_in_sqlite(tmp_path) -> None:
    policy = _policy(relations=frozenset({"viewer", "editor"}))
    with cp.SQLitePolicyStore(tmp_path / "relations.db") as store:
        store.save(policy)
        assert store.snapshot().policies == (policy,)


def test_signed_policy_bundle_preserves_relationship_requirements() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private = Ed25519PrivateKey.generate()
    policy = _policy(relations=frozenset({"viewer"}))
    bundle = cp.sign_policy_bundle(
        [policy],
        revision=1,
        key_id="test-key",
        private_key=private,
    )
    restored = cp.SignedPolicyBundle.from_json(bundle.to_json())
    assert restored.policies == (policy,)



def test_legacy_policy_json_without_relationship_field_remains_readable() -> None:
    from contextpermit.storage import _policy_from_json

    legacy = (
        '{"id":"legacy","effect":"allow","actions":[],"resource_types":[],'
        '"required_roles":[],"principal_attributes":{},"resource_attributes":{},'
        '"priority":0,"enabled":true}'
    )
    assert _policy_from_json(legacy) == cp.Policy("legacy", "allow")



def test_sqlite_relationship_store_is_durable_and_revocable(tmp_path) -> None:
    database = tmp_path / "relationship-store.db"
    relationship = _tuple()
    with cp.SQLiteRelationshipStore(database) as store:
        store.grant(relationship)
        assert store.has_relationships(
            subject_id="user-1",
            relations=frozenset({"viewer", "editor"}),
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 23, tzinfo=UTC),
        ) == frozenset({"viewer"})
        assert store.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 23, tzinfo=UTC),
        )
    with cp.SQLiteRelationshipStore(database) as reopened:
        assert reopened.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 23, tzinfo=UTC),
        )
        assert reopened.revoke(relationship)
        assert not reopened.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 23, tzinfo=UTC),
        )


def test_sqlite_relationship_store_respects_expiry(tmp_path) -> None:
    now = datetime(2026, 12, 23, tzinfo=UTC)
    relationship = _tuple(expires_at=now - timedelta(seconds=1))
    with cp.SQLiteRelationshipStore(tmp_path / "expired.db") as store:
        store.grant(relationship)
        assert not store.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        )


def test_relationship_store_cannot_return_unrequested_relations() -> None:
    class InvalidStore:
        def has_relationships(self, **kwargs: object) -> frozenset[str]:
            return frozenset({"viewer", "admin"})

        def has_relationship(self, **kwargs: object) -> bool:
            return False

    explanation = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=InvalidStore(),
    ).explain(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not explanation.decision.allowed
    assert explanation.policy_evaluations[0].reasons == ("relationship_store_error",)


def test_policy_rejects_more_than_one_hundred_required_relations() -> None:
    with pytest.raises(ValueError, match="more than 100"):
        cp.Policy(
            "too-many-relations",
            "allow",
            required_relations=frozenset(f"relation-{index}" for index in range(101)),
        )


def _graph_tuple(
    subject_id: str,
    relation: str,
    object_type: str,
    object_id: str,
    *,
    tenant_id: str = "tenant-a",
    expires_at: datetime | None = None,
) -> cp.RelationshipTuple:
    return cp.RelationshipTuple(
        subject_id=subject_id,
        relation=relation,
        object_type=object_type,
        object_id=object_id,
        tenant_id=tenant_id,
        expires_at=expires_at,
    )


def test_relationship_graph_allows_member_of_group() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("user-1", "member", "group", "group:editors"),
            _graph_tuple("group:editors", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend)
    engine = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))], relationship_store=graph
    )
    decision = engine.authorize(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert decision.allowed


def test_relationship_graph_supports_nested_groups() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("user-1", "member", "group", "group:team"),
            _graph_tuple("group:team", "member", "group", "group:department"),
            _graph_tuple("group:department", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend, max_depth=3)
    assert graph.has_relationship(
        subject_id="user-1",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=datetime(2026, 12, 26, tzinfo=UTC),
    )


def test_relationship_graph_stops_cycles_and_respects_depth_limit() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("group:group-b", "member", "group", "group:group-a"),
            _graph_tuple("group:group-a", "member", "group", "group:group-b"),
            _graph_tuple("group:group-a", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend, max_depth=4)
    assert not graph.has_relationship(
        subject_id="user-1",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=datetime(2026, 12, 26, tzinfo=UTC),
    )
    shallow = cp.RelationshipGraphStore(backend, max_depth=0)
    assert not shallow.has_relationship(
        subject_id="user-1",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=datetime(2026, 12, 26, tzinfo=UTC),
    )


def test_relationship_graph_enforces_tenant_and_expiry() -> None:
    now = datetime(2026, 12, 26, tzinfo=UTC)
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("user-1", "member", "group", "group:editors", tenant_id="tenant-b"),
            _graph_tuple("group:editors", "viewer", "document", "doc-1", tenant_id="tenant-a"),
            _graph_tuple(
                "user-2",
                "member",
                "group",
                "group:expired-group",
                expires_at=now - timedelta(seconds=1),
            ),
            _graph_tuple("group:expired-group", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend)
    assert not graph.has_relationship(
        subject_id="user-1",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=now,
    )
    assert not graph.has_relationship(
        subject_id="user-2",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=now,
    )


def test_relationship_graph_enforces_node_budget() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("group:group-a", "viewer", "document", "doc-1"),
            _graph_tuple("group:group-b", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend, max_nodes=1)
    with pytest.raises(RuntimeError, match="node budget"):
        graph.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 26, tzinfo=UTC),
        )


def test_sqlite_relationship_graph_backend_supports_reverse_lookup(tmp_path) -> None:
    with cp.SQLiteRelationshipStore(tmp_path / "graph.db") as backend:
        backend.grant(_graph_tuple("user-1", "member", "group", "group:editors"))
        backend.grant(_graph_tuple("group:editors", "viewer", "document", "doc-1"))
        graph = cp.RelationshipGraphStore(backend)
        assert graph.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 26, tzinfo=UTC),
        )


def test_relationship_graph_reserves_group_subject_namespace() -> None:
    backend = cp.InMemoryRelationshipStore(
        (_graph_tuple("group:user-1", "viewer", "document", "doc-1"),)
    )
    graph = cp.RelationshipGraphStore(backend)
    with pytest.raises(ValueError, match="reserved group subject prefix"):
        graph.has_relationship(
            subject_id="group:user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 26, tzinfo=UTC),
        )


def test_relationship_graph_enforces_query_budget() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("user-1", "member", "group", "group:team"),
            _graph_tuple("group:team", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend, max_depth=4, max_queries=1)
    with pytest.raises(RuntimeError, match="query budget"):
        graph.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 26, tzinfo=UTC),
        )


def test_relationship_graph_budget_exhaustion_fails_closed_in_engine() -> None:
    backend = cp.InMemoryRelationshipStore(
        (
            _graph_tuple("user-1", "member", "group", "group:team"),
            _graph_tuple("group:team", "viewer", "document", "doc-1"),
        )
    )
    graph = cp.RelationshipGraphStore(backend, max_depth=4, max_queries=1)
    explanation = cp.AuthorizationEngine(
        [_policy(relations=frozenset({"viewer"}))],
        relationship_store=graph,
    ).explain(
        principal=cp.Principal("user-1", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    assert not explanation.decision.allowed
    assert explanation.policy_evaluations[0].reasons == ("relationship_store_error",)


def test_relationship_graph_query_budget_is_shared_across_requested_relations() -> None:
    backend = cp.InMemoryRelationshipStore()
    graph = cp.RelationshipGraphStore(backend, max_queries=1)
    with pytest.raises(RuntimeError, match="query budget"):
        graph.has_relationships(
            subject_id="user-1",
            relations=frozenset({"viewer", "editor"}),
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 26, tzinfo=UTC),
        )

def test_sqlite_graph_reads_share_one_snapshot_during_concurrent_grant(tmp_path) -> None:
    database = tmp_path / "graph-snapshot.db"
    with sqlite3.connect(database) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
    group_grant = _graph_tuple("group:editors", "viewer", "document", "doc-1")
    membership = _graph_tuple("user-1", "member", "group", "group:editors")

    with cp.SQLiteRelationshipStore(database) as reader, cp.SQLiteRelationshipStore(
        database
    ) as writer:
        reader.grant(group_grant)
        with reader.snapshot() as snapshot:
            assert snapshot.subjects_for(
                relation="viewer",
                object_type="document",
                object_id="doc-1",
                tenant_id="tenant-a",
                now=datetime(2026, 12, 30, tzinfo=UTC),
            ) == frozenset({"group:editors"})
            writer.grant(membership)
            # A grant committed by another connection after the first read is
            # invisible until this authorization snapshot is closed.
            assert snapshot.subjects_for(
                relation="member",
                object_type="group",
                object_id="group:editors",
                tenant_id="tenant-a",
                now=datetime(2026, 12, 30, tzinfo=UTC),
            ) == frozenset()
        assert reader.subjects_for(
            relation="member",
            object_type="group",
            object_id="group:editors",
            tenant_id="tenant-a",
            now=datetime(2026, 12, 30, tzinfo=UTC),
        ) == frozenset({"user-1"})


def test_graph_uses_one_snapshot_for_all_requested_relations() -> None:
    class TrackingStore(cp.InMemoryRelationshipStore):
        snapshot_count = 0

        @contextmanager
        def snapshot(self):
            self.snapshot_count += 1
            with super().snapshot() as view:
                yield view

    backend = TrackingStore()
    graph = cp.RelationshipGraphStore(backend)
    assert graph.has_relationships(
        subject_id="user-1",
        relations=frozenset({"viewer", "editor"}),
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
        now=datetime(2026, 12, 30, tzinfo=UTC),
    ) == frozenset()
    assert backend.snapshot_count == 1

def test_in_memory_relationship_mutations_are_audited_with_actor_and_request() -> None:
    store = cp.InMemoryRelationshipStore()
    relationship = _tuple()
    store.grant(relationship, actor_id="admin-1", request_id="req-grant")
    assert store.revoke(relationship, actor_id="admin-2", request_id="req-revoke")
    assert not store.revoke(relationship, actor_id="admin-2")
    records = store.read_mutation_events()
    assert [record.event.operation for record in records] == ["grant", "revoke"]
    assert records[0].event.actor_id == "admin-1"
    assert records[0].event.request_id == "req-grant"
    assert records[1].event.actor_id == "admin-2"
    assert records[1].event.request_id == "req-revoke"


def test_sqlite_relationship_mutations_are_atomic_and_persistent(tmp_path) -> None:
    database = tmp_path / "relationship-audit.db"
    relationship = _tuple()
    with cp.SQLiteRelationshipStore(database) as store:
        store.grant(relationship, actor_id="admin-1", request_id="grant-1")
        assert store.revoke(relationship, actor_id="admin-2", request_id="revoke-1")
        assert not store.revoke(relationship)
        events = store.read_mutation_events()
        assert [record.event.operation for record in events] == ["grant", "revoke"]
        assert events[0].event.actor_id == "admin-1"
        assert events[0].event.request_id == "grant-1"
        assert events[1].event.actor_id == "admin-2"
        assert events[1].event.request_id == "revoke-1"
        assert [record.id for record in store.read_mutation_events(after_id=1)] == [2]

    with cp.SQLiteRelationshipStore(database) as reopened:
        assert [record.event.operation for record in reopened.read_mutation_events()] == [
            "grant", "revoke"
        ]


def test_sqlite_relationship_grant_rolls_back_if_audit_insert_fails(tmp_path) -> None:
    database = tmp_path / "relationship-audit-rollback.db"
    relationship = _tuple()
    with cp.SQLiteRelationshipStore(database) as store:
        store._connection.execute(
            """
            CREATE TRIGGER reject_relationship_audit
            BEFORE INSERT ON contextpermit_relationship_mutations
            BEGIN
                SELECT RAISE(ABORT, 'audit unavailable');
            END
            """
        )
        with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
            store.grant(relationship, actor_id="admin-1")
        assert not store.has_relationship(
            subject_id="user-1", relation="viewer", object_type="document",
            object_id="doc-1", tenant_id="tenant-a",
            now=datetime(2026, 12, 30, tzinfo=UTC),
        )

def test_sqlite_relationship_revoke_rolls_back_if_audit_insert_fails(tmp_path) -> None:
    database = tmp_path / "relationship-revoke-rollback.db"
    relationship = _tuple()
    with cp.SQLiteRelationshipStore(database) as store:
        store.grant(relationship)
        store._connection.execute(
            """
            CREATE TRIGGER reject_relationship_revoke_audit
            BEFORE INSERT ON contextpermit_relationship_mutations
            WHEN NEW.operation = 'revoke'
            BEGIN
                SELECT RAISE(ABORT, 'audit unavailable');
            END
            """
        )
        with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
            store.revoke(relationship, actor_id="admin-1")
        assert store.has_relationship(
            subject_id="user-1", relation="viewer", object_type="document",
            object_id="doc-1", tenant_id="tenant-a",
            now=datetime(2026, 12, 30, tzinfo=UTC),
        )
        assert [record.event.operation for record in store.read_mutation_events()] == ["grant"]


def test_relationship_graph_wrapper_exposes_mutation_audit_history() -> None:
    backend = cp.InMemoryRelationshipStore()
    graph = cp.RelationshipGraphStore(backend)
    relationship = _tuple()
    graph.grant(relationship, actor_id="trusted-admin", request_id="graph-grant")
    records = graph.read_mutation_events()
    assert len(records) == 1
    assert records[0].event.actor_id == "trusted-admin"
    assert records[0].event.request_id == "graph-grant"

def test_invalid_mutation_actor_metadata_cannot_change_in_memory_relationships() -> None:
    store = cp.InMemoryRelationshipStore()
    relationship = _tuple()
    with pytest.raises(ValueError, match="actor_id"):
        store.grant(relationship, actor_id=" ")
    assert not store.has_relationship(
        subject_id="user-1", relation="viewer", object_type="document",
        object_id="doc-1", tenant_id="tenant-a",
        now=datetime(2026, 12, 30, tzinfo=UTC),
    )
    assert store.read_mutation_events() == ()
