"""Real PostgreSQL integration tests; skipped unless a test DSN is configured."""
# isort: skip_file
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest

import contextpermit as cp


DSN = os.getenv("CONTEXTPERMIT_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="PostgreSQL test DSN is not configured")


@pytest.fixture
def store():
    assert DSN is not None
    instance = cp.PostgresPolicyStore(DSN, min_size=1, max_size=8)
    with instance._pool.connection() as conn, conn.transaction():
        conn.execute("TRUNCATE contextpermit_policy_history, contextpermit_policies")
        conn.execute(
            "UPDATE contextpermit_metadata SET value = 0 WHERE key = 'revision'"
        )
    try:
        yield instance
    finally:
        instance.close()


def policy(name: str) -> cp.Policy:
    return cp.Policy(
        id=name,
        effect="allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        principal_attributes={"team": "research"},
    )


def test_postgres_round_trip_history_and_revision_conflict(store) -> None:
    assert store.snapshot().revision == 0
    assert store.save(policy("read"), expected_revision=0) == 1
    assert store.snapshot().policies == (policy("read"),)
    assert store.history()[0].policy == policy("read")
    with pytest.raises(cp.PolicyConflictError):
        store.save(policy("stale"), expected_revision=0)
    assert store.delete("read", expected_revision=1) == (True, 2)
    assert store.history()[1].operation == "delete"
    assert store.snapshot().revision == 2


def test_postgres_serializes_concurrent_writers(store) -> None:
    assert DSN is not None
    second_store = cp.PostgresPolicyStore(DSN, min_size=1, max_size=4)
    names = [f"policy-{index}" for index in range(12)]
    stores = [store, second_store]
    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            revisions = list(
                executor.map(
                    lambda item: stores[item[0] % 2].save(policy(item[1])),
                    enumerate(names),
                )
            )
    finally:
        second_store.close()
    assert sorted(revisions) == list(range(1, len(names) + 1))
    snapshot = store.snapshot()
    assert snapshot.revision == len(names)
    assert {item.id for item in snapshot.policies} == set(names)
    assert len(store.history(limit=100)) == len(names)


@pytest.fixture
def audit_sink():
    assert DSN is not None
    sink = cp.PostgresAuditSink(DSN, min_size=1, max_size=8)
    with sink._pool.connection() as conn, conn.transaction():
        conn.execute("TRUNCATE contextpermit_audit_events RESTART IDENTITY")
        conn.execute(
            "UPDATE contextpermit_audit_head SET last_id = 0, last_hash = %s WHERE id = 1",
            (sink._ZERO_HASH,),
        )
    try:
        yield sink
    finally:
        sink.close()


def test_postgres_audit_round_trip_and_hash_chain(audit_sink) -> None:
    engine = cp.AuthorizationEngine()
    decision = engine.authorize(
        principal=cp.Principal("audit-user", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    event = cp.AuditEvent(decision=decision, recorded_at=decision.evaluated_at)
    audit_sink.record(event)
    records = audit_sink.read_events()
    assert len(records) == 1
    assert records[0].id == 1
    assert records[0].event == event
    assert audit_sink.verify_chain()


def test_postgres_audit_chain_detects_payload_tampering(audit_sink) -> None:
    engine = cp.AuthorizationEngine()
    decision = engine.authorize(
        principal=cp.Principal("audit-user", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    audit_sink.record(cp.AuditEvent(decision=decision, recorded_at=decision.evaluated_at))
    assert audit_sink.verify_chain()
    with audit_sink._pool.connection() as conn, conn.transaction():
        conn.execute(
            """
            UPDATE contextpermit_audit_events
            SET payload = jsonb_set(payload, '{reason}', %s::jsonb)
            WHERE id = 1
            """,
            ('"modified"',),
        )
    assert not audit_sink.verify_chain()


def test_postgres_audit_serializes_concurrent_appends(audit_sink) -> None:
    engine = cp.AuthorizationEngine()
    decision = engine.authorize(
        principal=cp.Principal("audit-user", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    event = cp.AuditEvent(decision=decision, recorded_at=decision.evaluated_at)
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: audit_sink.record(event), range(20)))
    records = audit_sink.read_events(limit=100)
    assert len(records) == 20
    assert [record.id for record in records] == list(range(1, 21))
    assert audit_sink.verify_chain()



def test_postgres_audit_checkpoint_survives_appends_and_detects_rewrite(audit_sink) -> None:
    engine = cp.AuthorizationEngine()
    decision = engine.authorize(
        principal=cp.Principal("checkpoint-user", "tenant-a"),
        action=cp.Action("document:read"),
        resource=cp.Resource("doc-1", "document", "tenant-a"),
    )
    event = cp.AuditEvent(decision=decision, recorded_at=decision.evaluated_at)
    audit_sink.record(event)
    trusted_checkpoint = audit_sink.checkpoint()
    assert trusted_checkpoint.last_id == 1
    assert len(trusted_checkpoint.last_hash) == 64

    audit_sink.record(event)
    assert audit_sink.verify_chain()
    assert audit_sink.verify_chain(trusted_checkpoint)
    audit_sink.assert_chain_valid(trusted_checkpoint)

    with audit_sink._pool.connection() as conn, conn.transaction():
        conn.execute(
            """
            UPDATE contextpermit_audit_events
            SET payload = jsonb_set(payload, '{reason}', %s::jsonb)
            WHERE id = 1
            """,
            ('"rewritten"',),
        )
    assert not audit_sink.verify_chain()
    assert not audit_sink.verify_chain(trusted_checkpoint)
    with pytest.raises(cp.AuditIntegrityError, match="verification failed"):
        audit_sink.assert_chain_valid(trusted_checkpoint)


def test_postgres_audit_checkpoint_validation(audit_sink) -> None:
    empty_checkpoint = cp.AuditCheckpoint(
        last_id=0,
        last_hash=audit_sink._ZERO_HASH,
    )
    assert audit_sink.verify_chain(empty_checkpoint)
    audit_sink.assert_chain_valid(empty_checkpoint)
    with pytest.raises(ValueError, match="last_id"):
        cp.AuditCheckpoint(last_id=-1, last_hash=audit_sink._ZERO_HASH)
    with pytest.raises(ValueError, match="SHA-256"):
        cp.AuditCheckpoint(last_id=0, last_hash="not-a-hash")

def test_postgres_policy_round_trips_required_relationships(store) -> None:
    configured = cp.Policy(
        id="relationship-reader",
        effect="allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        required_relations=frozenset({"viewer", "editor"}),
    )
    store.save(configured)
    assert store.snapshot().policies == (configured,)
    assert store.history()[0].policy == configured


@pytest.fixture
def relationship_store():
    assert DSN is not None
    instance = cp.PostgresRelationshipStore(DSN, min_size=1, max_size=8)
    with instance._pool.connection() as conn, conn.transaction():
        conn.execute("TRUNCATE contextpermit_relationships, contextpermit_relationship_mutations RESTART IDENTITY")
    try:
        yield instance
    finally:
        instance.close()


def test_postgres_relationship_store_is_shared_and_expiry_aware(relationship_store) -> None:
    from datetime import UTC, datetime, timedelta

    relationship = cp.RelationshipTuple(
        subject_id="user-1",
        relation="viewer",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
    )
    relationship_store.grant(relationship)
    editor_relationship = cp.RelationshipTuple(
        subject_id="user-1",
        relation="editor",
        object_type="document",
        object_id="doc-1",
        tenant_id="tenant-a",
    )
    relationship_store.grant(editor_relationship)
    second_instance = cp.PostgresRelationshipStore(DSN, min_size=1, max_size=2)
    try:
        now = datetime.now(UTC)
        assert second_instance.has_relationships(
            subject_id="user-1",
            relations=frozenset({"viewer", "editor"}),
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        ) == frozenset({"viewer", "editor"})
        assert second_instance.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        )
        assert second_instance.subjects_for(
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        ) == frozenset({"user-1"})
        group_membership = cp.RelationshipTuple(
            subject_id="user-2",
            relation="member",
            object_type="group",
            object_id="group:engineering",
            tenant_id="tenant-a",
        )
        group_grant = cp.RelationshipTuple(
            subject_id="group:engineering",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
        )
        second_instance.grant(group_membership)
        second_instance.grant(group_grant)
        graph = cp.RelationshipGraphStore(second_instance)
        assert graph.has_relationship(
            subject_id="user-2",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        )
        expiring = cp.RelationshipTuple(
            subject_id="user-2",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            expires_at=now - timedelta(seconds=1),
        )
        second_instance.grant(expiring)
        assert not relationship_store.has_relationship(
            subject_id="user-2",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        )
        assert second_instance.revoke(relationship)
        assert not relationship_store.has_relationship(
            subject_id="user-1",
            relation="viewer",
            object_type="document",
            object_id="doc-1",
            tenant_id="tenant-a",
            now=now,
        )
    finally:
        second_instance.close()

def test_postgres_relationship_snapshot_hides_concurrent_grants_until_next_decision(
    relationship_store,
) -> None:
    from datetime import UTC, datetime

    assert DSN is not None
    writer = cp.PostgresRelationshipStore(DSN, min_size=1, max_size=2)
    now = datetime.now(UTC)
    membership = cp.RelationshipTuple(
        subject_id="snapshot-user",
        relation="member",
        object_type="group",
        object_id="group:snapshot",
        tenant_id="tenant-a",
    )
    try:
        with relationship_store.snapshot() as snapshot:
            assert snapshot.subjects_for(
                relation="member",
                object_type="group",
                object_id="group:snapshot",
                tenant_id="tenant-a",
                now=now,
            ) == frozenset()
            writer.grant(membership)
            # REPEATABLE READ keeps this decision on its original database view.
            assert snapshot.subjects_for(
                relation="member",
                object_type="group",
                object_id="group:snapshot",
                tenant_id="tenant-a",
                now=now,
            ) == frozenset()
        assert relationship_store.subjects_for(
            relation="member",
            object_type="group",
            object_id="group:snapshot",
            tenant_id="tenant-a",
            now=now,
        ) == frozenset({"snapshot-user"})
    finally:
        writer.revoke(membership)
        writer.close()

def test_postgres_relationship_mutations_are_audited_atomically(relationship_store) -> None:
    relationship = cp.RelationshipTuple(
        subject_id="audit-user",
        relation="editor",
        object_type="document",
        object_id="audit-doc",
        tenant_id="tenant-a",
    )
    relationship_store.grant(
        relationship, actor_id="verified-admin", request_id="grant-request"
    )
    assert relationship_store.revoke(
        relationship, actor_id="verified-owner", request_id="revoke-request"
    )
    records = relationship_store.read_mutation_events()
    assert [record.event.operation for record in records] == ["grant", "revoke"]
    assert records[0].event.actor_id == "verified-admin"
    assert records[0].event.request_id == "grant-request"
    assert records[1].event.actor_id == "verified-owner"
    assert records[1].event.request_id == "revoke-request"
    assert [record.id for record in relationship_store.read_mutation_events(after_id=1)] == [2]
