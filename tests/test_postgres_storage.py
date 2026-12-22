"""Real PostgreSQL integration tests; skipped unless a test DSN is configured."""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from contextpermit import (
    Action,
    AuditEvent,
    AuthorizationEngine,
    Policy,
    PolicyConflictError,
    PostgresAuditSink,
    PostgresPolicyStore,
    Principal,
    Resource,
)


DSN = os.getenv("CONTEXTPERMIT_TEST_POSTGRES_DSN")
pytestmark = pytest.mark.skipif(not DSN, reason="PostgreSQL test DSN is not configured")


@pytest.fixture
def store():
    assert DSN is not None
    instance = PostgresPolicyStore(DSN, min_size=1, max_size=8)
    with instance._pool.connection() as conn, conn.transaction():
        conn.execute("TRUNCATE contextpermit_policy_history, contextpermit_policies")
        conn.execute(
            "UPDATE contextpermit_metadata SET value = 0 WHERE key = 'revision'"
        )
    try:
        yield instance
    finally:
        instance.close()


def policy(name: str) -> Policy:
    return Policy(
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
    with pytest.raises(PolicyConflictError):
        store.save(policy("stale"), expected_revision=0)
    assert store.delete("read", expected_revision=1) == (True, 2)
    assert store.history()[1].operation == "delete"
    assert store.snapshot().revision == 2


def test_postgres_serializes_concurrent_writers(store) -> None:
    names = [f"policy-{index}" for index in range(12)]
    with ThreadPoolExecutor(max_workers=8) as executor:
        revisions = list(executor.map(lambda name: store.save(policy(name)), names))
    assert sorted(revisions) == list(range(1, len(names) + 1))
    snapshot = store.snapshot()
    assert snapshot.revision == len(names)
    assert {item.id for item in snapshot.policies} == set(names)
    assert len(store.history(limit=100)) == len(names)



@pytest.fixture
def audit_sink():
    assert DSN is not None
    sink = PostgresAuditSink(DSN, min_size=1, max_size=8)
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
    engine = AuthorizationEngine()
    decision = engine.authorize(
        principal=Principal("audit-user", "tenant-a"),
        action=Action("document:read"),
        resource=Resource("doc-1", "document", "tenant-a"),
    )
    event = AuditEvent(decision=decision, recorded_at=decision.evaluated_at)
    audit_sink.record(event)
    records = audit_sink.read_events()
    assert len(records) == 1
    assert records[0].id == 1
    assert records[0].event == event
    assert audit_sink.verify_chain()


def test_postgres_audit_chain_detects_payload_tampering(audit_sink) -> None:
    engine = AuthorizationEngine()
    decision = engine.authorize(
        principal=Principal("audit-user", "tenant-a"),
        action=Action("document:read"),
        resource=Resource("doc-1", "document", "tenant-a"),
    )
    audit_sink.record(AuditEvent(decision=decision, recorded_at=decision.evaluated_at))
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
    engine = AuthorizationEngine()
    decision = engine.authorize(
        principal=Principal("audit-user", "tenant-a"),
        action=Action("document:read"),
        resource=Resource("doc-1", "document", "tenant-a"),
    )
    event = AuditEvent(decision=decision, recorded_at=decision.evaluated_at)
    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(lambda _: audit_sink.record(event), range(20)))
    records = audit_sink.read_events(limit=100)
    assert len(records) == 20
    assert [record.id for record in records] == list(range(1, 21))
    assert audit_sink.verify_chain()
