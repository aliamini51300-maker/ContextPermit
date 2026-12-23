from datetime import UTC, datetime

import pytest

from contextpermit import Action, AuthorizationEngine, Policy, Principal, Resource
from contextpermit.audit import AuditEvent, SQLiteAuditSink


def test_sqlite_audit_sink_persists_decisions(tmp_path) -> None:
    database = tmp_path / "audit.db"
    with SQLiteAuditSink(database) as sink:
        engine = AuthorizationEngine(
            [Policy("read", "allow", actions=frozenset({"document:read"}))],
            audit_sink=sink,
        )
        principal = Principal("user", "tenant-a")
        resource = Resource("doc", "document", "tenant-a")
        allowed = engine.authorize(
            principal=principal,
            action=Action("document:read"),
            resource=resource,
        )
        denied = engine.authorize(
            principal=principal,
            action=Action("document:delete"),
            resource=resource,
        )
        assert allowed.allowed
        assert not denied.allowed
        first_page = sink.read_events(limit=1)
        assert len(first_page) == 1
        assert first_page[0].event.decision == allowed

    with SQLiteAuditSink(database) as reopened:
        records = reopened.read_events()
        assert [record.id for record in records] == [1, 2]
        assert [record.event.decision.allowed for record in records] == [True, False]
        assert records[0].event.decision.matched_policy_ids == ("read",)
        assert reopened.read_events(after_id=1)[0].event.decision == denied


def test_sqlite_audit_sink_rejects_invalid_pagination(tmp_path) -> None:
    with SQLiteAuditSink(tmp_path / "audit.db") as sink:
        with pytest.raises(ValueError):
            sink.read_events(after_id=-1)
        with pytest.raises(ValueError):
            sink.read_events(limit=1001)


def test_sqlite_audit_sink_records_supplied_timestamps(tmp_path) -> None:
    database = tmp_path / "timestamps.db"
    event = AuditEvent(
        decision=AuthorizationEngine().authorize(
            principal=Principal("user", "tenant"),
            action=Action("document:read"),
            resource=Resource("doc", "document", "tenant"),
            now=datetime(2026, 12, 22, tzinfo=UTC),
        ),
        recorded_at=datetime(2026, 12, 22, 0, 1, tzinfo=UTC),
    )
    with SQLiteAuditSink(database) as sink:
        sink.record(event)
        assert sink.read_events()[0].event == event


def test_audit_event_rejects_naive_timestamps() -> None:
    with pytest.raises(ValueError, match="recorded_at must be timezone-aware"):
        AuditEvent(
            decision=AuthorizationEngine().authorize(
                principal=Principal("user", "tenant"),
                action=Action("document:read"),
                resource=Resource("doc", "document", "tenant"),
            ),
            recorded_at=datetime(2026, 12, 22),
        )


def test_postgres_audit_payload_decoder_rejects_malformed_values() -> None:
    from contextpermit.audit import PostgresAuditSink

    payload = {
        "allowed": False,
        "reason": "no_matching_policy",
        "principal_id": "user",
        "resource_id": "doc",
        "action": "document:read",
        "matched_policy_ids": [],
        "evaluated_at": "2026-12-22T00:00:00+00:00",
        "recorded_at": "2026-12-22T00:00:01+00:00",
    }
    event = PostgresAuditSink._event_from_payload(payload)
    assert event.decision.allowed is False
    assert event.decision.reason == "no_matching_policy"

    malformed = [
        {**payload, "allowed": "false"},
        {**payload, "principal_id": None},
        {**payload, "matched_policy_ids": ["policy-1", 7]},
        {**payload, "unexpected": "field"},
        {key: value for key, value in payload.items() if key != "reason"},
        {**payload, "evaluated_at": "not-a-timestamp"},
    ]
    for item in malformed:
        with pytest.raises((TypeError, ValueError)):
            PostgresAuditSink._event_from_payload(item)
