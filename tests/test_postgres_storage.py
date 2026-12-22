"""Real PostgreSQL integration tests; skipped unless a test DSN is configured."""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

import pytest

from contextpermit import Policy, PolicyConflictError, PostgresPolicyStore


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
