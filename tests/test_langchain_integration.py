from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest
from langchain_core.runnables import RunnableLambda

from contextpermit import AuthorizationEngine, Policy, Principal, Resource
from contextpermit.integrations.langchain import authorize_retriever
from contextpermit.rag import RAGContextGuard


def _guard() -> RAGContextGuard[dict[str, str]]:
    engine = AuthorizationEngine([
        Policy(
            "employee-documents",
            "allow",
            actions=frozenset({"document:read"}),
            resource_types=frozenset({"document_chunk"}),
            required_roles=frozenset({"employee"}),
            resource_attributes={"classification": "internal"},
        )
    ])
    return RAGContextGuard(
        engine,
        resource_resolver=lambda item: Resource(
            id=item["id"],
            type="document_chunk",
            tenant_id=item["tenant_id"],
            attributes={"classification": item["classification"]},
        ),
    )


def _principal(_: Any) -> Principal:
    return Principal("user-1", "tenant-a", roles=frozenset({"employee"}))


def test_sync_runnable_filters_denied_documents_and_preserves_order() -> None:
    docs = [
        {"id": "allowed-1", "tenant_id": "tenant-a", "classification": "internal"},
        {"id": "cross-tenant", "tenant_id": "tenant-b", "classification": "internal"},
        {"id": "restricted", "tenant_id": "tenant-a", "classification": "restricted"},
        {"id": "allowed-2", "tenant_id": "tenant-a", "classification": "internal"},
    ]
    retriever = RunnableLambda(lambda _: docs)
    guarded = authorize_retriever(retriever, guard=_guard(), principal_resolver=_principal)

    result = guarded.invoke("question")

    assert [doc["id"] for doc in result] == ["allowed-1", "allowed-2"]


@pytest.mark.asyncio
async def test_async_runnable_filters_documents() -> None:
    docs = [
        {"id": "allowed", "tenant_id": "tenant-a", "classification": "internal"},
        {"id": "denied", "tenant_id": "tenant-b", "classification": "internal"},
    ]
    retriever = RunnableLambda(lambda _: docs, afunc=lambda _: _return(docs))
    guarded = authorize_retriever(retriever, guard=_guard(), principal_resolver=_principal)

    result = await guarded.ainvoke("question")

    assert [doc["id"] for doc in result] == ["allowed"]


async def _return(value: Sequence[dict[str, str]]) -> Sequence[dict[str, str]]:
    return value


def test_principal_resolution_failure_returns_no_documents() -> None:
    retriever = RunnableLambda(lambda _: [{"id": "secret"}])
    guarded = authorize_retriever(
        retriever,
        guard=_guard(),
        principal_resolver=lambda _: (_ for _ in ()).throw(RuntimeError("identity unavailable")),
    )

    with pytest.raises(RuntimeError, match="identity unavailable"):
        guarded.invoke("question")


def test_malformed_retriever_output_fails_closed() -> None:
    retriever = RunnableLambda(lambda _: "not-a-document-list")
    guarded = authorize_retriever(retriever, guard=_guard(), principal_resolver=_principal)

    with pytest.raises(TypeError, match="sequence of documents"):
        guarded.invoke("question")


def test_retriever_must_support_sync_and_async_invocation() -> None:
    class SyncOnly:
        def invoke(self, value: str, config: Any = None) -> list[str]:
            return [value]

    with pytest.raises(TypeError, match="ainvoke"):
        authorize_retriever(SyncOnly(), guard=_guard(), principal_resolver=_principal)  # type: ignore[arg-type]
