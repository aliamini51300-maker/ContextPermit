"""Optional LangChain adapter for authorization-gated retrieval.

Install the integration with `pip install contextpermit[langchain]`.
The core package remains independent of LangChain.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any, TypeVar

from langchain_core.runnables import Runnable, RunnableLambda

from contextpermit.models import Principal
from contextpermit.rag import RAGContextGuard

InputT = TypeVar("InputT")
DocumentT = TypeVar("DocumentT")


def authorize_retriever(
    retriever: Runnable[InputT, Sequence[DocumentT]],
    *,
    guard: RAGContextGuard[DocumentT],
    principal_resolver: Callable[[InputT], Principal],
) -> Runnable[InputT, list[DocumentT]]:
    """Wrap a LangChain retriever so only authorized documents are emitted.

    The resolver must return a Principal built from verified host-application
    identity. The guard's resource resolver must obtain tenant and classification
    metadata from a trusted catalog. Both sync and async invocation are supported.

    The wrapper fails closed: resolver errors, malformed retriever output, and
    authorization/resource-resolution errors propagate; no partial document list
    is returned. Retrieval order is preserved.
    """
    if not callable(getattr(retriever, "invoke", None)):
        raise TypeError("retriever must provide LangChain's invoke() method")
    if not callable(getattr(retriever, "ainvoke", None)):
        raise TypeError("retriever must provide LangChain's ainvoke() method")
    if not callable(principal_resolver):
        raise TypeError("principal_resolver must be callable")

    def validate_documents(value: Any) -> Sequence[DocumentT]:
        if isinstance(value, (str, bytes, bytearray, dict)) or not isinstance(value, Sequence):
            raise TypeError("retriever must return a sequence of documents")
        return value

    def run(input_value: InputT, config: Any = None) -> list[DocumentT]:
        principal = principal_resolver(input_value)
        documents = validate_documents(retriever.invoke(input_value, config=config))
        return list(guard.filter(principal, documents))

    async def arun(input_value: InputT, config: Any = None) -> list[DocumentT]:
        principal = principal_resolver(input_value)
        documents = validate_documents(await retriever.ainvoke(input_value, config=config))
        return list(guard.filter(principal, documents))

    return RunnableLambda(run, afunc=arun)
