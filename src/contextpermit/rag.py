"""Fail-closed authorization for documents entering model context.

The host application remains responsible for trusted identity and resource
metadata resolution. This module ensures every candidate is authorized before
it is returned to the caller for prompt/context assembly.
"""
from collections.abc import Callable, Iterable  # noqa: I001
from typing import Generic, TypeVar

from contextpermit.engine import AuthorizationEngine
from contextpermit.models import Action, Decision, Principal, Resource


T = TypeVar("T")
ResourceResolver = Callable[[T], Resource]


class RAGAuthorizationError(PermissionError):
    """Raised when a document is not authorized for model context."""

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"RAG context denied: {decision.reason}")


class RAGContextGuard(Generic[T]):
    """Authorize retrieved items before exposing them to prompt construction.

    resource_resolver must derive tenant ownership and resource attributes from
    trusted application metadata—not from model output or untrusted retrieval
    text. Resolver failures abort the operation rather than silently returning
    a partially trusted result.
    """

    def __init__(
        self,
        engine: AuthorizationEngine,
        *,
        resource_resolver: ResourceResolver[T],
        action: str = "document:read",
    ) -> None:
        self._engine = engine
        self._resource_resolver = resource_resolver
        self._action = Action(action)

    def authorize(self, principal: Principal, item: T) -> Decision:
        """Evaluate one retrieved item using trusted resource metadata."""
        if not isinstance(principal, Principal):
            raise TypeError("principal must be a verified Principal")
        resource = self._resource_resolver(item)
        if not isinstance(resource, Resource):
            raise TypeError("resource_resolver must return a Resource")
        return self._engine.authorize(
            principal=principal,
            action=self._action,
            resource=resource,
        )

    def require(self, principal: Principal, item: T) -> Decision:
        """Return an allowed decision or raise before the item is used."""
        decision = self.authorize(principal, item)
        if not decision.allowed:
            raise RAGAuthorizationError(decision)
        return decision

    def filter(self, principal: Principal, items: Iterable[T]) -> tuple[T, ...]:
        """Return only authorized items, preserving retrieval order.

        Every candidate is evaluated independently. Denied items are never
        included in the returned tuple; authorization decisions are sent to
        the engine's configured audit sink. Resource-resolution errors abort
        the call, so callers cannot mistake incomplete filtering for success.
        """
        if not isinstance(principal, Principal):
            raise TypeError("principal must be a verified Principal")
        permitted: list[T] = []
        for item in items:
            if self.authorize(principal, item).allowed:
                permitted.append(item)
        return tuple(permitted)
