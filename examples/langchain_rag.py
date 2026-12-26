"""Minimal LangChain retriever wrapper with ContextPermit authorization.

Install the optional integration with: pip install -e '.[langchain]'
"""
# isort: skip_file
from langchain_core.documents import Document
from langchain_core.runnables import RunnableLambda

from contextpermit import AuthorizationEngine, Policy, Principal, RAGContextGuard, Resource
from contextpermit.integrations.langchain import authorize_retriever


DOCUMENTS = [
    Document(page_content="Internal handbook", metadata={"document_id": "handbook"}),
    Document(page_content="Restricted payroll data", metadata={"document_id": "payroll"}),
]
TRUSTED_CATALOG = {
    "handbook": ("tenant-a", "internal"),
    "payroll": ("tenant-a", "restricted"),
}


def resolve_resource(document: Document) -> Resource:
    tenant_id, classification = TRUSTED_CATALOG[document.metadata["document_id"]]
    return Resource(
        id=document.metadata["document_id"],
        type="document",
        tenant_id=tenant_id,
        attributes={"classification": classification},
    )


engine = AuthorizationEngine([
    Policy(
        id="employees-read-internal",
        effect="allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        required_roles=frozenset({"employee"}),
        resource_attributes={"classification": "internal"},
    )
])
guard = RAGContextGuard(engine, resource_resolver=resolve_resource)
retriever = RunnableLambda(lambda _: DOCUMENTS)
secured_retriever = authorize_retriever(
    retriever,
    guard=guard,
    principal_resolver=lambda _: Principal(
        "user-1", "tenant-a", roles=frozenset({"employee"})
    ),
)

for document in secured_retriever.invoke("find company documents"):
    print(document.page_content)
