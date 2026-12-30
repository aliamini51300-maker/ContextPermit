"""ContextPermit authorization engine."""
from contextpermit.audit import (
    AuditCheckpoint,
    AuditEvent,
    AuditIntegrityError,
    AuditRecord,
    AuditSink,
    InMemoryAuditSink,
    PostgresAuditSink,
    SQLiteAuditSink,
)
from contextpermit.engine import AuthorizationEngine
from contextpermit.mcp import MCPAuthorizationError, MCPToolGuard
from contextpermit.models import (
    Action,
    AuthorizationExplanation,
    Decision,
    Effect,
    Policy,
    PolicyEvaluation,
    Principal,
    RelationshipTuple,
    Resource,
)
from contextpermit.policy_signing import (
    PolicySignatureError,
    SignedPolicyBundle,
    sign_policy_bundle,
    verify_policy_bundle,
)
from contextpermit.postgres import PostgresPolicyStore
from contextpermit.rag import RAGAuthorizationError, RAGContextGuard
from contextpermit.relationship_audit import (
    RelationshipMutationEvent,
    RelationshipMutationRecord,
)
from contextpermit.relationship_storage import (
    PostgresRelationshipStore,
    SQLiteRelationshipStore,
)
from contextpermit.relationships import (
    InMemoryRelationshipStore,
    RelationshipGraphBackend,
    RelationshipGraphStore,
    RelationshipStore,
)
from contextpermit.storage import (
    PolicyChange,
    PolicyConflictError,
    PolicySnapshot,
    PolicyStore,
    SQLitePolicyStore,
)

__all__ = [
    "Action",
    "AuditCheckpoint",
    "AuditEvent",
    "AuditIntegrityError",
    "AuditRecord",
    "AuditSink",
    "AuthorizationEngine",
    "AuthorizationExplanation",
    "Decision",
    "Effect",
    "InMemoryAuditSink",
    "InMemoryRelationshipStore",
    "MCPAuthorizationError",
    "MCPToolGuard",
    "Policy",
    "PolicyEvaluation",
    "PolicyChange",
    "PolicyConflictError",
    "PolicySnapshot",
    "PolicySignatureError",
    "PolicyStore",
    "PostgresAuditSink",
    "PostgresPolicyStore",
    "PostgresRelationshipStore",
    "Principal",
    "RAGAuthorizationError",
    "RAGContextGuard",
    "Resource",
    "RelationshipGraphBackend",
    "RelationshipGraphStore",
    "RelationshipMutationEvent",
    "RelationshipMutationRecord",
    "RelationshipStore",
    "RelationshipTuple",
    "SQLiteAuditSink",
    "SQLitePolicyStore",
    "SQLiteRelationshipStore",
    "SignedPolicyBundle",
    "sign_policy_bundle",
    "verify_policy_bundle",
]
__version__ = "0.1.0"
