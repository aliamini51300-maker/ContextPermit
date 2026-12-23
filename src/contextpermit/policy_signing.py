"""Ed25519-signed policy bundles with explicit key and rollback controls."""
from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from contextpermit.models import Policy
from contextpermit.storage import _policy_from_json, _policy_to_json

_SCHEMA_VERSION = 1
_SIGNING_CONTEXT = b"contextpermit-policy-bundle-v1\x00"


class PolicySignatureError(ValueError):
    """Raised when a policy bundle is invalid, untrusted, or rolled back."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys rather than silently accepting ambiguity."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicySignatureError("bundle JSON contains duplicate object keys")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class SignedPolicyBundle:
    """A signed, revisioned set of policies suitable for offline distribution."""

    key_id: str
    revision: int
    issued_at: datetime
    policies: tuple[Policy, ...]
    signature: str
    schema_version: int = _SCHEMA_VERSION

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, int):
            raise PolicySignatureError("schema_version must be an integer")
        if self.schema_version != _SCHEMA_VERSION:
            raise PolicySignatureError("unsupported policy bundle schema version")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise PolicySignatureError("key_id must be non-empty")
        if (
            isinstance(self.revision, bool)
            or not isinstance(self.revision, int)
            or self.revision < 0
        ):
            raise PolicySignatureError("revision must be a non-negative integer")
        if not isinstance(self.issued_at, datetime):
            raise PolicySignatureError("issued_at must be a datetime")
        if self.issued_at.tzinfo is None or self.issued_at.utcoffset() is None:
            raise PolicySignatureError("issued_at must be timezone-aware")
        policies = tuple(self.policies)
        if not all(isinstance(policy, Policy) for policy in policies):
            raise PolicySignatureError("policies must contain Policy objects")
        if len({policy.id for policy in policies}) != len(policies):
            raise PolicySignatureError("policy IDs must be unique within a bundle")
        object.__setattr__(self, "policies", policies)
        if not isinstance(self.signature, str):
            raise PolicySignatureError("signature must be a base64 string")
        try:
            raw_signature = base64.b64decode(self.signature, validate=True)
        except (ValueError, TypeError) as exc:
            raise PolicySignatureError("signature must be valid base64") from exc
        if len(raw_signature) != 64:
            raise PolicySignatureError("Ed25519 signature must be 64 bytes")

    def to_json(self) -> str:
        """Serialize the signed bundle as canonical JSON."""
        payload = self._unsigned_payload()
        payload["signature"] = self.signature
        return json.dumps(
            payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        )

    def _unsigned_payload(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "revision": self.revision,
            "issued_at": self.issued_at.isoformat(),
            "policies": [json.loads(_policy_to_json(policy)) for policy in self.policies],
        }

    @classmethod
    def from_json(cls, serialized: str) -> SignedPolicyBundle:
        """Parse a bundle and reject unknown envelope fields."""
        try:
            value = json.loads(serialized, object_pairs_hook=_unique_object)
        except (TypeError, json.JSONDecodeError) as exc:
            raise PolicySignatureError("bundle must be valid JSON") from exc
        expected = {"schema_version", "key_id", "revision", "issued_at", "policies", "signature"}
        if not isinstance(value, dict) or set(value) != expected:
            raise PolicySignatureError("bundle fields do not match the supported schema")
        if not isinstance(value["policies"], list):
            raise PolicySignatureError("policies must be a list")
        try:
            policies = tuple(
                _policy_from_json(json.dumps(item, ensure_ascii=False, allow_nan=False))
                for item in value["policies"]
            )
            issued_at = datetime.fromisoformat(value["issued_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PolicySignatureError("bundle contains an invalid policy or timestamp") from exc
        return cls(
            key_id=value["key_id"],
            revision=value["revision"],
            issued_at=issued_at,
            policies=policies,
            signature=value["signature"],
            schema_version=value["schema_version"],
        )


def sign_policy_bundle(
    policies: tuple[Policy, ...] | list[Policy],
    *,
    revision: int,
    key_id: str,
    private_key: Any,
    issued_at: datetime | None = None,
) -> SignedPolicyBundle:
    """Sign policies with an Ed25519 private key; keep that key outside the app."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:
        raise ImportError("policy signing requires contextpermit[signing]") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    timestamp = issued_at or datetime.now(UTC)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("issued_at must be timezone-aware")
    ordered = tuple(sorted(policies, key=lambda policy: policy.id))
    if len({policy.id for policy in ordered}) != len(ordered):
        raise ValueError("policy IDs must be unique within a bundle")
    unsigned = {
        "schema_version": _SCHEMA_VERSION,
        "key_id": key_id,
        "revision": revision,
        "issued_at": timestamp.isoformat(),
        "policies": [json.loads(_policy_to_json(policy)) for policy in ordered],
    }
    canonical = json.dumps(
        unsigned, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    signature = private_key.sign(_SIGNING_CONTEXT + canonical)
    return SignedPolicyBundle(
        key_id=key_id,
        revision=revision,
        issued_at=timestamp,
        policies=ordered,
        signature=base64.b64encode(signature).decode("ascii"),
    )


def verify_policy_bundle(
    bundle: SignedPolicyBundle,
    trusted_public_keys: Mapping[str, bytes | Any],
    *,
    minimum_revision: int = 0,
    now: datetime | None = None,
    max_age: timedelta | None = None,
    clock_skew: timedelta = timedelta(seconds=30),
) -> tuple[Policy, ...]:
    """Verify signature, trusted key ID, age, and caller-maintained rollback floor.

    The caller must persist minimum_revision in a trust domain that an attacker
    cannot roll back. Removing a key ID from trusted_public_keys revokes that key;
    keeping old and new IDs during a controlled overlap enables key rotation.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ImportError("policy verification requires contextpermit[signing]") from exc
    if (
        isinstance(minimum_revision, bool)
        or not isinstance(minimum_revision, int)
        or minimum_revision < 0
    ):
        raise ValueError("minimum_revision must be a non-negative integer")
    if clock_skew < timedelta(0):
        raise ValueError("clock_skew must be non-negative")
    if max_age is not None and max_age <= timedelta(0):
        raise ValueError("max_age must be positive")
    if bundle.revision < minimum_revision:
        raise PolicySignatureError("policy bundle revision is below the trusted rollback floor")
    key = trusted_public_keys.get(bundle.key_id)
    if key is None:
        raise PolicySignatureError("policy bundle signing key is not trusted or has been revoked")
    if isinstance(key, bytes):
        try:
            key = Ed25519PublicKey.from_public_bytes(key)
        except ValueError as exc:
            raise PolicySignatureError("trusted Ed25519 public key must be 32 bytes") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("trusted keys must be Ed25519 public keys or raw 32-byte values")
    current = now or datetime.now(UTC)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    age = current - bundle.issued_at
    if age < -clock_skew:
        raise PolicySignatureError("policy bundle issued_at is too far in the future")
    if max_age is not None and age > max_age:
        raise PolicySignatureError("policy bundle has expired")
    unsigned = bundle._unsigned_payload()
    canonical = json.dumps(
        unsigned, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    try:
        key.verify(base64.b64decode(bundle.signature, validate=True), _SIGNING_CONTEXT + canonical)
    except (InvalidSignature, ValueError) as exc:
        raise PolicySignatureError("policy bundle signature verification failed") from exc
    return bundle.policies
