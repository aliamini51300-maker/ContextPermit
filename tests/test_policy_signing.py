from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contextpermit import Policy
from contextpermit.policy_signing import (
    PolicySignatureError,
    SignedPolicyBundle,
    sign_policy_bundle,
    verify_policy_bundle,
)


def _keypair() -> tuple[Ed25519PrivateKey, bytes]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private, public


def _policy() -> Policy:
    return Policy(
        "read-documents",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
        resource_attributes={"classification": "internal"},
    )


def test_signed_bundle_round_trip_and_verify() -> None:
    private, public = _keypair()
    issued = datetime(2026, 12, 22, tzinfo=UTC)
    bundle = sign_policy_bundle(
        [_policy()], revision=12, key_id="signing-2026-a", private_key=private, issued_at=issued
    )
    restored = SignedPolicyBundle.from_json(bundle.to_json())
    policies = verify_policy_bundle(
        restored, {"signing-2026-a": public}, minimum_revision=12, now=issued
    )
    assert policies == (_policy(),)


def test_signed_bundle_rejects_modified_payload() -> None:
    private, public = _keypair()
    bundle = sign_policy_bundle([_policy()], revision=1, key_id="key-a", private_key=private)
    changed = Policy(
        "read-documents", "deny", actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
    )
    tampered = replace(bundle, policies=(changed,))
    with pytest.raises(PolicySignatureError, match="signature verification failed"):
        verify_policy_bundle(tampered, {"key-a": public}, now=bundle.issued_at)
    # A bundle signed with another key cannot validate against the original trust root.
    other_private, _ = _keypair()
    forged = sign_policy_bundle(
        [changed], revision=1, key_id="key-a", private_key=other_private,
        issued_at=bundle.issued_at,
    )
    with pytest.raises(PolicySignatureError, match="signature verification failed"):
        verify_policy_bundle(forged, {"key-a": public}, now=bundle.issued_at)
    assert bundle.policies == (_policy(),)


def test_signed_bundle_enforces_rollback_floor_and_key_revocation() -> None:
    private, public = _keypair()
    bundle = sign_policy_bundle([_policy()], revision=5, key_id="old-key", private_key=private)
    with pytest.raises(PolicySignatureError, match="rollback floor"):
        verify_policy_bundle(bundle, {"old-key": public}, minimum_revision=6)
    with pytest.raises(PolicySignatureError, match="not trusted or has been revoked"):
        verify_policy_bundle(bundle, {"new-key": public})


def test_signed_bundle_enforces_maximum_age() -> None:
    private, public = _keypair()
    issued = datetime(2026, 12, 20, tzinfo=UTC)
    bundle = sign_policy_bundle(
        [_policy()], revision=1, key_id="key-a", private_key=private, issued_at=issued
    )
    with pytest.raises(PolicySignatureError, match="has expired"):
        verify_policy_bundle(
            bundle, {"key-a": public}, now=issued + timedelta(days=2),
            max_age=timedelta(days=1),
        )


def test_signed_bundle_rejects_duplicate_policy_ids() -> None:
    private, _ = _keypair()
    with pytest.raises(ValueError, match="unique"):
        sign_policy_bundle(
            [_policy(), _policy()], revision=1, key_id="key-a", private_key=private
        )


def test_signed_bundle_parser_rejects_duplicate_json_keys() -> None:
    private, _ = _keypair()
    bundle = sign_policy_bundle([_policy()], revision=12, key_id="key-a", private_key=private)
    serialized = bundle.to_json().replace('"revision":12', '"revision":12,"revision":12')
    with pytest.raises(PolicySignatureError, match="duplicate object keys"):
        SignedPolicyBundle.from_json(serialized)
