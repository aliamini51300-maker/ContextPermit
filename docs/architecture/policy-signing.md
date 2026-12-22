# Signed policy bundles

ContextPermit can sign and verify offline policy bundles with Ed25519. This
protects policy bundles against unauthorized modification while they are being
distributed between a trusted policy-authoring system and runtime services.

Install the optional signing dependency:

```bash
python -m pip install "contextpermit[signing]"
```

## Sign a bundle

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from contextpermit import Policy, sign_policy_bundle

# Load this key from a KMS/HSM or protected secret store; never commit it.
private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
bundle = sign_policy_bundle(
    [Policy(
        "read-documents",
        "allow",
        actions=frozenset({"document:read"}),
        resource_types=frozenset({"document"}),
    )],
    revision=42,
    key_id="policy-signing-2026-02",
    private_key=private_key,
)
serialized = bundle.to_json()
```

## Verify before applying

```python
from contextpermit import SignedPolicyBundle, verify_policy_bundle

bundle = SignedPolicyBundle.from_json(serialized)
policies = verify_policy_bundle(
    bundle,
    trusted_public_keys={"policy-signing-2026-02": public_key_bytes},
    minimum_revision=42,
)
# Only after verification should the host application apply the policies.
```

## Rotation, revocation, and rollback protection

- Use a unique key ID for each signing key. Keep private keys in a KMS/HSM or
  equivalent protected signing service; the library does not store or rotate keys.
- During planned rotation, distribute the new public key to the trust store,
  begin signing with the new key ID, and retain the old public key only for the
  defined overlap period.
- Revoke a key by removing its key ID from the trusted public-key mapping.
  Bundles signed by a removed key are rejected.
- Persist the highest accepted bundle revision in a separate trusted, durable
  location and pass it as minimum_revision. Do not store this rollback floor
  only inside the same untrusted bundle or database an attacker could restore.
- Set max_age when deployments require time-bounded bundles. The verifier also
  rejects issue times too far in the future, allowing a small configurable
  clock-skew tolerance.
- Keep deployment authorization and review controls around the code that applies
  verified policies. A valid signature proves possession of a trusted signing
  key; it does not prove that the policy is safe or least-privilege.

## Security boundaries

The bundle signature covers the schema version, key ID, revision, issue time,
and canonical policy content. The verifier checks Ed25519 authenticity, known
key IDs, optional maximum age, and the caller-provided revision floor.

This feature does not automatically connect to SQLite/PostgreSQL stores,
provision trust roots, persist rollback floors, rotate keys, or provide
non-repudiation. Those controls belong to the deployment trust architecture.
The signing extra is optional; the core authorization engine remains usable
without cryptography installed.
