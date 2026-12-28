# Check a private signing key against a public key

An application can find the private and public objects for ID A while supplying
the public description of B. Both may be valid RSA keys of the same width.
The search can succeed. To confirm that the private key can sign for B, use
an independent verifier and a fresh challenge.

## Read a description

Call `Session::find_classical_key_pair` with your ID, declared SPKI, profiles,
mechanism plans and two admissions. The `DescribedClassicalKeyPair` exposes
`public()`, `private()` and `public_der()`. Use `into_parts()` for owned values.
Selection performs no signature, challenge generation or signature verification.
Check `evidence()` before using public material.

| Question | Observation |
| --- | --- |
| Where did the view come from? | `origin()` describes this admission. `GeneratedTogether` records one generation call. |
| Who supplied the public bytes? | `public_material()` distinguishes caller declarations, observed public material, public components read on the private key and absence. |
| What was read? | `public()` and `private()` on the evidence report class, key type, parameters and public value separately. |
| What matched? | `comparison()` separates no comparison, parameters only and full public bytes. Even a byte match cannot establish possession. |
| Can this view sign a challenge? | `binding()` distinguishes a signing route with no proof from an inapplicable route such as key agreement. Specific mechanisms can still fail. |

A selected classical pair carries the declared DER. A generated classical pair
carries DER reconstructed from the public object. For PQC signatures and KEM,
selection takes an algorithm description and observes the actual public value.
For signing and verification keys, `spki_fingerprint().sha256()` hashes the
associated SPKI and `provenance()` identifies its source. The management
fingerprint covers different data.

## Request a signature explicitly

See [verify_rsa_binding](../../examples/how_to/keys.rs). Supply a canonical
DER SubjectPublicKeyInfo from a source you trust, a pinned [verification
engine](verification-engine.md), and 32 fresh unpredictable bytes for **each**
attempt. Associate the challenge with your transaction and never reuse it.
The session uses your selected private reference. The engine checks the SPKI
you pass to this call, even when it differs from the description. Use
`authentication: Some(...)` only for an intentional context-specific login.

The signed message is exactly 82 bytes. Concatenate the ASCII bytes of
`Fe11-KeyBinding-v1`, the 32 challenge bytes and SHA-256 of the complete SPKI
DER. Reserve that domain for this purpose. The protocol provides no persistent
replay tracking. Keep the verifier and its dependencies inside your trust
boundary.

Choose `Classical` or `Introduced` for a signing request, `Pss` for the SHA-256
digest route on a private RSA signing object, or `Pqc` for ML-DSA or SLH-DSA.
PSS uses your exact MGF and salt length. The PQC prehashed route asks the same
engine to digest the transcript. Context bytes are passed to the selected
scheme. The service does not silently switch mechanisms or retry.

## Handle all outcomes

- `Verified(receipt)` records one positive signature verification. Check
  `spki_sha256()`, `transcript_sha256()`, `profile()` and `verifier()`.
  The profile, engine and local reference identity are local observations.
  Only the three transcript components enter the signed message.
- `Mismatch` means the verifier completed and rejected the signature.
- On `BindingFailure`, inspect `stage()`, `sign_state()` and `cause()`.
  Use `into_cause()` to recover the original error. A verification failure
  can follow a completed signature. An attempted signing call can fail
  before dispatch. Preserve the native status and any cleanup responsibility.

The receipt never authorizes a future call. Compare an admitted view with
`reference_relation(BindingKeyRef::Classical(pair.private()))` on the receipt.
`Different` includes a new lookup of the same object. `SameRetired` records
observed invalidation. `Unobservable` means the local state was unavailable.
Even `SameHistorical` cannot establish current validity, physical continuity,
exclusive possession or the identity of a public object found by ID.

## Interpreting evidence

An import request can include `CKA_EC_PARAMS` without reading it back.
In that case `evidence().private().parameters()` is `KeyObservation::Unobserved`.
The 0.3.0 producers reserve `KeyComparison::PublicBytesMatched`,
`KeyOrigin::DerivedView` and `BindingStage::Publication` for future use.
The receipt storage is prepared before signing. Publication has no further
fallible step. Use [the compiled example](../../examples/how_to/binding.rs)
to keep the claimed SPKI and the signature request explicit.
