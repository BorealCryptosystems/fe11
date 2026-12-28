# External key-binding observations

On 2026-12-27 (Toronto), two separate Linux x86_64 GNU runs used Rust
1.101.0. The [source snapshot](https://github.com/BorealCryptosystems/fe11/tree/d0d5d5b584cc890d5f4ae98994df3a693eaf019e)
identifies the Fe11 and test sources, with
[Fe11-sys](https://github.com/BorealCryptosystems/fe11-sys/tree/cadb837f1366a6c9c1e2aabbc8fa427ed453c6da).
The private error-injection build adds the two failure points described below.
These observations have their own binary identities, separate from GitHub
Actions. The hashes identify retained records without disclosing credentials,
token identifiers, challenges, signatures or key material.

## Post-quantum binding on a Primus test token

The [profile test](https://github.com/BorealCryptosystems/fe11/blob/d0d5d5b584cc890d5f4ae98994df3a693eaf019e/fe11-tests/tests/local/key_binding/pqc.rs)
ran once with the exact selector `key_binding::pqc::signature_profiles`.
The launcher supplied the selector. The retained test summary records one
pass and zero failures. The module reported PKCS#11 3.2 and library version
2.82. Session counts were zero before and after the run.

| Component | SHA-256 |
|---|---|
| PKCS#11 module | `e372313669ba1ddd4030ac04eb14aa525a0d4c982df387d2ac7ac36254a877e4` |
| Test harness | `e51a5c21d652eccc04b59d65ab0644ff22d5fc86823c057b8eb64831cdec7237` |
| Verification engine | `1984186470bfd8710f54fd9d234f2a520442f90e3517c4f81e0630780187d70b` |
| Execution record | `85db6690bc9e9dfc4e864e062fca2a71e30114c9201a32ee2bf217e3fb2ba55e` |

Each row ran with an empty context and with the seven ASCII bytes `context`,
using preferred hedging. Both contexts passed all three checks below. The
receipt assertions cover the mechanism, profile, context size and digest.

| Key profile | Mode | Expected mechanism | Contexts passed |
|---|---|---|---:|
| ML-DSA-44 | Pure | `CKM_ML_DSA` | 2/2 |
| ML-DSA-44 | HashMessage SHA-256 | `CKM_HASH_ML_DSA_SHA256` | 2/2 |
| ML-DSA-44 | Prehashed SHA-256 | `CKM_HASH_ML_DSA` | 2/2 |
| SLH-DSA-SHA2-128f | Pure | `CKM_SLH_DSA` | 2/2 |
| SLH-DSA-SHA2-128f | HashMessage SHA-256 | `CKM_HASH_SLH_DSA_SHA256` | 2/2 |
| SLH-DSA-SHA2-128f | Prehashed SHA-256 | `CKM_HASH_SLH_DSA` | 2/2 |

The test read `Module::call_counts()` immediately around each binding request.
The pairs below are `(C_SignInit, C_Sign)`. Each request has its own baseline
`(i, s)`. The passing assertions establish the differences. Absolute counter
values were not retained. Each request used a fresh challenge.

| Input | Outcome | Before | After | Checks passed |
|---|---|---|---|---:|
| Matching SPKI | Verified | (i, s) | (i + 1, s + 1) | 12/12 |
| Another key of the same profile | Mismatch | (i, s) | (i + 1, s + 1) | 12/12 |
| Empty SPKI | Preparation, NotStarted | (i, s) | (i, s) | 12/12 |

## Isolated verifier failures

The private harness used an isolated SoftHSM token per case, a session RSA
2048 key and SHA-256 with PKCS #1 v1.5. The library performed the normal
binding operation. The verifier was built separately with two controlled
error returns. To reproduce the checks, use the same test fixture as
[the classical binding test](https://github.com/BorealCryptosystems/fe11/blob/d0d5d5b584cc890d5f4ae98994df3a693eaf019e/fe11-tests/tests/local/key_binding.rs)
and an isolated copy of the [engine entry points](https://github.com/BorealCryptosystems/fe11/blob/d0d5d5b584cc890d5f4ae98994df3a693eaf019e/verify-engine/src/lib.rs).

1. In the capability check, return the engine's unavailable error immediately
   after the normal check succeeds. Assert that signing has not started.
2. In a separate process let preparation succeed. Perform real signing and
   verification, then return the engine failure only after a positive
   verification. Assert the signing stage has completed and the counters
   show exactly one initialization and one signature.

| Injected result | Binding stage and state | Before | After | Result |
|---|---|---|---|---|
| Capability unavailable | Preparation, NotStarted | (i, s) | (i, s) | Pass |
| Engine operation failed | Verification, Completed | (i, s) | (i + 1, s + 1) | Pass |

| Component | SHA-256 |
|---|---|
| Isolated test harness | `424c8c7eed36db097d3adc488b271bb2ec945c255e67960d92be7872c2609761` |
| Instrumented verification engine | `f7db21ef9b166e2d596359168a5a7d74dfcc568d2b915885e6645807746d32d6` |
| Both individual result records | `898f511c43dcabac1130f35322dff90b67a2345572a3e1606656128d5d434f9b` |
| Private fixture generator and assertions (`inject.py`) | `f3dd3ac3913da37a83b0b58b6caf1a8f31a093c6367eb783978d7737c76c895f` |

Each record reports one successful test and cleanup. The records are
byte-identical because they omit the mode. The launch commands select the
mode, and the assertions check the corresponding stage, cause and counter
changes. File timestamps show a second report write between the two copies.
The records alone cannot distinguish the modes. This experiment covers
error propagation and signing progress only. The injected engine and harness
are excluded from the distributed packages.
