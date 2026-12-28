# Interoperability reporting

## Version 0.3.0

All five packages target Rust 1.87.0, 1.100.0 and 1.101.0 on Linux x86_64
GNU and Windows x86_64 MSVC. The native reference matrix uses 1.87.0 and
1.100.0 with file and database storage, each with two interface profiles.
The [current composition](ci/candidate/composition.json) records the five package inputs.

### Native acceptance and package scope

[GitHub Actions run 52198307748](https://github.com/BorealCryptosystems/fe11/actions/runs/52198307748) tested
`91810ebb4130947a4985c225e38ac1805c365aef`. Its
[composition](https://github.com/BorealCryptosystems/fe11/blob/91810ebb4130947a4985c225e38ac1805c365aef/ci/candidate/composition.json)
has SHA-256 `3a5c4e8be43f8c4db34f443f4ea5795f1ad7dccc8b7545786c070c395282258a`.
The package source revisions were Fe11 `d0d5d5b584cc890d5f4ae98994df3a693eaf019e`
and Fe11-sys `cadb837f1366a6c9c1e2aabbc8fa427ed453c6da`.

All six compiler jobs and all 256 Linux SoftHSM partitions passed their
acceptance checks. The separate Rust 1.101 token job ran all eleven named
contracts once each and confirmed cleanup of all eleven temporary tokens.
The native matrix recorded 99,671 observations, with 99,575
scenario bodies entered. Missing prerequisites excluded 120
coordinates before execution. Qualification remains partial.

| Raw outcome | CI classification | Observations |
|---|---|---:|
| FAIL | DOCUMENTED_DIVERGENCE | 7,480 |
| FAIL | DOCUMENTED_PREREQUISITE | 96 |
| FAIL | NOT_QUALIFIED | 7 |
| PASS | NOT_QUALIFIED | 305 |
| PASS | PASS | 91,783 |

All 360 unqualified coordinates entered their scenario bodies. Of these,
305 passed and 55 failed at the native level. The CI classified 48 of the
failures as documented divergences and the other seven as `NOT_QUALIFIED`.
The 120 coordinates excluded before execution form a separate set in this run.
This leaves 99,215 scenario bodies in scope for qualification, including
documented divergences.

The reference test observed a distinct admission of the same key as
`Different` and invalidation after logout as `SameRetired`. A busy or
unavailable ledger gives `Unobservable`. The test did not force that state,
a physical token removal or reuse of a native handle. The owner tests
checked historical presence after release against a fresh inventory. They
did not force every possible interleaving of competing observers.

The `fe11`, `fe11-sys`, `fe11-verify-engine-api` and `fe11-verify-engine`
archives retain the exact bytes exercised by this run.
The [new test source](https://github.com/BorealCryptosystems/fe11/tree/6b3b1083c6a63039625d062764ce5f2397f1ac05/fe11-tests)
changes only the local integrity fixture in `fe11-tests`. Three tests now
create their own input instead of reading the build machine’s Cargo manifest. The native worker sources, inputs and scenario
definitions are unchanged. The native counts above belong to the linked run
and its original test archive. The separate [package and build check](https://github.com/BorealCryptosystems/fe11/actions/runs/52303372727)
validated the updated local harness and package composition on all six
configurations. The Linux native worker binaries in the two runs have
identical SHA-256 digests for each compiler used in the native matrix.

| Rust | Native worker SHA-256 in both runs |
|---|---|
| 1.87.0 | `a1668e997ab1d4c7cc335e3329bcc577d0f22cdbbcb57fe217b02f604f8653ad` |
| 1.100.0 | `dd5b625911446890e11a724ba98739307fa2929789e1c410cfef50a403685305` |

### How to read the 0.3.0 results

The six compiler jobs and the 256 Linux native partitions have different
scopes. The native matrix uses the SoftHSM `openssl-full` recipe, Legacy240
and Standard32 on file and SQLite storage. The GOST build remains unavailable.
Keep raw failures separate from documented divergences and from missing
prerequisites. An unqualified ECDH result supplies no interoperability credit,
including when its raw outcome is positive.

The [initial 0.3.0 campaign](https://github.com/BorealCryptosystems/fe11/actions/runs/52190756570)
tested revision `fcd1af8b9d064fc4a1f169b639d285fd27334959`. It predates
the dedicated token job. For run 52198307748, match the Actions checkout
to `91810eb` and compare the five hashes in `token-contracts.json` with
the composition at that commit linked above. The current test archive has
a different digest. The authoritative native counts
are in the reconciliation job's `acceptance.json`. The package source commits
are distinct from the commit containing their seal.

On Linux GNU x86_64 with Rust 1.101, the source checks passed for the nine
owner scenarios and classical key binding on isolated SoftHSM tokens. The
extra context-login scenario checked one successful authentication and a
controlled refusal, including native call counts and session closure. A
separate fault-injection build exercised a verifier unavailable at preparation
(zero signing calls) and a verifier error after a real signature (one Init,
one Sign, `Verification` and `Completed`). This checks error handling only.

The [external test record](ci/EXTERNAL-VALIDATION.md) identifies the binaries,
procedures, counter checks and limits for the following results and the
separate fault-injection build.

An independent run on a Primus test token exercised ML-DSA-44 and
SLH-DSA-SHA2-128f. Each used pure, SHA-256 prehashed and combined SHA-256
modes with empty and nonempty context. All twelve combinations verified
the expected SPKI, rejected another key of the same profile as a mismatch,
and rejected an empty SPKI input before signing. This evidence covers those profiles
on that Linux configuration. The SoftHSM matrix supplies no PQC binding credit.

The registry lock was checked against RustSec advisory-db revision
`a2b2d223778c83426a56eee2f20ae3eb3127c50e` on 2026-12-27 (Toronto).
All five package-name matches were in patched ranges. See [security
guidance](SECURITY.md) for the separate optional OpenSSL component.

## Earlier 0.2.1 development run

The compiler axes are Rust 1.87 and 1.100 on Windows x86_64 MSVC and Linux
x86_64 GNU. The five component packages use version 0.2.1. The dependency
update selects OpenSSL 3.5.10; its two open findings are recorded in SECURITY.md.

[GitHub Actions run 52106662163](https://github.com/BorealCryptosystems/fe11/actions/runs/52106662163) completed successfully
for revision `11b5142b3ea47fe624e4460db1fc5ec13e3e98c6`: all 263 jobs passed, including
256 SoftHSM batches and the four Windows/Linux compiler configurations.
The run used Fe11-sys revision `60643d5beffc7baf12b588cf0ea60a04bb147d53`
and the five sealed 0.2.1 packages identified by that checkout's composition.

The reconciliation records 99,671 observations and
99,575 scenario bodies exercised. Qualification remains partial:
360 observations are explicitly not qualified, and
120 coordinates lack declared prerequisites. GOST remains
unavailable because the pinned upstream implementation does not compile with
its declared interface. Accepted CI classifications retain the raw outcomes:

| Raw outcome | CI classification | Observations |
|---|---|---:|
| FAIL | DOCUMENTED_DIVERGENCE | 7,479 |
| FAIL | DOCUMENTED_PREREQUISITE | 96 |
| FAIL | NOT_QUALIFIED | 5 |
| PASS | NOT_QUALIFIED | 308 |
| PASS | PASS | 91,783 |

The run records actual module/dependency image hashes separately from the
historical canonical identities used for semantic comparison. Documented
divergences and unqualified cases are not reported as successful cryptographic
operations. Qualification flags are independent of the CI classification:
a raw PASS may still be marked not qualified. The documented prerequisite
failures in the table are attempted preparations, separate from coordinates
excluded before execution. One complete campaign is recorded for this composition.

This report and the final HTML/archive metadata were updated after the run.
The five Cargo archives and the Git blobs of product/test sources, examples,
compiler inputs and acceptance policies are unchanged from the executed revision.
The Windows checkout converted the root Cargo.lock from LF to CRLF: its recorded
SHA-256 is e564c870cede0c701bb8fd7ad2112789ac67b553f95292a622514b0fc05f9027,
while Linux and the sealed LF file use
8ebd2b3df053ecee3baecbc70eaec1bd77e0cdb3546385cab7d848ecc9cce3bb.
Applying only that line-ending conversion reproduces the Windows hash exactly;
both forms parse to the same TOML dependency graph. Workspace lock bytes are
therefore not identical across platforms. The Cargo archives themselves remain
byte-identical. Later executable changes require their own validation; earlier
results below remain attributed to their original versions.


Fe11 interfaces with PKCS#11 modules selected by the application. An interoperability
result describes a particular package, module, platform, mechanism, key and set of
parameters. Include those details when reporting a result or an unexpected behavior.

## Information to include

- Fe11 and fe11-sys versions, target triple, Rust version and enabled features.
- Native module name and version, selected PKCS#11 interface and initialization options.
- Mechanism, key type, relevant non-secret attributes and exact public parameters.
- Call sequence, returned native codes and Fe11's typed diagnostics.
- Expected behavior with the applicable PKCS#11 specification section.
- Cleanup outcomes and whether the result can be reproduced.

Remove credentials, PINs, private keys, identifying token data and other sensitive
material before sharing a report. Send suspected vulnerabilities through the
[private security reporting channel](SECURITY.md).

## Interpret results in context

Distinguish a native refusal, an unavailable module capability, an interface or
ownership error, and a cryptographic verification result. A mechanism advertised
by a module still has key and parameter requirements. Native errors may leave
operation state or uncertain object effects; preserve the associated diagnostics.

When comparing implementations, use the same native module, PKCS#11 interface,
initialization mode, session state, attributes, inputs and operation sequence.
PKCS#11 specifies the expected semantics; another wrapper is an independent
observation of the same native interface.

The supported ABI profiles are Linux x86_64 GNU and Windows x86_64 MSVC, with
Rust 1.87 minimum. [CONTRACTS.md](CONTRACTS.md) describes effects and lifetimes;
[BUILDING.txt](BUILDING.txt) gives build requirements and
[error recovery](library/docs/error-recovery.md) describes retained owners.

## Version 0.2.0

[GitHub Actions run 46923894049](https://github.com/BorealCryptosystems/fe11/actions/runs/46923894049)
completed successfully for source revision
`7a059c1faf12ff0982496a797d28b09891faad93`: all 263 jobs completed, including
256 native batches and four Linux/Windows compiler configurations with Rust
1.81.0 and 1.100.0, using OpenSSL 3.5.9.
The run used Fe11-sys revision `7fb50592b9f313c175f2ed2d95536f9d21ffc9ba`.
Its build reports include successful Clippy and documentation checks.

This result belongs to those exact sources and sealed input packages. Later
source or documentation edits are not covered by that run. One successful run
is recorded here; this is not a statement that two identical acceptance campaigns
have completed. A successful CI classification retains documented native
divergences and unqualified cases under the rules below; it does not turn their
raw observations into successful cryptographic operations.

## Package and documentation checks

The manual `build_only` option in the [public validation workflow](https://github.com/BorealCryptosystems/fe11/actions/workflows/ci.yml)
verifies the sealed composition and runs all six Windows/Linux compiler jobs.
These jobs compile the packages and public examples, check Rustdoc and Markdown
examples, run the local API contracts and retain Clippy reports. They do not run
SoftHSM scenarios. Each report records the exact checkout and package digests;
their result supplements, rather than replaces, the native campaign above.

## Public validation matrix

The 0.3.0 build matrix uses Rust 1.87.0, 1.100.0 and 1.101.0 on both
`x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`. The Linux native
matrix uses 1.87.0 and 1.100.0. Its separate token job uses 1.101.0.
The library, raw bindings, verification ABI and optional
verification engine are compiled; public examples and documentation are checked.
The current engine recipe selects static OpenSSL 3.5.10 with native symbol
inspection. The earlier 0.2.1 and 0.2.0 results apply to their recorded
compositions and compiler versions.

The `fe11-tests` package selects the matching Fe11 version. Its local tests
exercise Rust API contracts. On Linux, its native worker exercises PKCS#11
against disposable tokens. The public manifests identify the mechanism, inputs,
expected result and applicable execution contexts. The SoftHSM recipe uses
official commit `7380895665c3094a6f57640085bee97dcfeb1496`. The GOST configuration
of that revision fails to build because the declaration and definition of
`OSSLGOST::signInit` differ. Results from the OpenSSL full configuration apply
to the selected module, interface and storage backend. See the
[suite guide](fe11-tests/tests/README.md) for the oracles and known module results.

### How a native job treats a documented divergence

Each native result records the original scenario `status` and a separate
`ci_verdict`. A job can accept a raw `FAIL` as `DOCUMENTED_DIVERGENCE` when the
case and execution context have a matching entry in the
[observation catalogue](ci/scripts/native-divergences.json). The comparison
covers the fixture, pinned input archives and build recipe, verified runtime
dependencies, native call sequence, worker assertions, and failure phase.
The shard plan reports the observed image hashes and lists differences from
the reference build. A rebuilt image can match the same observation only after
the recipe, provider configuration and loaded images have been verified.
Provisioning, trace collection and
cleanup must complete. The scenario continues to count as a failure in
conformance totals.

A different native error, an additional assertion failure, a missing receipt,
or a previously failing case that now passes requires investigation. Each
causes the job to fail until the evidence and attribution have been reviewed.
For oversized RSA-PSS salts, a permitted generic refusal on the raw route now
allows the combined-hash route to run. That route can return
`CKR_MECHANISM_INVALID` at `C_SignInit`, which remains outside the oracle.
The nine cases (72 compiler/storage/interface coordinates) have complete
two-route observations: `C_Sign/CKR_GENERAL_ERROR` followed by
`C_SignInit/CKR_MECHANISM_INVALID`. CI recognizes only their documented full
observation as a divergence of the pinned module's parameter-error diagnostic.
The strict oracle and raw FAIL remain unchanged. A different code, effect flag,
phase, assertion or call sequence still requires investigation.

For raw SHA-256 RSA-PSS, the pinned module returns `CKR_GENERAL_ERROR` on
signing and `CKR_SIGNATURE_INVALID` on verification for digests of 31 or 33
bytes. The cases expect `CKR_DATA_LEN_RANGE` and then exercise a valid input
on the same key and owner. For the combined SHA-256 mechanism with SHA-384
in the PSS parameters, initialization returns `CKR_ARGUMENTS_BAD` where the
case expects `CKR_MECHANISM_PARAM_INVALID`.

Two derivation cases request `CKA_VALUE_LEN = 0`. For ECDH, the resulting
key reports length zero and returns 32 bytes in `CKA_VALUE`. The concatenation
case also fails the empty-value assertion. For ML-KEM encapsulation with a
zero-byte buffer or a buffer one byte too short, the required size returned
with `CKR_BUFFER_TOO_SMALL` equals the supplied capacity. The test expects
the full ciphertext length for the selected parameter set.

The report distinguishes a failed assertion from a documented unavailable
prerequisite. For example, on the pinned module an RSA object with the
requested KEM usage is rejected at `C_CreateObject`. The wrong-key KEM
scenarios retain their raw failure, record `body_started = false`, and
contribute zero KEM operations to coverage. The same verified refusal and
successful cleanup are required to recognize that prerequisite.

For AES-GCM on the pinned module, each of the 112 non-byte-aligned tag lengths
between 1 and 127 bits has a recorded refusal at `C_EncryptInit` with
`CKR_ARGUMENTS_BAD`. The comparison checks the individual tag fixture,
interface, backend and Rust version. The expected encryption result remains
unobserved for these cases.

For the byte-output PRF and key-material derivation cases, the module checks
the output handle pointer before checking mechanism availability. The trace
records `C_DeriveKey` returning `CKR_ARGUMENTS_BAD` when the expected result
for an unavailable mechanism is `CKR_MECHANISM_INVALID`. The PKCS#11
mechanisms in those cases return their output through mechanism parameters.

Other catalogue entries cover individual observations in RSA-OAEP, AES key
wrap, Triple DES transport and parity, Edwards public-key import, binary
curve key generation and ECDH, and object access after logout. Look up the
specific case and execution context in the catalogue. A matching mechanism
name or native return code alone cannot identify the same failure.

Three object-creation cases exercise inconsistent templates. SoftHSM created
an object when the template supplied two different values for `CKA_VALUE`.
The case retained and destroyed the returned object. For a public key with a
secret-key type and a secret key with an RSA type, `C_CreateObject` returned
`CKR_ATTRIBUTE_VALUE_INVALID`. Each case expects `CKR_TEMPLATE_INCONSISTENT`.

For an empty ML-KEM ciphertext, the pinned module returned
`CKR_ATTRIBUTE_VALUE_INVALID` from `C_DecapsulateKey`. The case expects
`CKR_WRAPPED_KEY_LEN_RANGE` or the permitted generic `CKR_GENERAL_ERROR`,
while retaining any possible creation effect. `CKR_ATTRIBUTE_VALUE_INVALID`
remains a raw failure. For the 246-byte RSA PKCS#1 v1.5 encryption
input and 2,048-bit key, the module returned `CKR_GENERAL_ERROR` from
`C_Encrypt` where the case expects `CKR_DATA_LEN_RANGE`. Both comparisons
preserve the original failure and the reported uncertainty about side effects.

On `sect239k1`, two valid uncompressed SEC1 points can have the same 61-byte
length and receive different results. With one point, Fe11 and a direct C client
derived the same secret. With a point whose first two bytes also form a DER
OCTET STRING header for that length, both clients received `CKR_GENERAL_ERROR`
from the pinned module. Both routes used the same private scalar, peer point
and derivation attributes for each comparison. A return code alone cannot
establish the encoding of a point from an earlier run.
For this curve and the `secp160k1`, `prime192v2` and `c2tnb239v2` scenarios,
the shard report retains the uncompressed point length and a
boolean indicating whether the header also matches a DER OCTET STRING, in
the order of the derivation attempts. The same agreement and secret-length
checks apply to both point shapes.

For Montgomery key-pair generation, the observer records the scalar return
from each `C_GenerateKeyPair` call. The case reports the ticket action
separately. A successful generation requires both key objects. A second session
searches by the case's ID and label, validates and destroys the objects it
finds, then repeats the search to verify cleanup. If generation is refused,
an existing ticket can still be dropped. A capture in CREATED_UNCLAIMED or CONSUMED requires a created pair and
is unexecuted when that prerequisite fails. Capture on a retained refused
ticket is a separate ownership check.

The CI profile explicitly excludes Montgomery CREATED_UNCLAIMED and CONSUMED
states because the pinned recipe does not implement Montgomery pair generation. These
16 case definitions account for 112 coordinates. They remain in the generic
package but contribute no bodies to this CI profile. The privileged umask
isolation scenario contributes another eight unavailable coordinates.
The definition-bound list and reasons are in
[native-prerequisites.json](ci/scripts/native-prerequisites.json).

Twenty Montgomery action definitions match a retained native
refusal with its exact independent return and two empty inventory reads.
They include capture, polling, cancellation, dropping an observer, logout and
closure. Capture checks the ownership guard reached by the completed refusal;
polling preserves the same native code. No object destruction is required when
both the return observation and inventory establish an empty namespace. The
nominal successful-generation trace still requires destruction of both objects.
Hosted reports count these refused-ticket transitions separately as
`refused_generation_transitions`; they are not successful generation.

The Legacy240 Edwards cancellation scenario first checks the local cancellation
refusal, then completes verification using its retained ticket. An imported
raw public key encounters the documented SoftHSM encoding divergence during
that verification. The CI compares the complete retained observation for each
context and preserves the raw failure.

Two scenarios follow a generated AES session key across calls. In
`aes.generated.gcm-authentication`, the session encrypts and decrypts with
the same key, flips one bit in the tag, checks the native rejection and then
decrypts the original envelope again. In `aes.generated.private-session-search`,
the session looks up its private key by `CKA_ID` alone, destroys the originally
generated key and repeats the same search. The expected counts are one and zero.

The Linux workflow builds the native dependency recipe from its pinned source
archives and runs the worker compiled from the matching `fe11-tests` package.
Each compiler, object store and interface has 32 partitions. The acceptance
report checks their case IDs against the public manifests and lists the
unavailable GOST contexts separately. Each shard publishes its plan, raw
scenario statuses and CI decisions in the workflow reports.

The [workflow results](https://github.com/BorealCryptosystems/fe11/actions/workflows/ci.yml)
record hosted executions separately from local acceptance. Each job records its
checkout, compiler, native tools and result status. A result applies to those
inputs and scenarios; other mechanisms and deployment configurations need their
own interoperability evidence. PKCS#11 remains the source of expected semantics.

### Portable observations and retained receipts

The four PSS invalid-input cases with same-owner positive controls compare
independent RFC 8017 verification and exact lengths instead of byte equality
of randomized signatures. Each raw output hash is retained in its structured
receipt. All native codes, assertions and phases remain part of comparison.

Native result artifacts retain structured non-PASS observations for 90 days.
They contain public scalar results, identities and hashes, not raw process
streams, PINs, token files or generated keys. `receipt_bytes` measures their
actual uncompressed volume. Recipe and image checks still precede comparison;
changed or missing observations remain unaccepted. Forty-five generated-key ECDH
scenarios remain explicitly `NOT_QUALIFIED` on SoftHSM, even when an individual
execution succeeds. They still execute and retain their raw verdicts; the
acceptance report lists them separately and reports partial qualification.
The [domain inventory](ci/ECDH-SCOPE.md) documents the affected point encodings
and the calculation that selects the exposed domains. Requalification requires
a verified SoftHSM recipe whose decoder distinguishes valid raw points from DER,
followed by complete observations of the affected cases in every selected
compiler, storage and interface context. Preserve the original results and
review any remaining divergence before changing the qualification status.
The [CI profile](ci/README.md#ecdh-scenarios-outside-qualification) defines the
bounded failure path and the errors that still fail CI, together with evidence
retention and the distinction between module diagnosis and each observation.

See the [CI profile](ci/README.md) for selection, retention and open attribution.
