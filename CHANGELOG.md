# Changelog

## 0.3.0 — 2026-12-27 (qualification snapshot)

### Resource ownership and key binding

- Inspect a refusal through bounded owner pages. A runtime owner can inspect
  retained predecessors. Clients see their own identities and aggregate
  information about other clients. Diagnostic IDs grant no authority.
- Use a fresh 32-byte challenge and an explicit verifier to check whether a
  private signing key corresponds to a supplied public key. Lookup alone
  performs no signing. A successful receipt describes that verification.

### Migrating from 0.2.0

| 0.2.0 | 0.3.0 |
| --- | --- |
| `ClassicalKeyPair` | `DescribedClassicalKeyPair`. Inspect `evidence()` for the origin and observations. |
| Pair fields | Use `public()`, `private()`, `public_der()` or `public_key()` where provided. |
| Classical and PQC signing or verification key `fingerprint()` | Use `spki_fingerprint().sha256()` and `spki_fingerprint().provenance()`. A management identity serves a different purpose. |
| RSA `KeyPair.fingerprint` | Call `KeyPair::fingerprint()`. |
| Matching refusal payloads | Use `busy_reason()`, `rejection_reason()` and `resource_refusal()`. Inspect both branches of a cleanup failure through `resource_causes()`. |
| `PqcAlgorithm::oid()` | Use the type from `const-oid` 0.10 and Rust 1.87 or later. |

`Error::Busy` carries a reason and refusal. `Rejected` has a reason and an
optional refusal. `ResourceLimitExceeded` adds a named `refusal` field.
`AdmissionCancelled` and `AdmissionDeadline` take an optional refusal.
`AttributeAdmissionFailure` has the corresponding `Busy`, `ResourceLimitExceeded`,
`Cancelled` and `Deadline` payloads. A missing observation conveys no identity.

| Consuming method | Order returned by `into_parts()` |
| --- | --- |
| `KeyPair` | public reference, private reference, fingerprint, public DER |
| `DescribedClassicalKeyPair` | verification key, signing key, public DER |
| `TransportSigningKeyPair` | optional Edwards encoding report, public mechanism report, private key, public reference, public DER |
| `AgreementKeyPair`, `TransportAgreementKeyPair` | private key, public reference, public DER |
| `MontgomeryKeyPair` | private key, public reference, Montgomery public key |
| `PqcKeyPair` | verification key, signing key, PQC public key |
| `KemKeyPair` | encapsulation key, decapsulation key |
| `RsaKeyEncryptionPair` | RSA encryption public key, RSA encryption private key |

- Update pair types and accessors, including `DescribedClassicalKeyPair`.
  Read [key evidence and verification](library/docs/how-to/key-binding.md) before
  relying on a public description. Handle mismatch separately from an error.
- Review [resource sizing](library/docs/resources.md#sizing-the-shared-byte-budget).
  Owner metadata shares the existing memory budget and can reduce the work
  admitted under a fixed ceiling. Review error matches and use the refusal
  accessor to retrieve the associated observation.

See the compiled [owner inspection](library/examples/how_to/resources.rs) and
[explicit key binding](library/examples/how_to/binding.rs) examples.

### Breaking build requirements

- Raise the minimum Rust version to 1.87 across the five packages.
  Validate with Rust 1.87, 1.100 and 1.101.
- Require OpenSSL 3.5.10 or later within major version 3 when building the
  optional verification engine. The supplied recipe selects exactly 3.5.10.

### Breaking API type identity

- `PqcAlgorithm::oid()` now returns `ObjectIdentifier<39>` from const-oid
  0.10 (through der 0.8). Its OID bytes and capacity are unchanged, but this
  type is distinct from const-oid 0.9's `ObjectIdentifier`. Consumers that name
  that type must update their dependency and type annotations together.

### Dependency maintenance

- Replace crypto-bigint with direct subtle 2.6.1 for constant-time comparisons;
  preserve the existing curve-sizing capacity and comparison behavior.
- Update x509-cert to 0.3.2 and der to 0.8.3 with their matching SPKI/OID
  dependencies. Preserve certificate attribute extraction and borrowed key
  encodings. Canonical short OIDs accepted by the updated codec are supported.
- Update the private native recipes to official OpenSSL 3.5.10. The known
  findings CVE-2026-95690 and CVE-2026-120664 remain open; see SECURITY.md.

## 0.2.0 — 2026-12-02

### Breaking changes

- Resource arguments on 246 methods are replaced by one common optional
  `ResourceOverrides` argument. Configure `ResourceDefaults` once at module
  creation, then pass `None` to inherit them or `Some(&overrides)` per call.
- File-based module and verification-engine loading requires an expected SHA-256
  digest. `ModuleIntegrity::NotRequested` and `ModuleDigestMismatch::Report` are
  removed; a digest mismatch refuses loading. Already-loaded process exports
  remain application-managed.
- Follow the [migration guide](https://github.com/BorealCryptosystems/fe11/blob/v0.2.0/library/docs/resources.md#migrating-from-011)
  when updating a 0.1.1 application.

### Resource configuration and API migration

- Add immutable `ResourceDefaults` to module configuration and borrowed
  `ResourceOverrides` for individual calls. A single operation method inherits
  preferences with `None` or uses the supplied fields of `Some(&overrides)`.
  No parallel family of resource-specific methods is added.
- Replace explicit resource arguments on 246 existing methods with the common
  final override argument. Keep native parameters, concrete observation plans,
  physical output capacities, effect diagnostics and continuation semantics.
- Expose resource and input preferences on Module, Session and AdvancedSession.
  The optional verification engine accepts an input preference when opened;
  standalone verification can override it without introducing a new ceiling.
- Document fields consumed by each method, including iterator batch-only bounds,
  explicit output capacities and record restoration behavior. Adapt the existing
  public suite and examples while preserving their explicit bounds and oracles.
- Align Fe11, Fe11-sys, both verification-engine crates and fe11-tests at 0.2.0.
  Preserve Rust 1.81 and the existing native and verification-engine ABI layouts.

### Documentation

- API and usage guides describe inherited resource preferences and reusable
  overrides; common native signature, digest, AEAD and PQC recipes inherit the
  module settings, while software verification inherits the engine preference.
  Search examples retain explicit application identity selection.
- Loader documentation states the file-integrity comparison scope, the Linux
  in-place-write precondition and the responsibility for already loaded exports.
- Diagnostic owner descriptions and package navigation follow the current API.
  Standalone diagnostic guides link to the generated Error API page.

### Static analysis

- Replace four single-pass loops with lexical scopes, preserving cleanup and
  operation admission behavior.
- Place explicit safety justifications at native calls and ownership transfers
  in the library and verification engine.
- Add Clippy correctness and unsafe-justification checks to the Windows and
  Linux build jobs on Rust 1.81 and 1.100; retain other diagnostics in the
  downloadable report.

### Native interface safety

- Let Rust derive thread transfer for completed generic message results by
  discarding their finished native dispatch descriptor. Preserve parameter
  outputs, key identities, erasure and the existing resource-credit lifetime.

- Require an application-approved SHA-256 digest for file-based native module and
  verification-engine loading. Already-loaded process exports remain application-managed.
  Remove `ModuleIntegrity::NotRequested` and `ModuleDigestMismatch::Report`;
  a mismatch always refuses loading. Successful integrity reports now contain only
  `ModuleDigestObservation::Matched`. This loading policy is additional to PKCS#11.

- Keep Linux loader names stable across module closure and verification-engine
  loading, including images retained by the operating-system loader. Repeated
  opens of the same file reuse its retained descriptor; integrity checks remain.
  One descriptor per distinct prepared file, and storage for any unlinked file,
  remain retained until process exit.
- Check the `PKCS 11` interface name before copying a selected 3.x function
  table. Report `NativeInterfacesUnsupported::NonStandardInterface` for another
  layout, preserving native errors and the existing legacy selection paths.
- Use safe erasure and pointer-offset operations where no unsafe access is
  needed, and explicit field initialization for native parameter and output
  structures. Preserve buffer bounds, memory accounting and native call behavior.

### Retained native memory

- Keep native-addressed allocations under raw ownership across transfers and
  recovery. Access recovery metadata without borrowing the retained payload;
  preserve existing memory-return, cleanup, image-retention and quota rules.
- Inspect immutable graph regions without borrowing adjacent mutable output.
  Clarify the existing unsafe graph contract: relocation fields remain immutable
  while native code can retain the graph, including uncertain finalization.

## 0.1.1

### Sessions and operations

- Search for objects while a synchronous session has a quiescent classic
  cryptographic operation. The module decides whether the search can start.
  After a successful logout, Fe11 forwards continuation and finalization of
  an existing generic native object search. The module determines the outcome.
- Start a second classic operation of a different kind on the same session.
  When the module accepts both, each ticket tracks its own progress. Use
  `ClassicOperation` and `take_classic_ticket` to select a ticket. Grouped
  state capture and restoration retain the participating operations on modules
  that support native operation state. `SavedOperationState::grouped_operations`
  exposes the participating kinds; `import_group_state`,
  `start_group_state_restore` and `OperationTicket::take_restored_companions`
  support restoring and retrieving the group. Exported grouped session states
  use a distinct record kind that 0.1.0 readers cannot import; single-operation
  records retain their existing kind.
- Call `C_Login` or `C_LoginUser` between native calls of an active operation.
  A successful login can end suspended operations in the module; their tickets
  remain owned and report the native outcome.
  `authenticate_session_context` also lets the module select the key for a
  context-specific login. Ticket-scoped authentication remains available and
  reports `AuthenticationRejection::AmbiguousContextKey` when it cannot uniquely
  attribute the session login to the selected key. This adds a variant to the
  existing non-exhaustive diagnostic enum.
- Preserve a live operation when a direct `C_SessionCancel` returns
  `CKR_FUNCTION_NOT_SUPPORTED`. Fe11 reports the native code and marks that
  cancellation attempt as having no effect.

### Tokens, attributes and key derivation

- Allow an independent object creation after a completed native refusal whose
  effects remain uncertain. Track each attempt separately, including requests
  with identical or omitted object identifiers, while retaining uncertainty
  and cleanup bookkeeping for the earlier attempt.
- Keep an otherwise valid session usable after a synchronous key or key-pair
  generation error with uncertain effects. Preserve the native error and the
  uncertain creation record while allowing cleanup of existing objects.
- Submit `C_InitToken` when the token has idle sessions. The definite
  refusals `CKR_SESSION_EXISTS`, `CKR_PIN_INCORRECT`, `CKR_PIN_LOCKED` and
  `CKR_TOKEN_WRITE_PROTECTED` preserve the administration target and existing
  sessions when Fe11 confirms its inputs and native observations. PIN retry
  counters may still change. Any other return, including success, retires the
  slot's sessions and contexts, including those of other Fe11 clients of the shared
  runtime. Their native resources may remain open, and retired handles cannot
  be closed individually. Applications must coordinate token maintenance across
  processes. During a token drain,
  `initialize_user_pin` and `change_pin` can reach `C_InitPIN` and `C_SetPIN`.
- Accept a zero-length byte value for a date attribute. An explicitly supplied
  eight-byte `CK_DATE` keeps all eight bytes, including an all-zero date.
- Honor an explicit object class in the output template of `CKM_GOSTR3410_DERIVE`
  when reserving and observing the destination. The native module decides
  whether to accept the derivation.

### Build and public tests

- Distribute the public suite in the separate `fe11-tests` package, pinned to
  Fe11 0.1.1. Keep the library and tests as separate Cargo packages and the
  versioned HTML documentation as a separate documentation artifact.

- Support Rust 1.100 on Linux x86_64 GNU and Windows x86_64 MSVC while retaining
  Rust 1.81 as the minimum supported compiler. Fe11 pins `base64ct = 1.6.0` and
  `zeroize_derive = 1.4.3` for fresh resolutions with Rust 1.81. Applications
  requiring newer versions of either package should check their combined graph.
- Add public local API tests, SoftHSM integration scenarios, a [case catalogue](https://github.com/BorealCryptosystems/fe11/blob/v0.1.1/fe11-tests/tests/vectors/CASES.md)
  and a [guide to observed module results](https://github.com/BorealCryptosystems/fe11/blob/v0.1.1/fe11-tests/tests/README.md#known-softhsm-results).
  The GitHub workflow schedules the native suite with both Rust versions,
  the file and database object stores, and the legacy and standard module
  interfaces. Its coverage report retains raw results and identifies exact
  reproductions of documented module behavior.
- Provide versioned API documentation and usage guides. The companion crates
  `fe11-sys`, `fe11-verify-engine-api` and `fe11-verify-engine` remain at 0.1.0.

## 0.1.0

Initial release of the Rust PKCS#11 library, with owned sessions and objects,
typed mechanism parameters, operation continuations and recovery, and native
error diagnostics. The workspace includes the optional software verification
engine and its C ABI. Usage guides and the API reference document the interfaces.
