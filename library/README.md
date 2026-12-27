# fe11 0.3.0

Fe11 0.3.0 adds resource diagnostics and explicit signing-key verification.
It requires Rust 1.87 or later.
See the [changelog](CHANGELOG.md) for dependency and compatibility details.

Rust PKCS#11 interface with owned sessions, objects and operation buffers.
Maintained by Boreal Cryptosystems; Apache-2.0.
Supported targets: x86_64-unknown-linux-gnu and x86_64-pc-windows-msvc.

## Discover retained resources and check key pairs

When admission or close fails, use `Error::resource_refusal` and
`Module::resource_owners` to identify contributors and the actions still
available. The [resource guide](docs/resources.md#finding-the-holders-behind-an-admission-failure)
explains incomplete pages and changes since a refusal.

Key lookup returns a description. Inspect `evidence()` to see which public
material was observed or supplied. To establish a match, explicitly call
`Session::verify_key_binding` with a fresh challenge and an independent
verifier. The [key binding guide](docs/how-to/key-binding.md) explains the outcomes.

Use version 0.3.0 with Rust 1.87 or later:

```toml
[dependencies]
fe11 = "0.3.0"
```

The application selects a trusted native module whose ABI matches the bindings.
It controls mechanisms and policy. Native operations execute through that module.
The optional verification engine supplies explicitly selected software public-key
verification and hashing through a separate component.

## Resource configuration in 0.2.0

Configure resource preferences once when opening a module. Operations use the
same method with `None` for inherited preferences or `Some(&ResourceOverrides)`
for a reusable override. Explicit capacities, operation plans and native
parameters retain their contracts. See [resource configuration and migration](docs/resources.md).

See the [0.3.0 documentation](https://borealcryptosystems.github.io/fe11/0.3.0/)
and [API reference](https://borealcryptosystems.github.io/fe11/0.3.0/api/fe11/index.html).

## Operations and ownership

Fe11 provides module and interface discovery, session authentication, object
creation and search, typed mechanism parameters, cryptographic operations and
continuations. Native errors retain their producer and effect diagnostics.
Advanced operations use tickets to retain their buffers and track progress.

Version 0.2.0 centralizes operation resource preferences, requires approved
file digests for native components loaded by Fe11, and refines native allocation
ownership. The [changelog](CHANGELOG.md) records the changes, including
compiler and static-analysis fixes.

## Documentation

Start with [getting started](docs/getting-started.md), [the overview](docs/overview.md),
[ownership guarantees](docs/ownership.md) and [error recovery](docs/error-recovery.md).
The [How To guides](docs/how-to/index.md) cover setup, authentication, hashing,
AES-GCM, keys and signatures, public verification, ML-DSA, SLH-DSA and ML-KEM.
Generate the matching API reference with `cargo doc -p fe11 --no-deps`, then
open `target/doc/fe11/index.html`. It specifies method contracts, the resource
fields each method reads, and unsafe obligations. The
[0.3.0 documentation website](https://borealcryptosystems.github.io/fe11/0.3.0/)
provides the same guides and API reference online.

## Compiler compatibility and tests

The current source compiler matrix targets Rust 1.87, 1.100 and 1.101. The exact `base64ct = 1.6.0` and
`zeroize_derive = 1.4.3` constraints retain the audited versions and avoid
unrelated dependency upgrades. They can conflict with application dependencies requiring newer
compatible versions of those packages; review the combined graph when updating
dependencies. Fresh-resolution checks apply to the registry state at validation
time and do not guarantee every future resolution.

The separate `fe11-tests = 0.3.0` source package contains public API contracts,
native scenarios and reference vectors. Its README describes how to run it.
Security contact: security@borealcryptosystems.com.
