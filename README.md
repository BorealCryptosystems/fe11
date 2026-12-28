# Fe11

Fe11 0.3.0 adds resource diagnostics and explicit signing-key verification.
It requires Rust 1.87 or later.
See the [changelog](CHANGELOG.md) for dependency and compatibility details.

[![Public validation](https://github.com/BorealCryptosystems/fe11/actions/workflows/ci.yml/badge.svg?branch=qualification%2F0.3.0)](https://github.com/BorealCryptosystems/fe11/actions/workflows/ci.yml)

Fe11 is a Rust interface to PKCS#11 modules, maintained by **Boreal Cryptosystems**
and licensed under Apache-2.0. It loads the native module selected by the application
and represents sessions, objects, operations and their retained memory with Rust owners.

The application selects mechanisms, keys and parameters. The native module decides
cryptographic compatibility and policy. Fe11 checks interface representation,
buffer capacities and ownership. The application establishes trust in the native
module and its loader configuration.

## Discover retained resources and check key pairs

When admission or close fails, use `Error::resource_refusal` and
`Module::resource_owners` to identify contributors and the actions still
available. The [resource guide](library/docs/resources.md#finding-the-holders-behind-an-admission-failure)
explains incomplete pages and changes since a refusal.

Key lookup returns a description. Inspect `evidence()` to see which public
material was observed or supplied. To establish a match, explicitly call
`Session::verify_key_binding` with a fresh challenge and an independent
verifier. The [key binding guide](library/docs/how-to/key-binding.md) explains the outcomes.

## Resource configuration in 0.2.0

Configure resource preferences once when opening a module. Operations use the
same method with `None` for inherited preferences or `Some(&ResourceOverrides)`
for a reusable override. Explicit capacities, operation plans and native
parameters retain their contracts. See [resource configuration and migration](library/docs/resources.md).

The [validation record](VALIDATION.md#version-030) identifies the exact source
revisions, completed checks and scope of interoperability validation.

## Packages and installation

| Package | Version | Purpose |
| --- | --- | --- |
| `fe11` | 0.3.0 | Rust PKCS#11 API with owned sessions, objects and operations |
| `fe11-tests` | 0.3.0 | Public API contracts, native scenarios and attributed reference vectors |
| `fe11-verify-engine-api` | 0.3.0 | C ABI shared with the optional verification component |
| `fe11-verify-engine` | 0.3.0 | Software public-key signature verification and hashing |
| `fe11-sys` | 0.3.0 | Raw bindings, maintained in the [Fe11-sys repository](https://github.com/BorealCryptosystems/fe11-sys) |

Use version 0.3.0 (Rust 1.87 minimum) in your application's
`Cargo.toml`:

```toml
[dependencies]
fe11 = "0.3.0"
```

Building these sources requires **Rust 1.87**. Supported
targets remain Linux x86_64 GNU and Windows x86_64 MSVC. The module's ABI must match the selected profile. See
[BUILDING.txt](BUILDING.txt) and [getting started](library/docs/getting-started.md).
The default workspace build selects the library.

The optional verification engine supplies public-key signature verification and
hashing through an explicitly loaded component. Its private static OpenSSL build
provides the software algorithms; PKCS#11 operations continue to use the application's
selected native module. See [engine services, supported algorithms and deployment](verify-engine/README.md).

## Earlier releases

Version 0.1.1 corrected session coordination for searches, authentication and
simultaneous classic cryptographic operations. Each accepted operation retained
its own ticket and progress; grouped native state capture and restoration preserved
the participating operations. It also corrected token administration, empty date
attributes, GOST derivation templates and bookkeeping after uncertain object
creation or key generation. The [changelog](CHANGELOG.md) describes each change
and the added public methods.

The release added a separately packaged public test suite and GitHub validation
with Rust 1.81 and 1.100. That release used verification packages and raw bindings at
0.1.0; version 0.2.0 aligned all components at 0.2.0. Documentation for
[0.2.0](https://borealcryptosystems.github.io/fe11/0.2.0/),
[0.1.1](https://borealcryptosystems.github.io/fe11/0.1.1/) and
[0.1.0](https://borealcryptosystems.github.io/fe11/0.1.0/) remains available.

## Documentation

The [0.3.0 documentation](https://borealcryptosystems.github.io/fe11/0.3.0/)
and its [API reference](https://borealcryptosystems.github.io/fe11/0.3.0/api/fe11/index.html).
The [API reference guide](API-REFERENCE.md) also explains local generation.
The source documentation is directly accessible here:

- [How To: detailed usage recipes](library/docs/how-to/index.md), including
  [ML-DSA and SLH-DSA](library/docs/how-to/pqc-signatures.md),
  [PQC prehash modes](library/docs/how-to/pqc-prehash.md) and [ML-KEM](library/docs/how-to/ml-kem.md).
- [Getting started](library/docs/getting-started.md), [API guide](GUIDE.md) and [API reference guide](API-REFERENCE.md).
- [Operation and error contracts](CONTRACTS.md), [recovery](library/docs/error-recovery.md)
  and [coexistence](COEXISTENCE.txt).
- [Architecture and safety](ARCHITECTURE.md) and [ownership guarantees](library/docs/ownership.md).
- [Verification engine](verify-engine/README.md) and [its ABI](verify-engine-api/README.md).
- [Interoperability reporting](VALIDATION.md), [security](SECURITY.md) and [contributions](CONTRIBUTING.md).
- [License](LICENSE), [copyright](COPYRIGHT), [contributors](CONTRIBUTORS.md),
  [third-party notices](THIRD-PARTY-NOTICES.md) and [dependency inventory](SBOM.json).

## Public validation

The compiler matrix covers Rust 1.87, 1.100 and 1.101 on Linux x86_64 GNU and Windows
x86_64 MSVC. The [fe11-tests package](fe11-tests/README.md) provides local API
contracts and native scenarios. Linux CI runs the native matrix with Rust 1.87 and 1.100 on disposable
SoftHSM tokens with file and database storage and both selected interface profiles.
A separate Rust 1.101 Linux job checks owner and binding contracts with file storage.

Results retain the original scenario verdict, native diagnostics, prerequisite
status and separate CI classification. The [validation guide](VALIDATION.md)
explains the exact acceptance rules, documented module divergences and areas
that remain unqualified in this configuration.
