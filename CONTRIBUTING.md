# Contributing

Maintained by **Boreal Cryptosystems**. Contact: Benoit de Mulder <bendemulder@borealcryptosystems.com>.
Use the [issue tracker](https://github.com/BorealCryptosystems/fe11/issues), or contact the maintainer
for coordination. Security reports go privately to security@borealcryptosystems.com.

Describe the expected PKCS#11 behavior, applicable specification section, affected
version and platform, and observed behavior. Distinguish library defects, module
behavior and unconfirmed hypotheses. Remove all secrets and identifying token data.

Keep changes focused, preserve API capabilities, explain ownership and unsafe
invariants, and document behavior and compatibility changes. Keep source files
under 1,000 physical lines by splitting responsibilities, not compressing code.
Do not introduce vendor-specific branches or silently retry failed operations.
Contributions are reviewed under Apache-2.0; preserve applicable third-party notices.

## Local validation

Build on Windows MSVC and Linux GNU x86_64 with Rust 1.87, 1.100 and 1.101.
The Linux SoftHSM matrix runs on 1.87 and 1.100. A separate 1.101 job
exercises the [token contracts](fe11-tests/tests/README.md#explicit-token-contracts). From a clean checkout, run the
public build/documentation driver described in [BUILDING.txt](BUILDING.txt).
Run the local API contracts with `cargo test --locked -p fe11-tests --test local`.
On Linux, the [SoftHSM suite](fe11-tests/tests/README.md) uses disposable tokens.
Include the Rust version, case ID, selected interface and observed result when
reporting a failure.
The checked-in Cargo.lock fixes CI dependency versions. Release validation also
builds a fresh application without inheriting that lock, using the package
prepared for crates.io, to check the minimum compiler against registry resolution.

## Static analysis

The build jobs install Clippy from the same checksum-verified Rust manifest as
the compiler. Run the product library checks with:

```sh
cargo clippy --locked --release --no-deps --lib -p fe11 -p fe11-verify-engine-api -p fe11-verify-engine -- -D clippy::correctness -D clippy::undocumented_unsafe_blocks
```

Unset `RUSTFLAGS=-Dwarnings` for this command so that the two explicit Clippy
gates apply while other lint warnings remain visible. For an unpublished
Fe11-sys version, provide its matching checkout with Cargo configuration:
`--config 'patch.crates-io.fe11-sys.path="../fe11-sys"'`. Place this option
after `clippy` and before the `--` separator so that it reaches Clippy's Cargo
subprocess.

Use the three compiler versions pinned in CI. Native build prerequisites
are the same as for a normal build. The checks do not execute PKCS#11 operations.
CI preserves compiler messages in `clippy.json`, including non-gating warnings.
A successful gate does not mean that every Clippy warning has been eliminated.

Review argument-count warnings against the distinct native parameters, borrowed
guards and ownership being passed. A parameter bundle is useful only when it
expresses a coherent contract. Recovery errors intentionally return unconsumed
state, operations or created-object information to the caller. Changing their
representation must preserve that ownership and resource accounting, including
on allocation failure; adding an allocation on the refusal path is insufficient.
