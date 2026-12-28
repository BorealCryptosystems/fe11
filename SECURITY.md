# Security policy

Report suspected vulnerabilities privately to **security@borealcryptosystems.com**.
Include the affected package/version, platform, relevant module behavior, impact
and a minimal reproducer where possible. Do not send PINs, private keys, token
credentials or unredacted production logs. Please coordinate disclosure before
publishing exploit details. No fixed response deadline is promised.

## Native code and file integrity

The native module and any optional verification component execute in the host
process and must be trusted by the application. Interface checks do not sandbox
hostile native code. Applications must satisfy documented unsafe obligations,
control module loading and handle errors without assuming that no effect occurred.

Direct file loading of a PKCS#11 module or verification engine requires an
application-approved SHA-256 reference. A mismatch or a read failure rejects the
load. Obtain that reference from a trusted deployment source; hashing an
untrusted file and accepting its digest does not establish trust. Dependencies
loaded by the native loader remain under the application's deployment policy.

On Linux, Fe11 hashes an opened file and loads through a descriptor-backed path.
Retaining the descriptor pins the inode across pathname replacement; it does not
freeze the file's contents. An in-place write to the same inode after hashing can
change the bytes loaded. The deployment must prevent concurrent modification of
native code files during loading and control who can update them. This comparison
is a file observation, not an attestation of immutable executable memory.

For exports already loaded into the process by the application, Fe11 retains
image lifetime and checks the interface. The application owns the preceding load
and its integrity policy; Fe11 performs no late integrity attestation on that route.

Security fixes and their affected versions will be documented publicly.

## Native dependency findings

The current source recipes select official OpenSSL 3.5.10. Two known findings
remain open: **CVE-2026-95690** (DTLS reassembly memory exhaustion) and
**CVE-2026-120664** (RFC 3779 path-validation CPU cost). They remain part of the
dependency inventory regardless of which APIs an application uses. This update
does not claim a clean vulnerability scan. Consumers building a different native
version must inventory and audit their actual linked dependency.

## Trust in verification and diagnostics

Choose the expected public key and verifier through a trusted channel. Verify
the engine image against an independently obtained digest. Its native code
runs in the application process and its implementation determines the
verification verdict. The [binding receipt](library/docs/how-to/key-binding.md)
describes one challenge and one admission. Enforce challenge freshness and
replay policy in the application. Reassess a key after a new admission or
context generation. Review completed signing effects before retrying.

[Diagnostic identifiers](library/docs/resources.md) support correlation in
the current runtime. They grant no authority. Restrict access to detailed
runtime inventories. A client sees its own rows and anonymous presence
indicators for other clients. Those indicators can include earlier observations.
