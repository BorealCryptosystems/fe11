# Fe11 0.2.0 candidate artifacts

The five Cargo packages are in `ci/candidate/`. This directory contains the source archives and the complete HTML documentation site. `ci/candidate/composition.json` identifies the source commits and packaged files; `docs/site-manifest.json` identifies the documentation ZIP.

The source ZIPs preserve the reviewed source snapshot before Git sealing. They contain the current library sources and documentation; the branch additionally records the final commit identities and artifact manifests. Use the branch checkout for the sealed candidate configuration.

No version tag or release is associated with this candidate. Run `sha256sum -c distribution/0.2.0/SHA256SUMS` from the repository root to verify the listed files.
