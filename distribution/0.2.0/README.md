# Fe11 0.2.0 distribution

The five Cargo packages are stored in `ci/candidate/`. Their composition records
source commit identities and per-file SHA-256 hashes.

Source archives and the complete HTML documentation site are downloadable assets
of the [v0.2.0 release](https://github.com/BorealCryptosystems/fe11/releases/tag/v0.2.0).
The ZIP files are attached to the release, rather than stored in Git.
`MANIFEST.json` lists repository paths separately from release download URLs.

From the repository root, verify the repository files with:

```sh
sha256sum -c distribution/0.2.0/SHA256SUMS
```

Download the three ZIP assets into one directory, then verify them there using
`ASSET-SHA256SUMS` from this directory. Asset names in that file are relative to
the download directory. The source ZIPs contain the source checkout plus the
sealed package and site metadata; the distribution manifests themselves are
excluded to avoid self-referential archive hashes.

The documentation site contains versions 0.1.0, 0.1.1 and 0.2.0. Its current entry
is `0.2.0/index.html`; the API reference is under `0.2.0/api/`.
