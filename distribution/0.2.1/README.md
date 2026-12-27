# Fe11 0.2.1 distribution

The five Cargo packages are stored in `ci/candidate/`. The composition records
both source commits and every archive member digest. Source and HTML ZIPs are
separate delivery assets; their identities are in `MANIFEST.json` and
`ASSET-SHA256SUMS`. ZIPs are not stored in Git.

From the repository root, verify repository files with:

```sh
sha256sum -c distribution/0.2.1/SHA256SUMS
```

With the three ZIPs in one directory, verify them with ASSET-SHA256SUMS.
The source ZIPs contain the identified source checkout and sealed metadata;
distribution directories are excluded to avoid recursive archive identities.
The HTML archive retains documentation for 0.1.0, 0.1.1 and 0.2.0, and adds
0.2.1/index.html and 0.2.1/api/index.html.

## Windows byte verification

The checksums describe Git/source-archive bytes. A checkout that applies
`core.autocrlf=true` can convert root text files such as `Cargo.lock` or
`SBOM.json`. Use an extracted source archive, or make a fresh clone with
`git -c core.autocrlf=false clone` before checking the sums. Do not replace the
sealed sums with hashes of a line-ending-converted checkout.
