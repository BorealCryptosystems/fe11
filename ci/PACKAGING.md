# Candidate package composition

The five packages form one versioned source composition: `fe11`, `fe11-sys`,
`fe11-verify-engine-api`, `fe11-verify-engine` and `fe11-tests`, all at 0.2.0.
Rust 1.81 remains the minimum supported compiler. Packaging uses Cargo 1.100's
workspace packaging support; it does not change the minimum compiler version.

## Assemble the sources

Use a new staging directory outside both source checkouts. Copy the Fe11 root
`Cargo.toml`, its `Cargo.lock`, and the four workspace member directories into
that directory. Copy the matching fe11-sys repository into its `fe11-sys`
subdirectory. Add that fifth member to the staging workspace. Preserve all
workspace package metadata, profiles, features and third-party dependencies.

In the staging manifests of `library` and `fe11-tests`, project the fe11-sys
dependency to `{ version = "=0.2.0", path = "../fe11-sys" }`. Preserve any other
dependency fields. These are the only member-manifest projections. Record the
original and projected manifests and the source identities of both repositories.
The public repositories retain their separate roots.

At the staging root, package the workspace with:

```sh
cargo +1.100.0 package --workspace --no-verify
```

The resulting `Cargo.toml.orig` files retain the staging projections. The
normalized manifests retain exact registry versions without those paths. Use
these same archives for acceptance and publication; do not replace them with
packages assembled by a different recipe after acceptance.

## Seal before CI

Copy the five resulting archives into `ci/candidate`. Fill `composition.json`
with the actual archive SHA-256 and the complete archive-member SHA-256 map
under each package's `files` field. Include generated manifests and lockfiles
in that map. Record the source commits and projected manifest identities in
the composition. Set `state` to `sealed` only after these checks; a pending
composition is deliberately unusable by the build jobs.

The input check compares every packaged source file of the four Fe11 members
with the checkout, compares the two allowed manifest projections, and checks
the exact file inventory and archive identity of every member. The fe11-sys
inventory comes from its separately identified source checkout. After filling
the composition, verify both recorded commits and all packaged source files,
including fe11-sys, before admitting the seal:

```sh
python ci/scripts/candidate_inputs.py --sys-source /absolute/path/to/fe11-sys
```

Keep that result with the composition. It must report `source_commits_checked:
true`. The root `Cargo.toml` and `Cargo.lock`, the four member directories, and
the sys checkout must match their recorded commits, with no untracked source files. A later CI checkout can add the sealed
composition without changing those member sources. Hosted input checks compare
the four members with that checkout and all five archives with the sealed hashes.

Before publication use `mode: candidate`. The runner extracts the five exact
archives and patches only those package names to their extracted directories.
It preserves each packaged lockfile and records a validation projection whose
only permitted changes are the source/checksum fields of those five members.
Versions and third-party dependency records remain unchanged. Cargo metadata
must resolve the tested packages to the extracted composition.

After publication, `mode: published` uses registry dependencies without local
patches. Verify registry checksums against the accepted composition before
changing mode and retain both records. Also prepare a published-mode workspace
lockfile: the candidate workspace's path-origin fe11-sys entry must acquire its
actual registry source and accepted checksum. Workspace members remain local
members. Preserve the candidate lockfile and compare the two parsed package
graphs: only those origin/checksum fields may differ; versions and third-party
records must match. Validate the published-mode resolution with `--locked`
before admitting that mode. Do not rewrite the accepted archives or their locks.
The extracted package under examination is still the root of each standalone
build; every other Fe11 member it selects must come from the registry. A source,
version, archive or resolution mismatch is an error; an older published package
is never a fallback.

The packaging check must establish that all five Cargo 1.100 archives contain
their locks and that every registry dependency checksum identifies the sibling
archive in the composition. These are acceptance conditions to observe on the
actual packages, not results inferred from the source recipe. Missing locks or
a different Cargo resolution stop packaging admission; they do not authorize
relaxing the checks or changing dependency versions.

Compilation, public-contract execution and native acceptance are separate
results. Sealing the source composition alone establishes none of them.
