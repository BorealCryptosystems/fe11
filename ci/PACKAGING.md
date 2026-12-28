# Candidate package composition

The five packages form one versioned source composition: `fe11`, `fe11-sys`,
`fe11-verify-engine-api`, `fe11-verify-engine` and `fe11-tests`, all at 0.3.0.
Rust 1.87 remains the minimum supported compiler. Packaging uses Cargo 1.100's
workspace packaging support; it does not change the minimum compiler version.

## Assemble the sources

Use a new staging directory outside both source checkouts. Copy the Fe11 root
`Cargo.toml`, its `Cargo.lock`, and the four workspace member directories into
that directory. Copy the matching fe11-sys repository into its `fe11-sys`
subdirectory. Add that fifth member to the staging workspace. Preserve all
workspace package metadata, profiles, features and third-party dependencies.

In the staging manifests of `library` and `fe11-tests`, project the fe11-sys
dependency to `{ version = "=0.3.0", path = "../fe11-sys" }`. Preserve any other
dependency fields. These are the only member-manifest projections. Record the
original and projected manifests and the source identities of both repositories.
The public repositories retain their separate roots.

At the staging root, package the workspace with:

```sh
cargo +1.100.0 package --workspace --no-verify --allow-dirty --locked --registry crates-io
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


## Publishing the component set

Prepare the dated changelogs, release README links and complete documentation
before sealing the packages. Check the sealed composition with the workflow's
`build_only` input on the final commit. Documentation-only changes require these
package checks; the native validation record retains its own exact source identity.

At merge time, change the root README workflow badge to `branch=main`.
Merge the reviewed sources into `main` before publishing to crates.io: relative
README links there resolve against the repository default branch. Create matching
`v0.3.0` tags in the Fe11 and Fe11-sys repositories. Attach all three ZIPs
(the Fe11 sources, Fe11-sys sources and documentation site) to the **Fe11**
repository's `v0.3.0` release, using the asset names and digests in the manifest. The Fe11-sys
release can link to its source ZIP there. ZIP assets are not stored in Git.
`distribution/0.3.0/MANIFEST.json` distinguishes repository files from downloadable
assets; its checksum files use those respective locations.

Deploy and verify the 0.3.0 site following [the hosting guide](../docs/HOSTING.md)
before exposing its links through crates.io. Check the versioned validation link
and migration guide after the tags exist. Publish in dependency order, waiting
for each version to become available from the registry:

1. `fe11-sys` (use `-p fe11-sys` in the staging workspace, with the tag in its own repository).
2. `fe11-verify-engine-api`.
3. `fe11`.
4. `fe11-verify-engine`.
5. `fe11-tests`.

After all five versions are available, perform the `mode: published` transition
described above and verify registry checksums and dependency origins. A successful
branch check does not itself create a tag, release, registry publication or Pages
deployment. Each publication operation is a separate maintainer action.

## Preparing a subsequent source update

A composition records one exact set of archives. Choose the next common
version before changing the seal. Update the version constants and package
constraints together. Build with the matching local fe11-sys checkout and
verify both source commits. A changed source cannot reuse an earlier seal.

## Verify publication bytes

Use Cargo 1.100.0 and the sealed workspace lockfile. Assemble the staging
workspace from the recorded commits and the three manifest projections
above. Keep its source tree free of Git metadata.
Run the following in that workspace. Set `FE11_CHECKOUT` to the absolute
path of the repository containing the sealed composition.

```sh
set -eu
compare="$FE11_CHECKOUT/ci/scripts/compare_packages.py"
pack_target=$(mktemp -d)
dry_target=$(mktemp -d)

CARGO_TARGET_DIR="$pack_target" cargo +1.100.0 package --workspace \
  --no-verify --allow-dirty --locked --registry crates-io
python3 -B "$compare" --source package "$pack_target"

CARGO_TARGET_DIR="$dry_target" cargo +1.100.0 publish --workspace --dry-run \
  --no-verify --allow-dirty --locked --registry crates-io
python3 -B "$compare" --source publish-dry-run "$dry_target"
```

Pass the target root to the comparator. The required source selects exactly
one directory under it.

| Source | Directory relative to the target |
|---|---|
| `package` | `package/` |
| `publish-dry-run` | `package/tmp-crate/` |

Each command needs its own new, empty target outside the staging tree.
Keep the command status, target path and all five digest lines for each
comparison. The comparator checks identity. Freshness depends on using a new
target and checking that Cargo succeeded. Stop on any error, missing file or
changed digest. Remove the temporary targets after retaining the evidence.

Cargo reconstructs each upload. Run every simulation and every upload,
including `fe11-sys`, at the root of this same Git-free staging workspace.
Keep the source files, manifest projections, workspace lockfile and Cargo
1.100.0 toolchain unchanged. A repository checkout can introduce Git
metadata into the archive.

The crates.io index evolves as each package becomes available. Cargo can
then resolve an earlier member from crates.io in place of the temporary
registry used for workspace packaging. Before proceeding, verify each
published member's registry checksum against its sealed archive. Wait if
the entry is still missing.

Compare each package's resolved dependencies with its sealed package lock.
An index refresh alone requires no new seal. Stop on a missing or additional
dependency, any change in a resolved version or checksum, any mismatch
between a published member and its sealed archive, or any failed comparison.
The registry transition must preserve the entire sealed dependency graph.

Before each upload, set `NAME` to the next package in the order above and
check its individual simulation in a new target.

```sh
set -eu
member_target=$(mktemp -d)
CARGO_TARGET_DIR="$member_target" cargo +1.100.0 publish --dry-run -p "$NAME" \
  --no-verify --allow-dirty --locked --registry crates-io
python3 -B "$compare" --source publish-dry-run --member "$NAME" "$member_target"
```

After a successful comparison and approval to publish, use a fresh target
and the identical Cargo command with only `--dry-run` removed. Verify the
registry checksum against the sealed archive before publishing a dependent.
A changed resolution requires a new seal and
qualification of the affected dependency chain. Preserve the candidate
composition before checking the published resolution with `--locked`.
