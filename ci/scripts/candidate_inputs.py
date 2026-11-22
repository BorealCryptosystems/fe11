# SPDX-License-Identifier: Apache-2.0
"""Check a sealed five-package composition before any candidate build."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
ARCHIVES = ROOT / "ci/candidate"
VERSION = "0.2.0"
MEMBERS = {"fe11": "library", "fe11-tests": "fe11-tests",
           "fe11-verify-engine-api": "verify-engine-api",
           "fe11-verify-engine": "verify-engine", "fe11-sys": None}
COMPOSITION = json.loads((ARCHIVES / "composition.json").read_text(encoding="utf-8"))
EXPECTED = {name: COMPOSITION["packages"][name]["sha256"] for name in MEMBERS}
LIBRARY, SUITE = EXPECTED["fe11"], EXPECTED["fe11-tests"]


def sealed():
    commits = COMPOSITION.get("source_commits", {})
    if (set(commits) != {"fe11", "fe11-sys"}
            or any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{40}", value) for value in commits.values())):
        raise ValueError("Source commits are missing from the sealed composition")
    for package in COMPOSITION["packages"].values():
        files = package.get("files", {})
        if not {"Cargo.toml", "Cargo.toml.orig", "Cargo.lock"} <= files.keys():
            raise ValueError("Sealed manifest and lock identities are missing")
        if any(not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value) for value in files.values()):
            raise ValueError("Invalid sealed file identity")
    if (COMPOSITION.get("state") != "sealed" or COMPOSITION.get("version") != VERSION
            or COMPOSITION.get("mode") not in {"candidate", "published"}
            or set(COMPOSITION["packages"]) != set(MEMBERS)
            or any(not isinstance(h, str) or not re.fullmatch(r"[a-f0-9]{64}", h)
                   for h in EXPECTED.values())):
        raise ValueError("Package composition is not sealed for this version")


def archive_path(name):
    sealed()
    return ARCHIVES / f"{name}-{VERSION}.crate"


def original_manifest(data, source, name):
    actual = tomllib.loads(data.decode("utf-8"))
    expected = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))
    # Only these two path projections are needed in the flat packaging workspace.
    if name in {"fe11", "fe11-tests"}:
        section = "dependencies" if name == "fe11" else "dev-dependencies"
        dependency = expected[section]["fe11-sys"]
        if isinstance(dependency, str):
            dependency = {"version": dependency}
            expected[section]["fe11-sys"] = dependency
        dependency["path"] = "../fe11-sys"
    if actual != expected:
        raise ValueError(f"Unexpected packaging manifest projection: {name}")


def check_lock(data, root_name):
    """Only exact members may change origin in the validation projection."""
    for row in tomllib.loads(data.decode("utf-8"))["package"]:
        if row["name"] not in MEMBERS:
            continue
        if row["version"] != VERSION:
            raise ValueError("Mixed Fe11 versions in packaged resolution")
        source = row.get("source")
        if COMPOSITION["mode"] == "published" and row["name"] != root_name and source is None:
            raise ValueError("Published dependency has no registry origin")
        if source is not None and (source != "registry+https://github.com/rust-lang/crates.io-index"
                                  or row.get("checksum") != EXPECTED[row["name"]]):
            raise ValueError("Packaged resolution selects a different member archive")


def check_source_commit(source, commit, paths):
    """At sealing, compare both source checkouts with their recorded commits."""
    subprocess.run(["git", "diff", "--no-ext-diff", "--quiet", commit, "--", *paths],
                   cwd=source, check=True)
    extra = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "--", *paths],
                                    cwd=source)
    if extra.strip():
        raise ValueError("Untracked source files are outside the recorded source commit")


def check(sys_source=None):
    sealed()
    if sys_source is not None:
        sys_source = sys_source.resolve()
        check_source_commit(ROOT, COMPOSITION["source_commits"]["fe11"],
                            ["Cargo.toml", "Cargo.lock",
                             *[path for path in MEMBERS.values() if path is not None]])
        check_source_commit(sys_source, COMPOSITION["source_commits"]["fe11-sys"], ["."])
    results = {}
    for name, expected in EXPECTED.items():
        path = archive_path(name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Unexpected candidate archive: {name}")
        source = ROOT / MEMBERS[name] if MEMBERS[name] else sys_source
        files = {}
        with tarfile.open(path) as archive:
            for entry in archive:
                relative = PurePosixPath(entry.name).relative_to(path.stem)
                key = relative.as_posix()
                if (not entry.isfile() or ".." in relative.parts or "\\" in key
                        or ":" in key or key in files):
                    raise ValueError(f"Unexpected member: {entry.name}")
                data = archive.extractfile(entry).read()
                files[key] = hashlib.sha256(data).hexdigest()
                if key == "Cargo.toml":
                    package = tomllib.loads(data.decode("utf-8"))["package"]
                    if (package["name"] != name or package["version"] != VERSION
                            or package["rust-version"] != "1.81"):
                        raise ValueError("Normalized package metadata differs")
                if key == "Cargo.lock":
                    check_lock(data, name)
                if source is None or key in {".cargo_vcs_info.json", "Cargo.toml", "Cargo.lock"}:
                    continue
                if key == "Cargo.toml.orig":
                    original_manifest(data, source, name)
                elif (source / relative).read_bytes() != data:
                    raise ValueError(f"Checkout differs from candidate: {name}/{relative}")
        if files != COMPOSITION["packages"][name].get("files"):
            raise ValueError(f"Packaged file inventory differs: {name}")
        results[name] = {"sha256": expected, "members": len(files), "bytes": path.stat().st_size}
    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sys-source", type=Path,
                        help="also verify both source commits when sealing the composition")
    args = parser.parse_args()
    print(json.dumps({"packages": check(args.sys_source),
                      "source_commits_checked": args.sys_source is not None}, indent=2))
