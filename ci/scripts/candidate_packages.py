# SPDX-License-Identifier: Apache-2.0
"""Extract exact candidate packages and project only their dependency origins."""
import json
import tomllib

from candidate_inputs import COMPOSITION, MEMBERS, VERSION, archive_path, check, check_lock
from common import digest, extract, save


def prepare(job):
    check()
    packages = {}
    for name in MEMBERS:
        archive = archive_path(name)
        destination = job.root / ("standalone-" + name)
        extract(archive, destination)
        packages[name] = destination / archive.stem
    job.candidate_packages = packages
    job.candidate_cargo = ([] if COMPOSITION["mode"] == "published" else [
        "--config", "patch.crates-io.fe11-sys.path=" + json.dumps(packages["fe11-sys"].as_posix())])
    for path in packages.values():
        project_lock(job, path / "Cargo.lock")
    save(job.reports / "composition.json", COMPOSITION)
    return packages


def overrides(job, package):
    if COMPOSITION["mode"] == "published":
        return []
    lock = tomllib.loads((package / "Cargo.lock").read_text(encoding="utf-8"))
    dependencies = {row["name"] for row in lock["package"]}
    return [argument for name, path in job.candidate_packages.items()
            if name in dependencies and path != package
            for argument in ("--config", f"patch.crates-io.{name}.path=" + json.dumps(path.as_posix()))]


def project_lock(job, lockfile):
    """Preserve all package fields except candidate-member source/checksum."""
    original = lockfile.read_bytes()
    root_name = tomllib.loads((lockfile.parent / "Cargo.toml").read_text(encoding="utf-8"))["package"]["name"]
    check_lock(original, root_name)
    before = tomllib.loads(original.decode("utf-8"))
    if COMPOSITION["mode"] == "published":
        return
    sections = original.decode("utf-8").split("[[package]]")
    for i, section in enumerate(sections[1:], 1):
        if tomllib.loads(section).get("name") in MEMBERS:
            sections[i] = "".join(line for line in section.splitlines(keepends=True)
                                  if not line.startswith(("source = ", "checksum = ")))
    projected = "[[package]]".join(sections)
    after = tomllib.loads(projected)
    for row in before["package"]:
        if row["name"] in MEMBERS:
            row.pop("source", None)
            row.pop("checksum", None)
    if before != after:
        raise ValueError("Validation projection changes more than member origins")
    lockfile.with_name("Cargo.lock.packaged").write_bytes(original)
    lockfile.write_text(projected, encoding="utf-8", newline="\n")
    save(job.reports / (lockfile.parent.name + "-lock.json"), {
        "packaged": digest(lockfile.with_name("Cargo.lock.packaged")), "validation": digest(lockfile)})


def check_graph(job, metadata, root_package):
    """Check every Fe11 member Cargo selected, including transitive bindings."""
    from pathlib import Path

    for row in metadata["packages"]:
        if row["name"] not in MEMBERS:
            continue
        name = row["name"]
        if row["version"] != VERSION:
            raise ValueError("Cargo selected a different member version")
        expected = (job.candidate_packages[name] / "Cargo.toml").resolve()
        if COMPOSITION["mode"] == "candidate":
            if Path(row["manifest_path"]).resolve() != expected:
                raise ValueError("Cargo selected a different candidate package")
        elif (row.get("source") != "registry+https://github.com/rust-lang/crates.io-index"
              and Path(row["manifest_path"]).resolve() != (root_package / "Cargo.toml").resolve()):
            raise ValueError("Cargo selected a non-registry dependency")
