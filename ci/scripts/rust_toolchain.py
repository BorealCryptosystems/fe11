# SPDX-License-Identifier: Apache-2.0
"""Install exact official Rust components without altering the host toolchain."""
import hashlib
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tomllib
import urllib.request
from common import digest, save


# Release manifest identities; component hashes are read only after this check.
MANIFEST_SHA256 = {
    "1.101.0": "b750ac42a1da37e4f7cb272b27926dccfd7832a5c502ec5706a4bb9c6e1f441f",
    "1.87.0": "2949b5ea91e3f9c45e75ff2fc6cfc7776616c693ab599ed43abc2120b7522415",
    "1.100.0": "3051e859570f64a8c5acb9d09e87425db52c7d97287c67e8f6d57d7d34ef9258",
}


def install(job, *, clippy=False):
    target = "x86_64-pc-windows-msvc" if os.name == "nt" else "x86_64-unknown-linux-gnu"
    url = f"https://static.rust-lang.org/dist/channel-rust-{job.rust}.toml"
    timeout = 3600 if job.github else job.remaining()
    with urllib.request.urlopen(url, timeout=timeout) as stream:
        raw = stream.read()
    expected = MANIFEST_SHA256[job.rust]
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("Rust manifest checksum mismatch")
    manifest = tomllib.loads(raw.decode("utf-8"))
    prefix = job.root / "rust"
    prefix.mkdir()
    receipts = []
    components = ("rustc", "cargo", "rust-std") + (("clippy-preview",) if clippy else ())
    for name in components:
        package = manifest["pkg"][name]["target"][target]
        if not package["available"]:
            raise ValueError("Rust component unavailable")
        archive = job.root / (name + ".tar.xz")
        job.fetch(package["xz_url"], archive, package["xz_hash"])
        with tarfile.open(archive) as source:
            for member in source:
                parts = PurePosixPath(member.name).parts
                if len(parts) < 3 or parts[1] not in (name, name + "-" + target):
                    continue
                if parts[-1] == "manifest.in":
                    continue
                destination = (prefix / Path(*parts[2:])).resolve()
                if not destination.is_relative_to(prefix) or not (member.isdir() or member.isfile()):
                    raise ValueError("invalid Rust archive entry")
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(source.extractfile(member).read())
                    if os.name != "nt":
                        destination.chmod(member.mode & 0o777)
        receipts.append({"component": name, "url": package["xz_url"], "sha256": package["xz_hash"]})
        archive.unlink()
    suffix = ".exe" if os.name == "nt" else ""
    job.toolchain = prefix
    job.env.update(PATH=str(prefix / "bin") + os.pathsep + job.env["PATH"],
                   RUSTC=str(prefix / "bin" / ("rustc" + suffix)),
                   RUSTDOC=str(prefix / "bin" / ("rustdoc" + suffix)))
    versions = {}
    tools = ("rustc", "cargo", "rustdoc") + (("cargo-clippy", "clippy-driver") if clippy else ())
    for name in tools:
        binary = prefix / "bin" / (name + suffix)
        text = subprocess.check_output([str(binary), "-Vv" if name == "rustc" else "--version"], env=job.env, text=True)
        versions[name] = {"version": text.strip(), "sha256": digest(binary)}
    if "release: " + job.rust not in versions["rustc"]["version"]:
        raise ValueError("wrong compiler version")
    save(job.reports / "toolchain.json", {"manifest_url": url, "manifest_sha256": expected,
                                          "target": target, "components": receipts, "tools": versions})
