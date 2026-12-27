# SPDX-License-Identifier: Apache-2.0
"""Public CI entry point. Each invocation owns a new, isolated working directory."""
import argparse
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

# A clean checkout is an input invariant. Importing this driver's local modules
# must not create untracked __pycache__ files in that checkout.
sys.dont_write_bytecode = True
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or later is required")

from common import Job, diagnostic, digest, save
import documentation
import public_contracts
import native
import rust_toolchain
import candidate_packages
import static_analysis
from candidate_inputs import VERSION, EXPECTED



def identity(job):
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=job.repository, text=True).strip()
    expected = os.environ.get("FE11_EXPECTED_COMMIT", checkout)
    if job.github and not os.environ.get("FE11_EXPECTED_COMMIT"):
        raise ValueError("expected checkout missing")
    if checkout != expected or not re.fullmatch(r"[a-f0-9]{40}", checkout):
        raise ValueError("checkout identity mismatch")
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], cwd=job.repository).strip():
        raise ValueError("checkout must be clean")
    value = {"checkout": checkout, "event_sha": os.environ.get("GITHUB_SHA"),
             "base_sha": os.environ.get("FE11_BASE_COMMIT"), "event": os.environ.get("GITHUB_EVENT_NAME", "local"),
             "cargo_lock_sha256": digest(job.repository / "Cargo.lock"),
             "python": sys.version, "system": platform.system(), "release": platform.release(), "machine": platform.machine(),
             "runner_image": os.environ.get("ImageOS"), "runner_image_version": os.environ.get("ImageVersion")}
    if sys.platform.startswith("linux"):
        value["system_packages"] = subprocess.check_output(["dpkg-query", "-W", "-f=${Package}=${Version}\n",
            "build-essential", "autoconf", "automake", "libtool", "pkg-config", "libssl-dev", "perl", "python3", "git"], text=True).splitlines()
    save(job.reports / "identity.json", value)


def standalone_sys(job):
    source = job.candidate_packages["fe11-sys"]
    manifest = str(source / "Cargo.toml")
    cargo = job.toolchain / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    for action in ("build", "doc"):
        job.run("standalone-sys-" + action, [cargo, action, "--manifest-path", manifest, "--locked", "--release",
                  *(["--no-deps"] if action == "doc" else [])])
    job.run("standalone-sys-doctest", [cargo, "test", "--manifest-path", manifest, "--locked", "--release", "--doc"])
    save(job.reports / "sys.json", {"version": VERSION, "crate_sha256": EXPECTED["fe11-sys"],
        "cargo_lock_sha256": digest(source / "Cargo.lock"), "standalone": True})


def build(job):
    native.build(job)
    job.cargo("core-and-api", "build", "--locked", "--release", "-p", "fe11", "-p", "fe11-verify-engine-api")
    job.cargo("public-examples", "build", "--locked", "--release", "-p", "fe11", "--examples")
    job.cargo("verification-engine", "build", "--locked", "--release", "-p", "fe11-verify-engine")
    native.inspect(job)
    static_analysis.check(job)
    standalone_sys(job)
    documentation.check(job)
    public_contracts.validate(job)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "native-kit"))
    parser.add_argument("--rust", choices=("1.87.0", "1.100.0", "1.101.0"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    if not args.root.is_absolute():
        parser.error("root must be absolute")
    job = Job(Path(__file__).resolve().parents[2], args.root, args.rust)
    status = "FAIL"
    cause = "none"
    try:
        identity(job)
        candidate_packages.prepare(job)
        native.msvc(job)
        rust_toolchain.install(job, clippy=args.mode == "build")
        if args.mode == "native-kit":
            native.build(job)
            job.cargo("verification-engine", "build", "--locked", "--release", "-p", "fe11-verify-engine")
            native.inspect(job)
            job.run("unpack-checkout-inputs", [sys.executable, "-B",
                    job.repository / "fe11-tests/tests/driver/fixture_archive.py", "unpack"])
            public_contracts.check_packages(job, public_contracts.ARCHIVES,
                public_contracts.test_sources(job.repository / "fe11-tests/tests"), native_only=True)
        else:
            build(job)
        status = "PASS"
        return 0
    except (Exception, KeyboardInterrupt) as error:
        # Local paths and raw traces stay private. Hosted jobs use public inputs
        # and disposable runner paths; report the exception type/message there,
        # bounded and prefixed like command diagnostics. No token PIN is passed
        # to this Python driver or included in its exceptions.
        import traceback
        (job.logs / "failure.txt").write_text(traceback.format_exc(), encoding="utf-8")
        cause = "cancelled" if isinstance(error, KeyboardInterrupt) else (
            "timeout" if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)) else "execution")
        if job.github:
            diagnostic(type(error).__name__ + ": " + str(error))
        print("CI job failed; inspect the failing step's console diagnostic." if job.github else
              "CI job failed; inspect private-logs locally.", file=sys.stderr)
        return 1
    finally:
        save(job.reports / "summary.json", {"mode": args.mode, "rust": args.rust, "status": status, "cause": cause})


if __name__ == "__main__":
    sys.exit(main())
