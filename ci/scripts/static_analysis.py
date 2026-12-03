# SPDX-License-Identifier: Apache-2.0
"""Check product crates with the Clippy component of the exact Rust toolchain."""
import json
import os
from common import save


def check(job):
    # Rust compiler warnings remain fatal in the preceding normal builds.
    # Here Clippy's correctness and FFI-justification gates are explicit;
    # other lint observations remain in the report, rather than being hidden.
    previous = job.env.pop("RUSTFLAGS", None)
    output = job.logs / (f"{len(job.commands):02}-clippy.log")
    status = "FAIL"
    try:
        # Clippy is an external Cargo subcommand: options before its name
        # are not forwarded to the Cargo process it starts. Keep candidate
        # dependency overrides in Clippy's arguments, before the lint separator.
        cargo = job.toolchain / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
        job.run("clippy", [cargo, "clippy", *job.candidate_cargo,
                  "--locked", "--release", "--no-deps",
                  "--message-format=json", "--lib", "-p", "fe11",
                  "-p", "fe11-verify-engine-api", "-p", "fe11-verify-engine",
                  "--", "-D", "clippy::correctness",
                  "-D", "clippy::undocumented_unsafe_blocks"])
        status = "PASS"
    finally:
        if previous is not None:
            job.env["RUSTFLAGS"] = previous
        diagnostics = []
        finished = False
        if output.exists():
            for line in output.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if message.get("reason") == "compiler-message":
                    diagnostics.append(message)
                elif message.get("reason") == "build-finished":
                    finished = message.get("success") is True
        save(job.reports / "clippy.json", {
            "rust": job.rust, "status": status if finished else "FAIL",
            "scope": ["fe11", "fe11-verify-engine-api", "fe11-verify-engine"],
            "targets": "libraries", "profile": "release",
            "dependencies_linted": False,
            "deny": ["clippy::correctness", "clippy::undocumented_unsafe_blocks"],
            "cargo_build_succeeded": finished, "diagnostics": diagnostics,
        })
    if not finished:
        raise ValueError("Clippy completion receipt missing")
