# SPDX-License-Identifier: Apache-2.0
"""Exercise the packaged local harness on a fresh file-backed token per test."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from common import digest, save
from candidate_inputs import EXPECTED
from native_matrix import install

CASES = (
    "key_binding::binding_and_declaration",
    "resource_owners::admission_and_visibility",
    "resource_owners::retained_owners",
    "resource_owners::reference_aliases",
    "resource_owners::successor_visibility",
    "resource_owners::capacity_recovery",
    "resource_owners::shared_memory_ceiling",
    "resource_owners::concurrent_observation",
    "resource_owners::rotating_accounts",
    "resource_owners::deferred_session",
    "key_binding::introduction::contextual_signing",
)


def run_case(opts, binary, engine, root, name, record):
    # Imports resolve to the verified suite extracted by install().
    from process import execute, frames, erase
    from report_validation import verify_worker
    from run import environment

    recipe = json.loads(opts["recipe"].read_text())
    module = Path(recipe["module"]).resolve(strict=True)
    if digest(module) != recipe["sha256"] or any(c in str(root) for c in "\r\n#="):
        raise ValueError("invalid token inputs")
    tokens = root / "tokens"
    tokens.mkdir(mode=0o700)
    config = root / "softhsm.conf"
    config.write_text(f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n")
    env = environment(recipe, config, root)
    label = "fe11-" + secrets.token_hex(8)
    officer = bytearray(secrets.token_bytes(16))
    user = bytearray(secrets.token_hex(8), "ascii")
    wire = frames(officer, user)
    # No credential in argv, reports or CI output. Interpreter and child copies
    # are bounded by the process lifetime; destroy the isolated token on exit.
    try:
        record["stage"] = "provision"
        recipe_sha = digest(opts["recipe"])
        source = opts["source_sha256"]
        command = [str(opts["worker"].resolve()), "provision", "observer-provision", source,
                   recipe_sha, str(module), recipe["sha256"], "Legacy240", label, str(config)]
        outcome = execute(command, env, root / "provision", wire)
        verify_worker(root / "provision/stdout.raw", outcome,
                      dict(case="observer-provision", source_sha256=source,
                           recipe_sha256=recipe_sha, module_sha256=recipe["sha256"]),
                      "preparation_terminal")
        env.update(FE11_DISPOSABLE_TOKEN="yes", FE11_OWNER_MODULE=str(module), FE11_OWNER_MODULE_SHA256=recipe["sha256"],
                   FE11_OWNER_LABEL=label, FE11_BINDING_ENGINE=str(engine),
                   FE11_BINDING_ENGINE_SHA256=digest(engine), FE11_BINDING_USER_PIN=user.decode("ascii"))
        record["stage"] = "test"
        result = subprocess.run([str(binary), "--ignored", "--exact", name, "--test-threads=1"],
                                cwd=root, env=env, capture_output=True, timeout=3600)
        lines = result.stdout.decode("utf-8", "replace").splitlines()
        record.update(exit_code=result.returncode, named=lines.count(f"test {name} ... ok"),
                      single=any(line.startswith("test result: ok. 1 passed; 0 failed;") for line in lines))
        if result.returncode or record["named"] != 1 or not record["single"]:
            raise ValueError("named test did not pass exactly once")
        record["stage"] = "cleanup"
    finally:
        env.pop("FE11_BINDING_USER_PIN", None)
        for secret in wire, officer, user:
            erase(secret)


def exercise(opts, binary, engine, root, report, cases=CASES):
    for name in cases:
        row = dict(name=name, result="FAIL", stage="setup", cleaned=False)
        report["cases"].append(row)
        directory = None
        try:
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                directory = Path(tmp)
                run_case(opts, binary, engine, directory, name, row)
            if directory.exists():
                raise RuntimeError("token directory survived cleanup")
            row.update(result="PASS", stage="complete")
        except Exception as exc:
            row["error_class"] = type(exc).__name__
        finally:
            row["cleaned"] = directory is not None and not directory.exists()
            save(root / "token-contracts.json", report)
        print(name, row["result"], row["stage"], flush=True)
        if not row["cleaned"]:
            break
    return bool(cases) and len(report["cases"]) == len(cases) and all(
        row["result"] == "PASS" and row["cleaned"] for row in report["cases"])


def main():
    root = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    kit = root / "native-kit"
    opts, runtime = install(dict(rust="1.101.0", backend="file"), root)
    identity = json.loads((kit / "identity.json").read_text())
    binary = kit / "local"
    checkout = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if (identity["local"] != digest(binary) or identity["packages"] != EXPECTED
            or identity["checkout"] != checkout):
        raise ValueError("local binary and checkout do not share a composition")
    binary.chmod(0o700)
    report = dict(identity=identity, runtime=runtime["receipt"], cases=[],
                  module_sha256=json.loads(opts["recipe"].read_text())["sha256"])
    if not exercise(opts, binary, kit / "engine.so", root, report):
        raise SystemExit("token contracts incomplete")


if __name__ == "__main__":
    main()
