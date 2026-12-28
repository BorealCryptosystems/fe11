# SPDX-License-Identifier: Apache-2.0
"""Check outputs from one explicit Cargo operation against the sealed archives."""
import argparse
from pathlib import Path

from candidate_inputs import EXPECTED, archive_path, sealed
from common import digest


def linked(path):
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def output_directory(target, source):
    # Cargo 1.100 retains staging copies even after a successful package.
    # The operation, never the presence of other archives, selects the input.
    directory = target / "package"
    paths = [target, directory]
    if source == "publish-dry-run":
        directory = directory / "tmp-crate"
        paths.append(directory)
    for path in paths:
        if linked(path) or not path.is_dir():
            raise SystemExit(f"Missing or linked Cargo output directory: {path}")
    return directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path, help="fresh CARGO_TARGET_DIR used by the command")
    parser.add_argument("--source", required=True, choices=("package", "publish-dry-run"))
    parser.add_argument("--member", choices=sorted(EXPECTED))
    args = parser.parse_args()
    sealed()
    directory = output_directory(args.target, args.source)
    names = sorted(EXPECTED) if args.member is None else [args.member]
    for name in names:
        reference = archive_path(name)
        rebuilt = directory / reference.name
        if (linked(rebuilt) or not rebuilt.is_file() or linked(reference)
                or not reference.is_file() or rebuilt.samefile(reference)
                or digest(rebuilt) != EXPECTED[name] or digest(reference) != EXPECTED[name]):
            raise SystemExit(f"Archive comparison failed for {name} in {directory}")
    for name in names:
        print(name, EXPECTED[name])


if __name__ == "__main__":
    main()
