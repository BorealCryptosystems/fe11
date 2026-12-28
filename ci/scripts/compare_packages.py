# SPDX-License-Identifier: Apache-2.0
"""Refuse publication preparation when the actual Cargo bytes differ."""
import argparse
from pathlib import Path

from candidate_inputs import EXPECTED, archive_path, sealed
from common import digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--member", choices=sorted(EXPECTED))
    args = parser.parse_args()
    sealed()
    # Cargo 1.100 promotes the package output after "package". A workspace
    # publish dry run leaves the upload candidates under tmp-crate instead.
    directory = args.package
    if (directory / "tmp-crate").is_dir() and not any(directory.glob("*.crate")):
        directory = directory / "tmp-crate"
    for name in sorted(EXPECTED) if args.member is None else [args.member]:
        reference = archive_path(name)
        rebuilt = directory / reference.name
        if (not rebuilt.is_file() or rebuilt.is_symlink() or rebuilt.samefile(reference)
                or digest(rebuilt) != EXPECTED[name] or digest(reference) != EXPECTED[name]):
            raise SystemExit(f"Archive comparison failed for {name}")
        print(name, EXPECTED[name])


if __name__ == "__main__":
    main()
