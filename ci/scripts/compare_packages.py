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
    for name in sorted(EXPECTED) if args.member is None else [args.member]:
        reference = archive_path(name)
        rebuilt = args.package / reference.name
        if (rebuilt.is_symlink() or rebuilt.samefile(reference)
                or digest(rebuilt) != EXPECTED[name] or digest(reference) != EXPECTED[name]):
            raise SystemExit(f"Archive comparison failed for {name}")
        print(name, EXPECTED[name])


if __name__ == "__main__":
    main()
