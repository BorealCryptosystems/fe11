# SPDX-License-Identifier: Apache-2.0
"""Add a common landing page to one combined Rustdoc output directory."""
import argparse
from pathlib import Path
from site_checks import CRATES, check_api


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory.resolve(strict=True)
    entries = "".join(f'<li><a href="{name}/index.html">{name}</a></li>' for name in CRATES)
    with (directory / "index.html").open("x", encoding="utf-8") as page:
        page.write('<!doctype html><html lang="en"><meta charset="utf-8">'
                   '<title>Fe11 0.3.0 API reference</title><h1>Fe11 0.3.0 API reference</h1>'
                   f'<ul>{entries}</ul></html>')
    check_api(directory)


if __name__ == "__main__":
    main()
