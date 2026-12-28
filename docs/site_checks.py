# SPDX-License-Identifier: Apache-2.0
"""Shared checks for the Rustdoc input and the extracted Pages tree."""
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

CRATES = ("fe11", "fe11_sys", "fe11_verify_engine_api", "fe11_verify_engine")
INDEXES = ("index.html", *(name + "/index.html" for name in CRATES))


class Links(HTMLParser):
    def __init__(self, navigation):
        super().__init__()
        self.navigation = navigation
        self.active = not navigation
        self.links = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "nav" and attributes.get("aria-label") == "Documentation":
            self.active = True
        if self.active and tag == "a":
            self.links.append(attributes.get("href") or "")

    def handle_endtag(self, tag):
        if tag == "nav" and self.navigation:
            self.active = False


def check_links(page, base, required, navigation=False):
    parser = Links(navigation)
    parser.feed(page.read_text(encoding="utf-8"))
    parser.close()
    destinations = set()
    for value in parser.links:
        url = urlsplit(value)
        path = unquote(url.path)
        target = (page.parent / path).resolve()
        if (url.scheme or url.netloc or not path or Path(path).is_absolute() or "\\" in path
                or not target.is_relative_to(base.resolve()) or not target.is_file()):
            raise ValueError(f"Invalid navigation target in {page}")
        destinations.add(target)
    if not all((base / link).resolve() in destinations for link in required):
        raise ValueError(f"Missing navigation target in {page}")


def check_api(api):
    for name in INDEXES:
        index = api / name
        if not index.is_file() or index.is_symlink() or not index.stat().st_size:
            raise ValueError(f"Missing API entry {name}")
    check_links(api / "index.html", api, INDEXES[1:])


def check_site(root, version):
    current = root / version
    check_api(current / "api")
    check_links(root / "index.html", root, [f"{version}/index.html", f"{version}/api/index.html"])
    required = ("index.html", "library/docs/how-to/index.html", "api/index.html",
                "verify-engine/README.html")
    for page in current.rglob("*.html"):
        if "api" == page.relative_to(current).parts[0]:
            continue
        check_links(page, current, required, navigation=True)
