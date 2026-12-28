# SPDX-License-Identifier: Apache-2.0
"""Exercise both gates with each missing index and broken navigation."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from site_checks import INDEXES, check_api, check_site


class Navigation(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.api = self.root / "v/api"
        for name in INDEXES:
            path = self.api / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("<html>API</html>")
        self.write_links(self.api, INDEXES[1:])
        self.write_links(self.root, ("v/index.html", "v/api/index.html"))
        routes = ("index.html", "api/index.html", "library/docs/how-to/index.html", "verify-engine/README.html")
        for name in routes:
            if name.startswith("api/"):
                continue
            path = self.root / "v" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            prefix = "../" * (len(Path(name).parts) - 1)
            self.write_links(path.parent, [prefix + link for link in routes], path.name)
        check_site(self.root, "v")

    def write_links(self, parent, routes, filename="index.html"):
        links = "".join(f'<a href="{link}">entry</a>' for link in routes)
        (parent / filename).write_text('<nav aria-label="Documentation">' + links + '</nav>')

    def test_each_missing_index(self):
        for name in INDEXES:
            with self.subTest(index=name):
                path = self.api / name
                contents = path.read_bytes()
                path.unlink()
                self.assertRaises(ValueError, check_api, self.api)
                self.assertRaises(ValueError, check_site, self.root, "v")
                path.write_bytes(contents)

    def test_missing_api_link(self):
        self.write_links(self.api, INDEXES[2:])
        self.assertRaises(ValueError, check_api, self.api)
        self.assertRaises(ValueError, check_site, self.root, "v")

    def test_broken_guide_navigation(self):
        self.write_links(self.api.parent, ("missing.html",))
        self.assertRaises(ValueError, check_site, self.root, "v")


if __name__ == "__main__":
    unittest.main()
