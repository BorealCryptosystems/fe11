# SPDX-License-Identifier: Apache-2.0
"""Exercise Cargo output selection with disposable copies of the real packages."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from candidate_inputs import EXPECTED, archive_path


class CargoOutputs(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.target = Path(temporary.name)
        self.package = self.target / "package"
        self.dry = self.package / "tmp-crate"
        self.dry.mkdir(parents=True)
        for name in EXPECTED:
            for directory in (self.package, self.dry):
                shutil.copyfile(archive_path(name), directory / archive_path(name).name)

    def compare(self, source, member):
        args = [sys.executable, "-B", str(Path(__file__).with_name("compare_packages.py")),
                str(self.target)]
        if source:
            args.extend(["--source", source])
        if member:
            args.extend(["--member", member])
        return subprocess.run(args, text=True, capture_output=True, check=False)

    def expect(self, source, member, valid):
        result = self.compare(source, member)
        if valid:
            self.assertEqual(result.returncode, 0, result.stderr)
            names = [member] if member else sorted(EXPECTED)
            self.assertEqual(result.stdout.splitlines(), [f"{n} {EXPECTED[n]}" for n in names])
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Archive comparison failed for fe11 in ", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_publication_never_falls_back_to_packaged_bytes(self):
        candidate = self.dry / archive_path("fe11").name
        for state in ("identical", "changed", "missing"):
            if state == "changed":
                with candidate.open("r+b") as f:
                    first = f.read(1)
                    f.seek(0)
                    f.write(bytes([first[0] ^ 1]))
            elif state == "missing":
                candidate.unlink()
            for member in (None, "fe11"):
                with self.subTest(state=state, member=member):
                    self.expect("publish-dry-run", member, state == "identical")
        self.expect("package", None, True)

    def test_package_never_falls_back_to_staging(self):
        candidate = self.package / archive_path("fe11").name
        for member in (None, "fe11"):
            self.expect("package", member, True)
        candidate.write_bytes(b"modified")
        for member in (None, "fe11"):
            self.expect("package", member, False)
        candidate.unlink()
        for member in (None, "fe11"):
            self.expect("package", member, False)
        self.expect("publish-dry-run", None, True)

    def expect_directory_rejection(self):
        for member in (None, "fe11"):
            result = self.compare("publish-dry-run", member)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Missing or linked Cargo output directory", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_missing_dry_run_directory(self):
        self.dry.rename(self.target / "elsewhere")
        self.expect_directory_rejection()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux preflight")
    def test_linked_dry_run_directory(self):
        other = self.target / "elsewhere"
        self.dry.rename(other)
        self.dry.symlink_to(other, target_is_directory=True)
        self.expect_directory_rejection()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux preflight")
    def test_archive_aliases(self):
        reference = archive_path("fe11").resolve()
        # Hard links require the same filesystem as the reference. Never
        # write through either alias, even when testing a rejected input.
        with tempfile.TemporaryDirectory(dir=reference.parent.parent) as root:
            self.target = Path(root)
            directory = self.target / "package"
            directory.mkdir()
            alias = directory / reference.name
            alias.hardlink_to(reference)
            self.expect("package", "fe11", False)
            alias.unlink()
            alias.symlink_to(reference)
            self.expect("package", "fe11", False)

    def test_source_is_required(self):
        result = self.compare(None, None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--source", result.stderr)


if __name__ == "__main__":
    unittest.main()
