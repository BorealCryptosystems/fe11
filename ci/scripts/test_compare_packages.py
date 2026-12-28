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

    def test_missing_package_cannot_use_staging_copy(self):
        (self.package / archive_path("fe11").name).unlink()
        self.expect("package", None, False)
        self.expect("publish-dry-run", None, True)

    def test_source_is_required(self):
        result = self.compare(None, None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--source", result.stderr)


if __name__ == "__main__":
    unittest.main()
