"""Archive rejection checks only; fixtures are not usable core libraries."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core_prebuilt import verified_archive


class OfficialCoreArchiveBoundary(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def fixture(self, names=("arm/libbox.aar",)):
        path = self.root / "synthetic-fixture.zip"
        with warnings.catch_warnings(), zipfile.ZipFile(path, "w") as archive:
            warnings.simplefilter("ignore", UserWarning)
            for name in names:
                archive.writestr(name, b"synthetic fixture, not an AAR")
        return path, {"size_bytes": path.stat().st_size,
                      "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    def test_exact_bytes_are_required_before_decoding(self):
        path, record = self.fixture()
        with verified_archive(path, record) as archive:
            self.assertEqual(archive.namelist(), ["arm/libbox.aar"])
        value = bytearray(path.read_bytes())
        value[-1] ^= 1
        path.write_bytes(value)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            with verified_archive(path, record):
                self.fail("Changed dependency bytes were accepted")

    def test_wrong_size_fails_before_decode(self):
        path, record = self.fixture()
        record["size_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "size"):
            with verified_archive(path, record):
                self.fail("Wrong size was accepted")

    def test_archive_symlink_is_rejected(self):
        path, record = self.fixture()
        link = self.root / "input.zip"
        link.symlink_to(path.name)
        with self.assertRaises(ValueError):
            with verified_archive(link, record):
                self.fail("Archive link was accepted")

    def test_traversal_is_rejected_even_with_matching_fixture_digest(self):
        path, record = self.fixture(("../outside",))
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            with verified_archive(path, record):
                self.fail("Traversal was accepted")

    def test_duplicate_members_are_rejected(self):
        path, record = self.fixture(("arm/libbox.aar", "arm/libbox.aar"))
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            with verified_archive(path, record):
                self.fail("Ambiguous archive was accepted")


if __name__ == "__main__":
    unittest.main()
