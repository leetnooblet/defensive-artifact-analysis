import hashlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from static_triage import redact, triage  # noqa: E402


class StaticTriageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_text_hash_redaction_and_no_modification(self):
        data = b"hello defensive world\npassword=do-not-show\nhttps://example.invalid/x\n"
        path = self.write("note.txt", data)
        before = path.read_bytes()
        result = triage(path)
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertIn("mostly printable text hint", result["type_hints"])
        joined = " ".join(item["text"] for item in result["strings"])
        self.assertNotIn("do-not-show", joined)
        self.assertIn("hxxps://", joined)
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse(result["safety"]["artifact_executed"])

    def test_utf16_and_string_limits(self):
        data = "portable runtime".encode("utf-16le") + b"\x00" + b"alpha beta gamma"
        result = triage(self.write("strings.bin", data), max_strings=1)
        self.assertEqual(len(result["strings"]), 1)
        self.assertTrue(result["strings_truncated"])

    def test_minimal_pe_and_dotnet_directory(self):
        data = bytearray(512)
        data[0:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 128)
        data[128:132] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", data, 132, 0x8664, 1, 0, 0, 0, 240, 0x2000)
        optional = 152
        struct.pack_into("<H", data, optional, 0x20B)
        clr = optional + 112 + 14 * 8
        struct.pack_into("<II", data, clr, 0x2000, 72)
        section = optional + 240
        data[section : section + 5] = b".text"
        struct.pack_into("<IIII", data, section + 8, 16, 0x1000, 512, 0)
        result = triage(self.write("sample.dll", bytes(data)))
        self.assertEqual(result["pe"]["machine"], "x86-64")
        self.assertTrue(result["pe"]["dll_hint"])
        self.assertTrue(result["pe"]["dotnet_clr_directory_present"])
        self.assertEqual(result["pe"]["sections"][0]["name"], ".text")

    def test_zip_listing_without_extraction(self):
        path = self.root / "bundle.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("docs/readme.txt", "harmless")
            archive.writestr("../escape.txt", "harmless")
        result = triage(path)
        self.assertEqual(result["archive"]["entry_count"], 2)
        self.assertTrue(result["archive"]["warnings"])
        self.assertFalse((self.root / "docs").exists())
        self.assertFalse(result["safety"]["archive_extracted"])

    def test_refuses_symlink_and_oversize(self):
        path = self.write("real.bin", b"12345")
        link = self.root / "link.bin"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            triage(link)
        with self.assertRaises(ValueError):
            triage(path, max_file_bytes=4)

    def test_redact_bearer(self):
        self.assertEqual(redact("Bearer abcdefghijklmnop"), "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
