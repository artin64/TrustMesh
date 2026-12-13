import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from app.core.filetype import UnsupportedFileType, detect_file_type, parse_allowed, ALL_KINDS
from app.core.hashing import EmptyFile, FileTooLarge, HEAD_BYTES, hash_and_copy

PDF = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
JPG = b"\xff\xd8\xff\xe0" + b"\x00" * 32
ALL = ALL_KINDS


class Sha256(unittest.TestCase):
    def test_known_vector(self):
        r = hash_and_copy(io.BytesIO(b"abc").read, None, 100)
        self.assertEqual(r.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(r.size, 3)

    def test_matches_hashlib_across_chunk_boundaries_and_copies_bytes(self):
        data = bytes(range(256)) * (4 * 1024 * 1024 // 256) + b"tail"
        out = io.BytesIO()
        r = hash_and_copy(io.BytesIO(data).read, out, len(data))
        self.assertEqual(r.sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(out.getvalue(), data)
        self.assertEqual(r.head, data[:HEAD_BYTES])

    def test_limit_and_empty(self):
        with self.assertRaises(FileTooLarge):
            hash_and_copy(io.BytesIO(b"x" * 11).read, None, 10)
        self.assertEqual(hash_and_copy(io.BytesIO(b"x" * 10).read, None, 10).size, 10)
        with self.assertRaises(EmptyFile):
            hash_and_copy(io.BytesIO(b"").read, None, 10)

    def test_single_changed_byte_changes_hash(self):
        a = hash_and_copy(io.BytesIO(PDF).read, None, 1000).sha256
        b = hash_and_copy(io.BytesIO(PDF.replace(b"1.7", b"1.8")).read, None, 1000).sha256
        self.assertNotEqual(a, b)


class FileType(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def detect(self, head, name, allowed=ALL, path=None):
        return detect_file_type(head, path, name, allowed)

    def reject(self, head, name, code, allowed=ALL, path=None):
        with self.assertRaises(UnsupportedFileType) as ctx:
            self.detect(head, name, allowed, path)
        self.assertEqual(ctx.exception.code, code)

    def ooxml(self, name, members):
        p = self.tmp / name
        with zipfile.ZipFile(p, "w") as zf:
            for m in members:
                zf.writestr(m, "<x/>")
        return p

    def test_allowed_types(self):
        self.assertEqual(self.detect(PDF, "report.PDF").mime, "application/pdf")
        self.assertEqual(self.detect(PNG, "shot.png").kind, "png")
        self.assertEqual(self.detect(JPG, "a.jpeg").kind, "jpeg")
        self.assertEqual(self.detect(b"timestamp,src,dst\n1,a,b\n", "x.csv").kind, "text")
        self.assertEqual(self.detect(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20, "cap.pcap").kind, "pcap")
        self.assertEqual(self.detect(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20, "cap.pcapng").kind, "pcapng")

    def test_ooxml_documents(self):
        p = self.ooxml("a.docx", ["[Content_Types].xml", "word/document.xml"])
        self.assertEqual(self.detect(p.read_bytes()[:64], "a.docx", path=p).kind, "docx")
        p2 = self.ooxml("b.xlsx", ["[Content_Types].xml", "xl/workbook.xml"])
        self.assertEqual(self.detect(p2.read_bytes()[:64], "b.xlsx", path=p2).kind, "xlsx")

    def test_plain_zip_and_fake_docx_rejected(self):
        p = self.ooxml("plain.zip", ["a.txt"])
        self.reject(p.read_bytes()[:64], "plain.zip", "extension_not_allowed")
        self.reject(p.read_bytes()[:64], "evil.docx", "unrecognised_content", path=p)

    def test_zip_with_too_many_entries_rejected(self):
        p = self.tmp / "many.docx"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("[Content_Types].xml", "<x/>")
            zf.writestr("word/document.xml", "<x/>")
            for i in range(10_001):
                zf.writestr(f"f{i}", "")
        self.reject(p.read_bytes()[:64], "many.docx", "unrecognised_content", path=p)

    def test_extension_must_match_content(self):
        self.reject(PNG, "report.pdf", "extension_mismatch")
        self.reject(PDF, "photo.png", "extension_mismatch")

    def test_executables_and_scripts_rejected_even_with_innocent_names(self):
        self.reject(b"MZ\x90\x00" + b"\x00" * 60, "setup.pdf", "unrecognised_content")
        self.reject(b"\x7fELF\x02\x01\x01", "tool.txt", "unrecognised_content")
        self.reject(b"#!/bin/sh\nrm -rf /\n", "notes.txt", "unrecognised_content")

    def test_binary_masquerading_as_text_rejected(self):
        self.reject(b"hello\x00world", "x.txt", "unrecognised_content")
        self.reject(b"\xff\xfe\x00\x01" * 8, "x.log", "unrecognised_content")

    def test_unknown_or_missing_extension_rejected(self):
        self.reject(PDF, "report", "extension_not_allowed")
        self.reject(PDF, "report.exe", "extension_not_allowed")
        self.reject(PDF, "report.pdf.exe", "extension_not_allowed")

    def test_deployment_allow_list_is_enforced(self):
        self.reject(PNG, "a.png", "type_not_allowed", allowed={"pdf"})

    def test_parse_allowed(self):
        self.assertEqual(parse_allowed("pdf, PNG"), {"pdf", "png"})
        with self.assertRaises(ValueError):
            parse_allowed("pdf,exe")


if __name__ == "__main__":
    unittest.main()
