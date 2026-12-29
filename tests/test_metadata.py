"""Tests for labgate.metadata."""

from __future__ import annotations

from pathlib import Path
import re
import struct
import unittest
import zlib

from labgate import __version__
from labgate.metadata import (
    scan_jpeg_metadata,
    scan_pdf_metadata,
    scan_png_metadata,
)


def _join(*parts: str) -> str:
    return "".join(parts)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _build_png(extra_chunks: list[bytes]) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    iend = _png_chunk(b"IEND", b"")
    return sig + ihdr + b"".join(extra_chunks) + iend


def _build_tiff_ifd(
    entries: list[tuple[int, int, bytes]], *, endian: str = "<"
) -> bytes:
    header_magic = b"II" if endian == "<" else b"MM"
    tiff_header = header_magic + struct.pack(endian + "HI", 42, 8)
    count_bytes = struct.pack(endian + "H", len(entries))
    ifd_size = 2 + len(entries) * 12 + 4
    data_area_offset = 8 + ifd_size
    records = bytearray()
    data_area = bytearray()

    for tag, field_type, raw_val in entries:
        val_len = len(raw_val)
        if val_len <= 4:
            padded = raw_val + b"\x00" * (4 - val_len)
            records += struct.pack(endian + "HHI", tag, field_type, val_len) + padded
        else:
            offset = data_area_offset + len(data_area)
            records += struct.pack(endian + "HHII", tag, field_type, val_len, offset)
            data_area += raw_val

    next_ifd = struct.pack(endian + "I", 0)
    return tiff_header + count_bytes + bytes(records) + next_ifd + bytes(data_area)


def _build_jpeg(segments: list[tuple[int, bytes]]) -> bytes:
    out = bytearray(b"\xff\xd8")
    for marker, payload in segments:
        out += bytes([0xFF, marker])
        out += struct.pack(">H", len(payload) + 2)
        out += payload
    out += b"\xff\xd9"
    return bytes(out)


class PdfMetadataTests(unittest.TestCase):
    def test_pdf_author_leak_detected(self) -> None:
        pdf = b"%PDF-1.7\n1 0 obj\n<< /Author (Alice Example) /Creator (DocWriter) >>\nendobj\n"
        findings = scan_pdf_metadata(pdf, "paper.pdf")
        cats = [f.category for f in findings]
        self.assertEqual(cats.count("pdf_metadata_author"), 2)

    def test_pdf_clean_nirry_identity_passes(self) -> None:
        pdf = b"%PDF-1.7\n1 0 obj\n<< /Author (Nirry) /Creator (Nirry Labs) /Producer (ReportTool) /Title (Study 01) >>\nendobj\n"
        self.assertEqual(scan_pdf_metadata(pdf, "clean.pdf"), [])

    def test_pdf_producer_and_title_path_leak_detected(self) -> None:
        leak_path = _join("/", "Users", "/alice/report.docx")
        pdf = (
            b"%PDF-1.7\n<< /Author (Nirry) /Producer ("
            + leak_path.encode("latin-1")
            + b") /Title ("
            + _join("C:\\\\", "Users", "\\\\alice\\\\draft.docx").encode("latin-1")
            + b") >>\n"
        )
        findings = scan_pdf_metadata(pdf, "leaked.pdf")
        path_hits = [f for f in findings if f.category == "pdf_metadata_path"]
        self.assertEqual(len(path_hits), 2)

    def test_pdf_hex_utf16_author_detected(self) -> None:
        encoded = (b"\xfe\xff" + "Jane Doe".encode("utf-16-be")).hex().upper().encode("ascii")
        pdf = b"%PDF-1.7\n<< /Author <" + encoded + b"> >>\n"
        findings = scan_pdf_metadata(pdf, "hex.pdf")
        self.assertIn("pdf_metadata_author", {f.category for f in findings})

    def test_pdf_xmp_creator_detected(self) -> None:
        pdf = (
            b"%PDF-1.7\n<x:xmpmeta><dc:creator><rdf:Seq><rdf:li>"
            b"Personal Author"
            b"</rdf:li></rdf:Seq></dc:creator></x:xmpmeta>\n"
        )
        findings = scan_pdf_metadata(pdf, "xmp.pdf")
        self.assertIn("pdf_metadata_author", {f.category for f in findings})


class PngMetadataTests(unittest.TestCase):
    def test_png_text_author_and_software_path_detected(self) -> None:
        author_chunk = _png_chunk(b"tEXt", b"Author\x00Bob Researcher")
        sw_path = _join("/", "Users", "/bob/tools/render.bin")
        sw_chunk = _png_chunk(b"tEXt", b"Software\x00" + sw_path.encode("latin-1"))
        png = _build_png([author_chunk, sw_chunk])
        findings = scan_png_metadata(png, "fig.png")
        cats = {f.category for f in findings}
        self.assertIn("png_metadata_author", cats)
        self.assertIn("png_metadata_path", cats)

    def test_png_itxt_compressed_and_ztxt_detected(self) -> None:
        leak = _join("/", "home", "/carol/export.png").encode("utf-8")
        itxt_payload = b"Description\x00\x01\x00\x00\x00" + zlib.compress(leak)
        ztxt_payload = b"Author\x00\x00" + zlib.compress(b"Carol Writer")
        png = _build_png([_png_chunk(b"iTXt", itxt_payload), _png_chunk(b"zTXt", ztxt_payload)])
        findings = scan_png_metadata(png, "comp.png")
        cats = {f.category for f in findings}
        self.assertIn("png_metadata_path", cats)
        self.assertIn("png_metadata_author", cats)

    def test_png_clean_passes(self) -> None:
        png = _build_png(
            [
                _png_chunk(b"tEXt", b"Author\x00Nirry"),
                _png_chunk(b"tEXt", b"Software\x00Pillow/10.0"),
            ]
        )
        self.assertEqual(scan_png_metadata(png, "clean.png"), [])

    def test_png_truncated_does_not_crash(self) -> None:
        self.assertEqual(scan_png_metadata(b"\x89PNG\r\n\x1a\n\x00\x00", "bad.png"), [])


class JpegMetadataTests(unittest.TestCase):
    def test_jpeg_exif_artist_xpauthor_hostcomputer_and_software_path(self) -> None:
        sw_path = _join("C:\\", "Users", "\\dave\\photo.exe")
        tiff = _build_tiff_ifd(
            [
                (0x013B, 2, b"Dave Artist\x00"),
                (0x013C, 2, b"WORKSTATION-01\x00"),
                (0x9C9D, 1, "Dave XP".encode("utf-16-le") + b"\x00\x00"),
                (0x0131, 2, sw_path.encode("utf-8") + b"\x00"),
            ],
            endian="<",
        )
        jpg = _build_jpeg([(0xE1, b"Exif\x00\x00" + tiff)])
        findings = scan_jpeg_metadata(jpg, "photo.jpg")
        cats = [f.category for f in findings]
        self.assertEqual(cats.count("jpeg_metadata_author"), 3)
        self.assertEqual(cats.count("jpeg_metadata_path"), 1)

    def test_jpeg_exif_big_endian_clean_nirry_passes(self) -> None:
        tiff = _build_tiff_ifd([(0x013B, 2, b"Nirry\x00")], endian=">")
        jpg = _build_jpeg([(0xE1, b"Exif\x00\x00" + tiff)])
        self.assertEqual(scan_jpeg_metadata(jpg, "clean.jpg"), [])

    def test_jpeg_com_segment_leak_detected(self) -> None:
        leak = _join("/", "Users", "/eve/source.raw").encode("utf-8")
        jpg = _build_jpeg([(0xFE, leak)])
        findings = scan_jpeg_metadata(jpg, "com.jpg")
        self.assertIn("jpeg_metadata_path", {f.category for f in findings})


class MetadataConsistencyTests(unittest.TestCase):
    def test_info_nirry_email_allowed_in_metadata(self) -> None:
        pdf = b"%PDF-1.7\n<< /Author (Nirry) /Title (Contact info@nirry.net) >>\n"
        self.assertEqual(scan_pdf_metadata(pdf, "clean.pdf"), [])

    def test_version_parity_across_pyproject_init_and_citation(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        pyproject_text = (repo_root / "pyproject.toml").read_text(encoding="utf-8")
        citation_text = (repo_root / "CITATION.cff").read_text(encoding="utf-8")

        pyproject_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_text)
        citation_match = re.search(r'(?m)^version:\s*["\']?([^"\'\r\n]+)["\']?', citation_text)
        self.assertIsNotNone(pyproject_match)
        self.assertIsNotNone(citation_match)
        assert pyproject_match is not None and citation_match is not None
        self.assertEqual(pyproject_match.group(1), __version__)
        self.assertEqual(citation_match.group(1).strip(), __version__)


if __name__ == "__main__":
    unittest.main()
