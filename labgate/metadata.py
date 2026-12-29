"""Pure-Python binary metadata leak detectors for PDF, PNG, and JPEG files."""

from __future__ import annotations

from pathlib import Path
import re
import struct
from typing import Dict, List, Optional, Sequence, Set, Tuple
import zlib

from .scanner import (
    Finding,
    contains_local_path,
)

DEFAULT_ALLOWED_IDENTITIES: Tuple[str, ...] = ("Nirry", "Nirry Labs")

_MAX_ZLIB_BYTES = 1_048_576  # 1 MiB safety cap for compressed PNG text chunks

_PDF_HEADER = b"%PDF-"
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_JPEG_SOI = b"\xff\xd8"

_PDF_FIELD_NAMES: Tuple[str, ...] = ("Author", "Creator", "Producer", "Title")
_PDF_STRICT_IDENTITY_FIELDS: Set[str] = {"Author", "Creator"}
_PDF_INFO_LITERAL_RE = re.compile(
    rb"/(Author|Creator|Producer|Title)\s*\(((?:\\.|[^\\)])*)\)"
)
_PDF_INFO_HEX_RE = re.compile(
    rb"/(Author|Creator|Producer|Title)\s*<([0-9A-Fa-f\s]+)>"
)
_XMP_TAG_RE = re.compile(
    rb"<(?:dc:creator|pdf:Producer|xmp:CreatorTool|dc:title|pdf:Author)[^>]*>(.*?)</(?:dc:creator|pdf:Producer|xmp:CreatorTool|dc:title|pdf:Author)>",
    re.DOTALL | re.IGNORECASE,
)
_XML_TAG_STRIP_RE = re.compile(r"<[^>]+>")

_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
_ALLOWED_EMAILS: Set[str] = {"labs@nirry.net", "requests@nirry.net"}

_PNG_IDENTITY_KEYWORDS: Set[str] = {"author", "artist", "creator"}
_PNG_PATH_KEYWORDS: Set[str] = {
    "author",
    "artist",
    "creator",
    "software",
    "copyright",
    "owner",
    "comment",
    "description",
    "source",
    "xml:com.adobe.xmp",
    "dc:creator",
}

# TIFF IFD0 tags commonly leaking identity, host, or tool paths.
_TIFF_IDENTITY_TAGS: Dict[int, str] = {
    0x013B: "Artist",
    0x013C: "HostComputer",
    0x9C9D: "XPAuthor",
}
_TIFF_TEXT_TAGS: Dict[int, str] = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0131: "Software",
    0x8298: "Copyright",
    0x9C9B: "XPTitle",
    0x9C9C: "XPComment",
}
_TIFF_UTF16_TAGS: Set[int] = {0x9C9B, 0x9C9C, 0x9C9D}

_RAW_EXIF_TAG_MARKER_RE = re.compile(
    rb"(HostComputer|Artist|xpauthor)\x00", re.IGNORECASE
)


def _is_allowed_identity(value: str, allowed_identities: Sequence[str]) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return True
    low = cleaned.lower()
    for ident in allowed_identities:
        if low == ident.lower() or low.startswith(ident.lower() + " "):
            return True
    return False


def _unescape_pdf_literal(raw: bytes) -> str:
    # Handle PDF escape sequences and UTF-16BE BOM.
    out = bytearray()
    i = 0
    length = len(raw)
    while i < length:
        byte = raw[i]
        if byte == 0x5C and i + 1 < length:  # backslash escape
            nxt = raw[i + 1]
            escape_map = {
                ord("n"): 0x0A,
                ord("r"): 0x0D,
                ord("t"): 0x09,
                ord("b"): 0x08,
                ord("f"): 0x0C,
                ord("("): 0x28,
                ord(")"): 0x29,
                ord("\\"): 0x5C,
            }
            if nxt in escape_map:
                out.append(escape_map[nxt])
                i += 2
                continue
            if 0x30 <= nxt <= 0x37:  # octal escape
                oct_digits = bytes([nxt])
                j = i + 2
                while j < length and j < i + 4 and 0x30 <= raw[j] <= 0x37:
                    oct_digits += bytes([raw[j]])
                    j += 1
                out.append(int(oct_digits, 8) & 0xFF)
                i = j
                continue
            out.append(nxt)
            i += 2
            continue
        out.append(byte)
        i += 1
    data = bytes(out)
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    return data.decode("latin-1", errors="replace")


def _decode_pdf_hex(hex_bytes: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", hex_bytes)
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    try:
        raw = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    return raw.decode("latin-1", errors="replace")


def _check_metadata_value(
    value: str,
    *,
    location: str,
    category_prefix: str,
    field_name: str,
    strict_identity: bool,
    allowed_identities: Sequence[str],
    deny_list: Sequence[str],
) -> List[Finding]:
    findings: List[Finding] = []
    cleaned = value.replace("\x00", "").strip()
    if not cleaned:
        return findings

    if contains_local_path(cleaned):
        findings.append(
            Finding(
                severity="error",
                category=f"{category_prefix}_metadata_path",
                location=location,
                detail=f"{field_name} metadata contains a local filesystem path.",
                rule=f"{category_prefix}_path",
            )
        )

    for match in _EMAIL_RE.finditer(cleaned):
        if match.group(0).lower() not in _ALLOWED_EMAILS:
            findings.append(
                Finding(
                    severity="error",
                    category=f"{category_prefix}_metadata_email",
                    location=location,
                    detail=f"{field_name} metadata contains a non-allowed email address.",
                    rule=f"{category_prefix}_email",
                )
            )

    if deny_list:
        low_val = cleaned.lower()
        for entry in deny_list:
            if entry and entry.lower() in low_val:
                findings.append(
                    Finding(
                        severity="error",
                        category="private_deny_list",
                        location=location,
                        detail=f"{field_name} metadata matched a private deny-list entry (entry not printed).",
                        rule="deny_list_metadata",
                    )
                )

    if strict_identity and not _is_allowed_identity(cleaned, allowed_identities):
        findings.append(
            Finding(
                severity="error",
                category=f"{category_prefix}_metadata_author",
                location=location,
                detail=f"{field_name} metadata contains a non-allowed identity ({cleaned[:48]!r}).",
                rule=f"{category_prefix}_identity",
            )
        )

    return findings


def scan_pdf_metadata(
    data: bytes,
    location: str,
    *,
    allowed_identities: Sequence[str] = DEFAULT_ALLOWED_IDENTITIES,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Inspect PDF Info dict and XMP entries for leaked paths or identities."""
    findings: List[Finding] = []
    if not data.startswith(_PDF_HEADER) and not location.lower().endswith(".pdf"):
        return findings

    seen: Set[Tuple[str, str]] = set()
    for match in _PDF_INFO_LITERAL_RE.finditer(data):
        field_name = match.group(1).decode("ascii")
        value = _unescape_pdf_literal(match.group(2))
        key = (field_name, value)
        if key in seen:
            continue
        seen.add(key)
        findings.extend(
            _check_metadata_value(
                value,
                location=location,
                category_prefix="pdf",
                field_name=f"PDF /{field_name}",
                strict_identity=field_name in _PDF_STRICT_IDENTITY_FIELDS,
                allowed_identities=allowed_identities,
                deny_list=deny_list,
            )
        )

    for match in _PDF_INFO_HEX_RE.finditer(data):
        field_name = match.group(1).decode("ascii")
        value = _decode_pdf_hex(match.group(2))
        key = (field_name, value)
        if key in seen:
            continue
        seen.add(key)
        findings.extend(
            _check_metadata_value(
                value,
                location=location,
                category_prefix="pdf",
                field_name=f"PDF /{field_name}",
                strict_identity=field_name in _PDF_STRICT_IDENTITY_FIELDS,
                allowed_identities=allowed_identities,
                deny_list=deny_list,
            )
        )

    for match in _XMP_TAG_RE.finditer(data):
        inner = match.group(1).decode("utf-8", errors="replace")
        text = " ".join(_XML_TAG_STRIP_RE.sub(" ", inner).split())
        if not text:
            continue
        is_creator = b"creator" in match.group(0)[:24].lower() or b"author" in match.group(0)[:24].lower()
        findings.extend(
            _check_metadata_value(
                text,
                location=location,
                category_prefix="pdf",
                field_name="PDF XMP",
                strict_identity=is_creator,
                allowed_identities=allowed_identities,
                deny_list=deny_list,
            )
        )

    return findings


def _safe_zlib_decompress(payload: bytes) -> Optional[bytes]:
    try:
        decomp = zlib.decompressobj()
        data = decomp.decompress(payload, _MAX_ZLIB_BYTES)
        return data
    except zlib.error:
        return None


def _parse_tiff_ifd(
    tiff_data: bytes,
    location: str,
    *,
    category_prefix: str,
    allowed_identities: Sequence[str],
    deny_list: Sequence[str],
) -> List[Finding]:
    """Parse TIFF header and IFD0 string tags for Exif identity/path leaks."""
    findings: List[Finding] = []
    if len(tiff_data) < 8:
        return findings

    byte_order = tiff_data[:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        return findings

    magic, ifd_offset = struct.unpack(endian + "HI", tiff_data[2:8])
    if magic != 42 or ifd_offset < 8 or ifd_offset + 2 > len(tiff_data):
        return findings

    entry_count = struct.unpack(endian + "H", tiff_data[ifd_offset : ifd_offset + 2])[0]
    pos = ifd_offset + 2
    max_entries = min(entry_count, 256)

    for _ in range(max_entries):
        if pos + 12 > len(tiff_data):
            break
        tag, field_type, count, value_or_offset = struct.unpack(
            endian + "HHII", tiff_data[pos : pos + 12]
        )
        pos += 12

        tag_name = _TIFF_IDENTITY_TAGS.get(tag) or _TIFF_TEXT_TAGS.get(tag)
        if tag_name is None:
            continue

        # Type 2 = ASCII, Type 1 = BYTE (XP* tags are UTF-16LE bytes).
        if field_type not in (1, 2):
            continue
        byte_len = count
        if byte_len == 0 or byte_len > 65536:
            continue

        if byte_len <= 4:
            raw_val = tiff_data[pos - 4 : pos - 4 + byte_len]
        else:
            if value_or_offset + byte_len > len(tiff_data):
                continue
            raw_val = tiff_data[value_or_offset : value_or_offset + byte_len]

        if tag in _TIFF_UTF16_TAGS:
            text = raw_val.decode("utf-16-le", errors="replace").rstrip("\x00")
        else:
            text = raw_val.decode("utf-8", errors="replace").rstrip("\x00")

        findings.extend(
            _check_metadata_value(
                text,
                location=location,
                category_prefix=category_prefix,
                field_name=f"EXIF {tag_name}",
                strict_identity=tag in _TIFF_IDENTITY_TAGS,
                allowed_identities=allowed_identities,
                deny_list=deny_list,
            )
        )

    return findings


def _parse_png_text_chunk(chunk_type: bytes, chunk_data: bytes) -> Optional[Tuple[str, str]]:
    if chunk_type == b"tEXt":
        sep = chunk_data.find(b"\x00")
        if sep <= 0:
            return None
        keyword = chunk_data[:sep].decode("latin-1", errors="replace")
        text = chunk_data[sep + 1 :].decode("latin-1", errors="replace")
        return keyword, text

    if chunk_type == b"zTXt":
        sep = chunk_data.find(b"\x00")
        if sep <= 0 or sep + 2 > len(chunk_data):
            return None
        keyword = chunk_data[:sep].decode("latin-1", errors="replace")
        comp_method = chunk_data[sep + 1]
        if comp_method != 0:
            return None
        raw = _safe_zlib_decompress(chunk_data[sep + 2 :])
        if raw is None:
            return None
        return keyword, raw.decode("latin-1", errors="replace")

    if chunk_type == b"iTXt":
        sep = chunk_data.find(b"\x00")
        if sep <= 0 or sep + 3 > len(chunk_data):
            return None
        keyword = chunk_data[:sep].decode("latin-1", errors="replace")
        comp_flag = chunk_data[sep + 1]
        comp_method = chunk_data[sep + 2]
        rest = chunk_data[sep + 3 :]
        lang_end = rest.find(b"\x00")
        if lang_end < 0:
            return None
        rest = rest[lang_end + 1 :]
        tkey_end = rest.find(b"\x00")
        if tkey_end < 0:
            return None
        text_bytes = rest[tkey_end + 1 :]
        if comp_flag == 1:
            if comp_method != 0:
                return None
            raw = _safe_zlib_decompress(text_bytes)
            if raw is None:
                return None
            text_bytes = raw
        return keyword, text_bytes.decode("utf-8", errors="replace")

    return None


def scan_png_metadata(
    data: bytes,
    location: str,
    *,
    allowed_identities: Sequence[str] = DEFAULT_ALLOWED_IDENTITIES,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Inspect PNG tEXt, iTXt, zTXt, and eXIf chunks for metadata leaks."""
    findings: List[Finding] = []
    if not data.startswith(_PNG_SIG):
        return findings

    pos = len(_PNG_SIG)
    total = len(data)
    while pos + 8 <= total:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        next_pos = data_end + 4  # skip CRC
        if data_end > total:
            break
        chunk_data = data[data_start:data_end]

        if chunk_type in (b"tEXt", b"zTXt", b"iTXt"):
            parsed = _parse_png_text_chunk(chunk_type, chunk_data)
            if parsed is not None:
                keyword, text = parsed
                kw_low = keyword.lower()
                strict_id = kw_low in _PNG_IDENTITY_KEYWORDS
                ctype_str = chunk_type.decode("ascii")
                chunk_findings = _check_metadata_value(
                    text,
                    location=location,
                    category_prefix="png",
                    field_name=f"PNG {ctype_str}[{keyword}]",
                    strict_identity=strict_id,
                    allowed_identities=allowed_identities,
                    deny_list=deny_list,
                )
                findings.extend(chunk_findings)
                if kw_low == "software" and not chunk_findings:
                    if re.search(r"[\\/]", text) and not re.match(
                        r"^[A-Za-z0-9._ -]+/[0-9.]+$", text.strip()
                    ):
                        findings.append(
                            Finding(
                                severity="error",
                                category="png_metadata_software_path",
                                location=location,
                                detail=f"PNG {ctype_str}[{keyword}] contains a path-like string.",
                                rule="png_software_path",
                            )
                        )
        elif chunk_type == b"eXIf":
            findings.extend(
                _parse_tiff_ifd(
                    chunk_data,
                    location,
                    category_prefix="png",
                    allowed_identities=allowed_identities,
                    deny_list=deny_list,
                )
            )
        elif chunk_type == b"IEND":
            break

        if next_pos <= pos:
            break
        pos = next_pos

    return findings


def scan_jpeg_metadata(
    data: bytes,
    location: str,
    *,
    allowed_identities: Sequence[str] = DEFAULT_ALLOWED_IDENTITIES,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Inspect JPEG APP1 EXIF/XMP, COM, and APP13 segments for metadata leaks."""
    findings: List[Finding] = []
    if not data.startswith(_JPEG_SOI):
        return findings

    pos = 2
    total = len(data)
    while pos + 4 <= total:
        if data[pos] != 0xFF:
            break
        while pos < total and data[pos] == 0xFF:
            pos += 1
        if pos >= total:
            break
        marker = data[pos]
        pos += 1
        if marker in (0xD9, 0xDA):  # EOI / SOS
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:  # standalone markers
            continue
        if pos + 2 > total:
            break
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > total:
            break
        seg_data = data[pos + 2 : pos + seg_len]
        pos += seg_len

        if marker == 0xE1:  # APP1 (Exif or XMP)
            if seg_data.startswith(b"Exif\x00\x00"):
                findings.extend(
                    _parse_tiff_ifd(
                        seg_data[6:],
                        location,
                        category_prefix="jpeg",
                        allowed_identities=allowed_identities,
                        deny_list=deny_list,
                    )
                )
            else:
                text = seg_data.decode("utf-8", errors="replace")
                findings.extend(
                    _check_metadata_value(
                        text,
                        location=location,
                        category_prefix="jpeg",
                        field_name="JPEG APP1",
                        strict_identity=False,
                        allowed_identities=allowed_identities,
                        deny_list=deny_list,
                    )
                )
                for match in _XMP_TAG_RE.finditer(seg_data):
                    inner = match.group(1).decode("utf-8", errors="replace")
                    cleaned = " ".join(_XML_TAG_STRIP_RE.sub(" ", inner).split())
                    if cleaned:
                        is_creator = b"creator" in match.group(0)[:24].lower() or b"author" in match.group(0)[:24].lower()
                        findings.extend(
                            _check_metadata_value(
                                cleaned,
                                location=location,
                                category_prefix="jpeg",
                                field_name="JPEG XMP",
                                strict_identity=is_creator,
                                allowed_identities=allowed_identities,
                                deny_list=deny_list,
                            )
                        )
        elif marker == 0xFE:  # COM comment
            text = seg_data.decode("utf-8", errors="replace")
            findings.extend(
                _check_metadata_value(
                    text,
                    location=location,
                    category_prefix="jpeg",
                    field_name="JPEG COM",
                    strict_identity=False,
                    allowed_identities=allowed_identities,
                    deny_list=deny_list,
                )
            )
        elif marker == 0xED:  # APP13 IPTC
            text = seg_data.decode("latin-1", errors="replace")
            findings.extend(
                _check_metadata_value(
                    text,
                    location=location,
                    category_prefix="jpeg",
                    field_name="JPEG APP13",
                    strict_identity=False,
                    allowed_identities=allowed_identities,
                    deny_list=deny_list,
                )
            )

    if not findings:
        raw_marker = _RAW_EXIF_TAG_MARKER_RE.search(data)
        if raw_marker:
            findings.append(
                Finding(
                    severity="error",
                    category="jpeg_metadata_exif_tag",
                    location=location,
                    detail="EXIF host or artist tag detected in image.",
                    rule="jpeg_raw_exif_tag",
                )
            )

    return findings


def scan_metadata(
    path: Path,
    raw_bytes: Optional[bytes] = None,
    *,
    location: Optional[str] = None,
    allowed_identities: Sequence[str] = DEFAULT_ALLOWED_IDENTITIES,
    deny_list: Sequence[str] = (),
) -> List[Finding]:
    """Dispatch binary metadata inspection for PDF, PNG, or JPEG files."""
    loc = location if location is not None else path.as_posix()
    data = raw_bytes if raw_bytes is not None else path.read_bytes()
    ext = path.suffix.lower()

    if data.startswith(_PDF_HEADER) or ext == ".pdf":
        return scan_pdf_metadata(
            data, loc, allowed_identities=allowed_identities, deny_list=deny_list
        )
    if data.startswith(_PNG_SIG) or ext == ".png":
        return scan_png_metadata(
            data, loc, allowed_identities=allowed_identities, deny_list=deny_list
        )
    if data.startswith(_JPEG_SOI) or ext in {".jpg", ".jpeg"}:
        return scan_jpeg_metadata(
            data, loc, allowed_identities=allowed_identities, deny_list=deny_list
        )
    return []
