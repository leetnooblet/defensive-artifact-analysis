#!/usr/bin/env python3
"""Bounded, read-only static triage for one local regular file.

Standard library only. This module never executes the artifact, extracts an
archive, opens a network connection, or writes to the artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import stat
import struct
import sys
import zipfile
from collections import Counter
from pathlib import Path

DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024
DEFAULT_STRING_SCAN_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_STRINGS = 200
DEFAULT_MAX_ARCHIVE_ENTRIES = 200
CHUNK_BYTES = 1024 * 1024

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
SECRET_PATTERNS = [
    re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key|secret|authorization)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]


def redact(text: str) -> str:
    """Redact common secret shapes and defang URL schemes."""
    result = text
    for pattern in SECRET_PATTERNS:
        result = pattern.sub("[REDACTED]", result)
    result = re.sub(r"(?i)https://", "hxxps://", result)
    result = re.sub(r"(?i)http://", "hxxp://", result)
    return result


def entropy_from_counts(counts: Counter[int], total: int) -> float:
    if total == 0:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values() if n)


def type_hints(data: bytes) -> list[str]:
    hints: list[str] = []
    signatures = [
        (b"MZ", "DOS/PE executable hint"),
        (b"\x7fELF", "ELF executable hint"),
        (b"PK\x03\x04", "ZIP container hint"),
        (b"PK\x05\x06", "empty ZIP container hint"),
        (b"PK\x07\x08", "spanned ZIP container hint"),
        (b"%PDF-", "PDF document hint"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document hint"),
        (b"\x1f\x8b", "gzip container hint"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip container hint"),
        (b"Rar!\x1a\x07", "RAR container hint"),
        (b"\xd4\xc3\xb2\xa1", "PCAP capture hint"),
        (b"\xa1\xb2\xc3\xd4", "PCAP capture hint"),
        (b"\x0a\x0d\x0d\x0a", "PCAPNG capture hint"),
        (b"\xfd7zXZ\x00", "XZ container hint"),
        (b"BZh", "bzip2 container hint"),
    ]
    for magic, label in signatures:
        if data.startswith(magic):
            hints.append(label)
    if data:
        sample = data[:8192]
        printable = sum(1 for b in sample if b in b"\t\r\n" or 32 <= b <= 126)
        if printable / len(sample) >= 0.95:
            hints.append("mostly printable text hint")
    return hints or ["unknown binary or mixed content"]


def parse_pe(data: bytes) -> dict[str, object] | None:
    """Parse only bounded PE header fields already present in memory."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    result: dict[str, object] = {"pe_header_offset": pe_offset, "pe_signature_present": False}
    if pe_offset > len(data) - 24:
        result["limitation"] = "PE header is outside the bounded in-memory prefix"
        return result
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        return result

    machine, section_count, timestamp, _symtab, _symbols, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    machines = {0x014C: "x86", 0x8664: "x86-64", 0xAA64: "ARM64", 0x01C0: "ARM"}
    result.update(
        {
            "pe_signature_present": True,
            "machine": machines.get(machine, f"unknown-0x{machine:04x}"),
            "section_count": min(section_count, 96),
            "section_count_clamped": section_count > 96,
            "coff_timestamp_raw": timestamp,
            "characteristics_raw": f"0x{characteristics:04x}",
            "dll_hint": bool(characteristics & 0x2000),
        }
    )

    optional = pe_offset + 24
    if optional_size >= 2 and optional + 2 <= len(data):
        magic = struct.unpack_from("<H", data, optional)[0]
        result["optional_header"] = {0x10B: "PE32", 0x20B: "PE32+", 0x107: "ROM"}.get(
            magic, f"unknown-0x{magic:04x}"
        )
        # Data directory 14 is the CLR runtime header. Read only its RVA and
        # size, with every offset checked against the in-memory prefix.
        directory_base = optional + (96 if magic == 0x10B else 112 if magic == 0x20B else 0)
        clr = directory_base + 14 * 8
        if directory_base and clr + 8 <= min(len(data), optional + optional_size):
            rva, size = struct.unpack_from("<II", data, clr)
            result["dotnet_clr_directory_present"] = bool(rva and size)

    sections: list[dict[str, object]] = []
    section_base = optional + optional_size
    for index in range(min(section_count, 96)):
        offset = section_base + index * 40
        if offset + 40 > len(data):
            break
        raw_name = data[offset : offset + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", "replace")
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, offset + 8)
        sections.append(
            {
                "name": redact(name)[:32],
                "virtual_size": virtual_size,
                "virtual_address": virtual_address,
                "raw_size": raw_size,
                "raw_pointer": raw_pointer,
            }
        )
    result["sections"] = sections
    return result


def extract_strings(data: bytes, limit: int) -> tuple[list[dict[str, object]], bool]:
    found: list[dict[str, object]] = []
    seen: set[tuple[int, str]] = set()
    truncated = False

    candidates: list[tuple[int, str, str]] = []
    for match in ASCII_RE.finditer(data):
        candidates.append((match.start(), match.group().decode("ascii", "replace"), "ascii"))
    for match in UTF16LE_RE.finditer(data):
        candidates.append((match.start(), match.group().decode("utf-16le", "replace"), "utf-16le"))

    for offset, text, encoding in sorted(candidates):
        clean = redact(text.strip())[:200]
        key = (offset, clean)
        if not clean or key in seen:
            continue
        seen.add(key)
        if len(found) >= limit:
            truncated = True
            break
        found.append({"offset": offset, "encoding": encoding, "text": clean})
    return found, truncated


def zip_listing(path: Path, limit: int) -> dict[str, object] | None:
    if not zipfile.is_zipfile(path):
        return None
    entries: list[dict[str, object]] = []
    warnings: list[str] = []
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            for info in infos[:limit]:
                name = redact(info.filename.replace("\\", "/"))[:300]
                ratio = round(info.file_size / info.compress_size, 2) if info.compress_size else None
                entries.append(
                    {
                        "name": name,
                        "is_directory": info.is_dir(),
                        "compressed_bytes": info.compress_size,
                        "uncompressed_bytes": info.file_size,
                        "compression_ratio": ratio,
                        "encrypted_hint": bool(info.flag_bits & 0x1),
                        "crc32": f"{info.CRC:08x}",
                    }
                )
                if name.startswith("/") or "../" in f"/{name}/":
                    warnings.append("archive contains an absolute or parent-traversal name")
                if ratio is not None and ratio > 100:
                    warnings.append("archive contains a very high compression ratio")
            return {
                "format": "ZIP metadata only, nothing extracted",
                "entry_count": len(infos),
                "entries_truncated": len(infos) > limit,
                "entries": entries,
                "warnings": sorted(set(warnings)),
            }
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        return {"format": "ZIP hint", "error": f"metadata listing failed: {type(exc).__name__}"}


def triage(
    path: Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    string_scan_bytes: int = DEFAULT_STRING_SCAN_BYTES,
    max_strings: int = DEFAULT_MAX_STRINGS,
    max_archive_entries: int = DEFAULT_MAX_ARCHIVE_ENTRIES,
) -> dict[str, object]:
    if path.is_symlink():
        raise ValueError("refusing symlink")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("path is not a regular file")
    if info.st_size > max_file_bytes:
        raise ValueError(f"file exceeds {max_file_bytes} byte limit")
    if string_scan_bytes < 0 or max_strings < 0 or max_archive_entries < 0:
        raise ValueError("limits must not be negative")

    digest = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    counts: Counter[int] = Counter()
    prefix = bytearray()
    total = 0
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_BYTES):
            total += len(chunk)
            if total > max_file_bytes:
                raise ValueError("file grew beyond the byte limit while reading")
            digest.update(chunk)
            md5.update(chunk)
            counts.update(chunk)
            if len(prefix) < string_scan_bytes:
                prefix.extend(chunk[: string_scan_bytes - len(prefix)])

    data = bytes(prefix)
    strings, strings_truncated = extract_strings(data, max_strings)
    result: dict[str, object] = {
        "path_name": path.name,
        "size_bytes": total,
        "sha256": digest.hexdigest(),
        "md5_for_legacy_correlation_only": md5.hexdigest(),
        "entropy_bits_per_byte": round(entropy_from_counts(counts, total), 4),
        "type_hints": type_hints(data),
        "string_scan_bytes": len(data),
        "string_scan_truncated": total > len(data),
        "strings_truncated": strings_truncated,
        "strings": strings,
        "safety": {
            "artifact_executed": False,
            "archive_extracted": False,
            "network_used": False,
            "artifact_modified": False,
        },
    }
    pe = parse_pe(data)
    if pe is not None:
        result["pe"] = pe
    archive = zip_listing(path, max_archive_entries)
    if archive is not None:
        result["archive"] = archive
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded read-only static triage")
    parser.add_argument("path", type=Path)
    parser.add_argument("--max-file-bytes", type=int, default=DEFAULT_MAX_FILE_BYTES)
    parser.add_argument("--string-scan-bytes", type=int, default=DEFAULT_STRING_SCAN_BYTES)
    parser.add_argument("--max-strings", type=int, default=DEFAULT_MAX_STRINGS)
    parser.add_argument("--max-archive-entries", type=int, default=DEFAULT_MAX_ARCHIVE_ENTRIES)
    args = parser.parse_args(argv)
    try:
        result = triage(
            args.path,
            max_file_bytes=args.max_file_bytes,
            string_scan_bytes=args.string_scan_bytes,
            max_strings=args.max_strings,
            max_archive_entries=args.max_archive_entries,
        )
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
