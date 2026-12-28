#!/usr/bin/env python3
"""
ds_store_inspector.py — Standalone, zero-dependency .DS_Store parser & exporter.

Parses macOS Finder .DS_Store files (Bud1 / DSDB B-tree format) and prints
human-readable tables, JSON, or CSV output. Requires only Python 3.8+ stdlib.

Usage:
    python ds_store_inspector.py path/to/.DS_Store
    python ds_store_inspector.py path/to/.DS_Store --json
    python ds_store_inspector.py path/to/.DS_Store --csv output.csv
    python ds_store_inspector.py path/to/folder --scan
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import plistlib
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

APPLE_EPOCH_2001 = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)
MAC_EPOCH_1904 = dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)
BUDDY_BASE = 4  # Offsets inside Bud1 are relative to byte 4 of the file.

CODE_LABELS = {
    "Iloc": "Icon location (x, y)",
    "bwsp": "Browser window settings (plist)",
    "cmmt": "Finder comment",
    "dilc": "Desktop icon location",
    "dscl": "Disclosure state (expanded)",
    "extn": "File extension",
    "fwi0": "Finder window bounds/view",
    "fwsw": "Finder window sidebar width",
    "fwvh": "Finder window vertical height",
    "icgo": "Icon view options (legacy)",
    "icsp": "Icon view spacing (legacy)",
    "icvo": "Icon view options (legacy)",
    "icvp": "Icon view properties (plist)",
    "lg1S": "Logical size (cached bytes)",
    "lssp": "List view scroll position",
    "lsvC": "List view column options (plist)",
    "lsvp": "List view properties (plist)",
    "lsvP": "List view properties (plist)",
    "modD": "Modified date (cached)",
    "moDD": "Modified date (cached)",
    "ph1S": "Physical size (cached bytes)",
    "phyS": "Physical size (legacy bytes)",
    "pict": "Background picture alias",
    "ptbL": "Trash put-back location",
    "ptbN": "Trash put-back name",
    "vSrn": "View style version",
    "vstl": "View style",
}


@dataclass
class DSStoreRecord:
    source_file: str
    entry_name: str
    code: str
    description: str
    record_type: str
    value: Any
    raw_hex: str


def _u32(buf: bytes, offset: int) -> int:
    return struct.unpack_from(">I", buf, offset)[0]


def _u64(buf: bytes, offset: int) -> int:
    return struct.unpack_from(">Q", buf, offset)[0]


def _u8(buf: bytes, offset: int) -> int:
    return buf[offset]


def _to_json_safe(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, dt.datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_json_safe(v) for v in obj]
    return obj


class BuddyFile:
    """Minimal reader for the Apple Bud1 buddy allocator container."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        if len(data) < 36:
            raise ValueError("File is too small to be a valid .DS_Store file.")
        align = _u32(data, 0)
        magic = data[4:8]
        if magic != b"Bud1":
            raise ValueError(f"Invalid magic header {magic!r} (expected b'Bud1').")
        if align != 1:
            raise ValueError(f"Unsupported alignment value {align} (expected 1).")

        root_offset = _u32(data, 8)
        root_size = _u32(data, 12)
        root_offset_copy = _u32(data, 16)
        if root_offset != root_offset_copy:
            raise ValueError("Corrupted Bud1 header: root offset mismatch.")

        self.blocks: List[Tuple[int, int]] = []
        self.toc: Dict[str, int] = {}
        self._parse_root(BUDDY_BASE + root_offset, root_size)

    def _parse_root(self, start: int, size: int) -> None:
        if start + size > len(self.data):
            raise ValueError("Bud1 root block extends past end of file.")
        pos = start
        num_offsets = _u32(self.data, pos)
        pos += 8  # count + unknown u32

        for _ in range(num_offsets):
            addr = _u32(self.data, pos)
            pos += 4
            block_offset = addr & ~0x1F
            block_size = 1 << (addr & 0x1F) if addr != 0 else 0
            self.blocks.append((block_offset, block_size))

        # Offset table is always padded to a multiple of 256 entries.
        remainder = num_offsets % 256
        if remainder:
            pos += (256 - remainder) * 4

        toc_count = _u32(self.data, pos)
        pos += 4
        for _ in range(toc_count):
            name_len = _u8(self.data, pos)
            pos += 1
            name = self.data[pos : pos + name_len].decode("ascii", errors="replace")
            pos += name_len
            block_id = _u32(self.data, pos)
            pos += 4
            self.toc[name] = block_id

    def read_block(self, block_id: int) -> bytes:
        if block_id < 0 or block_id >= len(self.blocks):
            raise IndexError(f"Invalid Buddy block ID: {block_id}")
        offset, size = self.blocks[block_id]
        start = BUDDY_BASE + offset
        end = start + size
        if end > len(self.data):
            raise ValueError(f"Block {block_id} extends past end of file.")
        return self.data[start:end]


def _decode_value(code: str, rec_type: str, buf: bytes, pos: int) -> Tuple[Any, str, int]:
    if rec_type in ("long", "shor"):
        raw = buf[pos : pos + 4]
        return _u32(buf, pos), raw.hex(), pos + 4

    if rec_type == "bool":
        raw = buf[pos : pos + 1]
        return bool(raw[0]), raw.hex(), pos + 1

    if rec_type == "type":
        raw = buf[pos : pos + 4]
        return raw.decode("ascii", errors="replace"), raw.hex(), pos + 4

    if rec_type == "comp":
        raw = buf[pos : pos + 8]
        return _u64(buf, pos), raw.hex(), pos + 8

    if rec_type == "dutc":
        raw = buf[pos : pos + 8]
        ticks = _u64(buf, pos)
        seconds = ticks / 65536.0
        try:
            timestamp = (MAC_EPOCH_1904 + dt.timedelta(seconds=seconds)).isoformat()
        except OverflowError:
            timestamp = f"raw:{ticks}"
        return timestamp, raw.hex(), pos + 8

    if rec_type == "ustr":
        char_count = _u32(buf, pos)
        pos += 4
        byte_len = char_count * 2
        raw = buf[pos : pos + byte_len]
        return raw.decode("utf-16-be", errors="replace"), raw.hex(), pos + byte_len

    if rec_type == "blob":
        length = _u32(buf, pos)
        pos += 4
        raw = buf[pos : pos + length]
        pos += length
        return _decode_blob(code, raw), raw.hex(), pos

    raise ValueError(f"Unsupported .DS_Store record type: {rec_type!r}")


def _decode_blob(code: str, raw: bytes) -> Any:
    if code == "Iloc" and len(raw) >= 8:
        x = _u32(raw, 0)
        y = _u32(raw, 4)
        return {"x": x, "y": y}

    if code in ("modD", "moDD") and len(raw) == 8:
        seconds = struct.unpack("<d", raw)[0]
        try:
            return (APPLE_EPOCH_2001 + dt.timedelta(seconds=seconds)).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
        except (OverflowError, ValueError):
            pass

    if raw.startswith(b"bplist00"):
        try:
            return _to_json_safe(plistlib.loads(raw))
        except Exception:
            pass

    return {"bytes": len(raw), "hex": raw.hex()}


def _walk_btree(
    buddy: BuddyFile,
    block_id: int,
    source_file: str,
    out: List[DSStoreRecord],
    visited: Optional[set] = None,
) -> None:
    if visited is None:
        visited = set()
    if block_id in visited:
        raise ValueError(f"Cycle detected in B-tree at block {block_id}.")
    visited.add(block_id)

    buf = buddy.read_block(block_id)
    if len(buf) < 8:
        return

    next_p = _u32(buf, 0)
    count = _u32(buf, 4)
    pos = 8

    for _ in range(count):
        if next_p != 0:
            child_id = _u32(buf, pos)
            pos += 4
            _walk_btree(buddy, child_id, source_file, out, visited)

        name_len = _u32(buf, pos)
        pos += 4
        name_bytes = name_len * 2
        entry_name = buf[pos : pos + name_bytes].decode("utf-16-be", errors="replace")
        pos += name_bytes

        code = buf[pos : pos + 4].decode("ascii", errors="replace")
        pos += 4
        rec_type = buf[pos : pos + 4].decode("ascii", errors="replace")
        pos += 4

        value, raw_hex, pos = _decode_value(code, rec_type, buf, pos)
        out.append(
            DSStoreRecord(
                source_file=source_file,
                entry_name=entry_name,
                code=code,
                description=CODE_LABELS.get(code, "Unknown metadata code"),
                record_type=rec_type,
                value=value,
                raw_hex=raw_hex,
            )
        )

    if next_p != 0:
        _walk_btree(buddy, next_p, source_file, out, visited)


def parse_ds_store(path: Path) -> Tuple[Dict[str, Any], List[DSStoreRecord]]:
    """Parse a single .DS_Store file and return (metadata, records)."""
    data = path.read_bytes()
    buddy = BuddyFile(data)
    if "DSDB" not in buddy.toc:
        raise ValueError(f"{path} does not contain a DSDB B-tree table.")

    superblock = buddy.read_block(buddy.toc["DSDB"])
    root_node, levels, record_count, node_count, page_size = struct.unpack_from(
        ">IIIII", superblock, 0
    )

    records: List[DSStoreRecord] = []
    if root_node != 0 or record_count > 0:
        _walk_btree(buddy, root_node, str(path), records)

    meta = {
        "file": str(path),
        "file_size_bytes": len(data),
        "tree_levels": levels,
        "header_record_count": record_count,
        "parsed_record_count": len(records),
        "node_count": node_count,
        "page_size_bytes": page_size,
        "entries": sorted({r.entry_name for r in records}),
    }
    return meta, records


def _format_value(val: Any) -> str:
    if isinstance(val, dict):
        if set(val.keys()) == {"x", "y"}:
            return f"x={val['x']}, y={val['y']}"
        return json.dumps(val, ensure_ascii=False)
    return str(val)


def print_table(meta: Dict[str, Any], records: List[DSStoreRecord]) -> None:
    print(f"File:    {meta['file']} ({meta['file_size_bytes']} bytes)")
    print(f"Entries: {', '.join(meta['entries']) or '(none)'}")
    print(f"Records: {meta['parsed_record_count']} (header says {meta['header_record_count']})")
    print("-" * 88)
    print(f"{'Entry':<20} {'Code':<6} {'Type':<6} {'Value':<36} Description")
    print("-" * 88)
    for r in records:
        val_str = _format_value(r.value)
        if len(val_str) > 35:
            val_str = val_str[:32] + "..."
        print(f"{r.entry_name:<20} {r.code:<6} {r.record_type:<6} {val_str:<36} {r.description}")
    print()


def write_csv(path: Path, records: List[DSStoreRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=[
                "source_file",
                "entry_name",
                "code",
                "description",
                "record_type",
                "value",
                "raw_hex",
            ],
        )
        writer.writeheader()
        for r in records:
            row = asdict(r)
            if isinstance(row["value"], (dict, list)):
                row["value"] = json.dumps(row["value"], ensure_ascii=False)
            writer.writerow(row)


def find_targets(target: Path, scan: bool) -> List[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        if scan:
            return sorted(p for p in target.rglob(".DS_Store") if p.is_file())
        candidate = target / ".DS_Store"
        if candidate.is_file():
            return [candidate]
    raise FileNotFoundError(f"No .DS_Store file found at: {target}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Parse macOS .DS_Store files into readable tables, JSON, or CSV."
    )
    parser.add_argument(
        "target",
        help="Path to a .DS_Store file (or a directory when used with --scan).",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Recursively scan a directory for .DS_Store files.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print parsed output as JSON.",
    )
    parser.add_argument(
        "--csv",
        metavar="OUTPUT_CSV",
        help="Write all parsed records to a CSV file.",
    )
    parser.add_argument(
        "--output",
        metavar="OUTPUT_JSON",
        help="Write parsed JSON output to a file (implies --json).",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.target)

    try:
        files = find_targets(target, args.scan)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not files:
        print(f"No .DS_Store files found under {target}", file=sys.stderr)
        return 1

    all_results: List[Dict[str, Any]] = []
    all_records: List[DSStoreRecord] = []

    for f in files:
        try:
            meta, records = parse_ds_store(f)
        except Exception as exc:
            print(f"Failed to parse {f}: {exc}", file=sys.stderr)
            continue
        all_results.append({"metadata": meta, "records": [asdict(r) for r in records]})
        all_records.extend(records)
        if not args.json and not args.output:
            print_table(meta, records)

    if args.csv:
        out_csv = Path(args.csv)
        write_csv(out_csv, all_records)
        print(f"Saved {len(all_records)} records to {out_csv}")

    if args.json or args.output:
        payload = json.dumps(all_results, indent=2, ensure_ascii=False)
        if args.output:
            out_json = Path(args.output)
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(payload, encoding="utf-8")
            print(f"Saved JSON report to {out_json}")
        else:
            print(payload)

    return 0 if all_records or all_results else 1


if __name__ == "__main__":
    raise SystemExit(main())