"""
generic.py - non-proprietary ECU-flash checksum primitives.

The actual sum / search / store algorithms MPPS uses to find and fix flash checksums.
These are generic and shared across manufacturers (an 8-bit byte sum, a 16-bit
big-endian word sum, a wildcard pattern search, a delimiter search, the big-endian
"value + one's-complement" store). The PER-ECU layout - where each checksum lives and
which address range it covers - is the proprietary part and lives in the sibling
modules (e.g. marelli.py), which call these.

Reverse engineered from F011.dll's Cks_* helpers:
  Cks_Sum8 / Cks_Sum16BE / Cks_FindPatternWildcardFE / Cks_FindABCDEFGH.
"""
from __future__ import annotations

WILDCARD = 0xFE          # a pattern byte of 0xFE matches any image byte (MPPS convention)


def sum8(data, start: int, end: int) -> int:
    "Sum of bytes over [start, end). Full width; callers compare the low 16 bits."
    return sum(data[start:end])


def sum16be(data, start: int, end: int) -> int:
    "Sum of big-endian 16-bit words over [start, end) in 2-byte steps. Full width."
    total = 0
    for i in range(start, end, 2):
        total += (data[i] << 8) | data[i + 1]
    return total


def find_pattern(data, start: int, end: int, pattern: bytes) -> int:
    """First offset in [start, end) where `pattern` matches, with WILDCARD (0xFE)
    matching any byte. -1 if not found. (Cks_FindPatternWildcardFE.)"""
    plen = len(pattern)
    for off in range(start, end):
        for i in range(plen):
            b = pattern[i]
            if b != WILDCARD and data[off + i] != b:
                break
        else:
            return off
    return -1


def find_delimiter(data, start: int, end: int, marker: bytes = b"ABCDEFGH") -> int:
    """Locate the 'ABCDEFGH' delimiter block (Cks_FindABCDEFGH): scans on a 0x10 grid
    for the 8-byte marker. Returns (pos - 0x91) when the marker sits at a block start,
    (pos - 1) when it sits 8 bytes into the block. -1 if not found."""
    p = start
    while p < end:
        if data[p:p + 8] == marker:
            return p - 0x91
        if data[p + 8:p + 16] == marker:
            return p - 1
        p += 0x10
    return -1


def be16(data, off: int) -> int:
    "Read a big-endian 16-bit value at `off`."
    return (data[off] << 8) | data[off + 1]


def be32(data, off: int) -> int:
    "Read a big-endian 32-bit value at `off`."
    return (data[off] << 24) | (data[off + 1] << 16) | (data[off + 2] << 8) | data[off + 3]


def sign16(value: int) -> int:
    "Sign-extend a 16-bit value (as a PowerPC addi immediate is sign-extended)."
    return value - 0x10000 if value >= 0x8000 else value


def set_check16(buf, off: int, value: int) -> None:
    """Store a 16-bit checksum at `off` the way MPPS does: the big-endian value at
    off..off+1, then its one's-complement (big-endian) at off+2..off+3. `buf` must be
    a mutable bytearray."""
    value &= 0xFFFF
    buf[off] = (value >> 8) & 0xFF
    buf[off + 1] = value & 0xFF
    comp = (~value) & 0xFFFF
    buf[off + 2] = (comp >> 8) & 0xFF
    buf[off + 3] = comp & 0xFF
