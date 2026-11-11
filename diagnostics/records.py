"""
records.py - the generic DID-record slicer.

A field spec is an iterable of (label, offset, length, fmt):
  fmt 'ascii' -> latin-1 text, padding (spaces / NULs) stripped
  fmt 'hex'   -> space-separated uppercase hex bytes
  length None -> from `offset` to the end of the record

The mechanism is generic; the LAYOUT (which offsets map to which label) is standard-
or manufacturer-specific and lives in generic.py / fiat.py / a driver.
"""
from __future__ import annotations


def parse_fields(record: bytes, spec) -> list[tuple[str, str]]:
    """Slice `record` into [(label, value), ...] per `spec`. A field past the end of
    the record simply yields a short/empty value."""
    out: list[tuple[str, str]] = []
    for label, off, length, fmt in spec:
        chunk = record[off:] if length is None else record[off:off + length]
        if fmt == "hex":
            value = " ".join(f"{b:02X}" for b in chunk)
        else:
            value = chunk.decode("latin-1", "replace").strip(" \x00").rstrip()
        out.append((label, value))
    return out
