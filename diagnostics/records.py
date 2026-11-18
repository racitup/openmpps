"""
records.py - the shared record decoder.

Manufacturer modules (fiat.py, suzuki.py, ...) describe each DID / KWP identifier with
a table entry, and this module turns a raw record into labelled fields. Two layers:

  * Standard field parsers - a small registry of byte->string converters for the common
    data types (ascii text, hex dump, big-endian integer, BCD date). A field spec is an
    iterable of (label, offset, length, fmt); `fmt` is a key into that registry (or a
    callable(bytes)->str for a one-off). length None -> from `offset` to end of record.

  * A table entry is always (name, handler). Build entries with field() / block() /
    special() / known() so the name is written once:
        field(label[, fmt, off, length]) - one standard value; name == label
        block(name, spec)                 - several fields under one block name
        special(name, fn)                 - fn(record)->[(label,value),...] does it all
        known(name)                       - known key, no layout yet -> decodes to []
    decode(table, key, record) dispatches on the handler; special callables cover the
    cases a declarative spec cannot (bit-fields, scaled values, variable output).

The mechanism is generic; the LAYOUT (which offsets/types map to which label) is standard-
or manufacturer-specific and lives in generic.py / fiat.py / suzuki.py.
"""
from __future__ import annotations

from typing import Callable

# -- standard field parsers: bytes -> display string --------------------------------


def _ascii(b: bytes) -> str:
    "Latin-1 text with space / NUL padding stripped."
    return b.decode("latin-1", "replace").strip(" \x00").rstrip()


def _hex(b: bytes) -> str:
    "Space-separated uppercase hex bytes."
    return " ".join(f"{x:02X}" for x in b)


def _int(b: bytes) -> str:
    "Big-endian unsigned integer, as decimal."
    return str(int.from_bytes(b, "big")) if b else ""


def _bcd_digit(byte: int) -> int | None:
    "Byte as two BCD digits (0x27 -> 27), or None if either nibble is not 0-9."
    hi, lo = byte >> 4, byte & 0xF
    return hi * 10 + lo if hi < 10 and lo < 10 else None


def _bcd_date(b: bytes) -> str:
    """4-byte BCD date stored as century, year, month, day (20 13 06 27 -> 2013-06-27).
    If the bytes are not a valid BCD date, fall back to raw hex so odd data is still
    shown, not dropped - the DLLs (e.g. O006.dll) only ever hex-dumped these."""
    if len(b) < 4:
        return _hex(b)
    cc, yy, mm, dd = (_bcd_digit(b[i]) for i in range(4))
    if None not in (cc, yy, mm, dd) and 1 <= mm <= 12 and 1 <= dd <= 31:
        return f"{cc * 100 + yy:04d}-{mm:02d}-{dd:02d}"
    return f"{b[0]:02X} {b[1]:02X} {b[2]:02X}{b[3]:02X}"


# fmt name -> converter. Extend here to add a new standard data type for every module.
FMT: dict[str, Callable[[bytes], str]] = {
    "ascii": _ascii,
    "hex": _hex,
    "int": _int,
    "bcd_date": _bcd_date,
}


def parse_fields(record: bytes, spec) -> list[tuple[str, str]]:
    """Slice `record` into [(label, value), ...] per `spec`. `fmt` is a key into FMT or
    a callable(bytes)->str; an unknown fmt string falls back to ascii. A field past the
    end of the record simply yields a short / empty value."""
    out: list[tuple[str, str]] = []
    for label, off, length, fmt in spec:
        chunk = record[off:] if length is None else record[off:off + length]
        conv = fmt if callable(fmt) else FMT.get(fmt, _ascii)
        out.append((label, conv(chunk)))
    return out


# -- table entries: (name, handler) ------------------------------------------------
# handler is a field spec (list, sliced by parse_fields), a callable(record)->fields,
# or None (known key, no layout). The constructors keep the name single-sourced.


def field(label: str, fmt="ascii", off: int = 0, length: int | None = None):
    "Standard single-value entry: name == label, one field spec row."
    return (label, [(label, off, length, fmt)])


def block(name: str, spec):
    "Multi-field entry: one named block, several field spec rows."
    return (name, spec)


def special(name: str, fn: Callable[[bytes], list]):
    "Override entry: a callable(record)->[(label,value),...] does the decode."
    return (name, fn)


def known(name: str):
    "Known key with no layout yet (raw bytes); decodes to []."
    return (name, None)


def decode(table: dict, key: int, record: bytes, *, skip_ff: bool = False
           ) -> list[tuple[str, str]]:
    """Dispatch one record through its table entry -> [(label, value), ...]. Returns []
    for an unknown key or a layout-less (known) entry. With skip_ff=True (ECUs that
    answer unsupported identifiers with filler rather than a negative response), an empty
    or all-0xFF record is treated as 'no data' and dropped."""
    entry = table.get(key)
    if entry is None:
        return []
    _name, handler = entry
    if handler is None:
        return []
    if skip_ff and (not record or all(b == 0xFF for b in record)):
        return []
    if callable(handler):
        return handler(record)
    return parse_fields(record, handler)


def publish_names(table: dict, dest: dict) -> None:
    "Copy each entry's name into a shared name dict, not clobbering existing names."
    for key, (name, _handler) in table.items():
        dest.setdefault(key, name)
