"""
suzuki.py - Suzuki / Opel / GM Marelli 6-series (MJD 6xx / 603) ECU identification.

The 8DS (Suzuki Swift) and its Opel/GM siblings answer the older KWP service 0x1A
(ReadECUIdentification), NOT UDS 0x22 ReadDataByIdentifier like the Fiat 8-series (see
diagnostics.fiat). Identify reads a set of single-value identifiers, each `1A <id>`,
with no SecurityAccess. Layouts recovered from O006.dll (Uds_ReadEcuIdent_1A + its ident
display); the one DLL serves Opel/GM/Suzuki, so its "Opel ..." labels are generalised
here. The generic slicing lives in diagnostics.records.

Hardware-verified identifier set on the 8DS (from a read-only CAN sniff + our own identify
trace): 0x8E (part number "33920-60P0"), 0x8A (part number + '*'), 0x90 (VIN), 0x8D
(2 bytes, 00 01) and 0x99 (programming date, e.g. 2013-06-27). 0x92/0x97 are supported
but returned all-0xFF filler on the test car; 0xC1/0x96 are not supported (7F). read_did_
kwp / parse_ident skip any identifier the ECU does not answer or that is all-FF filler.
"""
from .records import parse_fields


def _bcd(b: int) -> int | None:
    "Byte as two BCD digits (0x27 -> 27), or None if either nibble is not 0-9."
    hi, lo = b >> 4, b & 0xF
    return hi * 10 + lo if hi < 10 and lo < 10 else None


def _prog_date(record: bytes) -> list[tuple[str, str]]:
    """0x99: 4-byte programming date, stored BCD as century, year, month, day - e.g.
    20 13 06 27 = 2013-06-27. O006.dll just hex-dumps it ("%02X %02X %02X%02X" ->
    "20 13 0627"), which happens to print the BCD digits but is not a readable date; we
    decode it to ISO YYYY-MM-DD. If any byte is not valid BCD (or the month/day are out
    of range), fall back to the DLL's raw hex so odd data is still shown, not dropped."""
    if len(record) < 4:
        return []
    cc, yy, mm, dd = (_bcd(record[i]) for i in range(4))
    if None not in (cc, yy, mm, dd) and 1 <= mm <= 12 and 1 <= dd <= 31:
        return [("Programming Date", f"{cc * 100 + yy:04d}-{mm:02d}-{dd:02d}")]
    return [("Programming Date",                      # not a valid BCD date -> raw hex
             f"{record[0]:02X} {record[1]:02X} {record[2]:02X}{record[3]:02X}")]


# KWP 0x1A identifier -> (human name, handler). handler is a field spec for the slicer
# (diagnostics.records.parse_fields) or a callable(record) -> [(label, value), ...].
# Labels follow O006.dll's ident display with its "Opel" prefix dropped (shared DLL).
IDENTS: dict[int, tuple[str, object]] = {
    # 8DS set - confirmed from the read-only sniff. Labels for 0x8A/0x8D are PROVISIONAL
    # (meaning not yet confirmed - see the driver); 0x8E is clearly the part number.
    0x8E: ("Part Number",         [("Part Number",         0, None, "ascii")]),
    0x8A: ("Part Number (alt)",   [("Part Number (alt)",   0, None, "ascii")]),
    0x8D: ("Identifier 8D",       [("Identifier 8D",       0, None, "hex")]),
    # Common to both 8DS and 6-series:
    0x90: ("VIN",                 [("VIN",                 0, None, "ascii")]),
    # 6-series set (O006.dll labels) - all tested on the 8DS (identify trace 261111_1906):
    # 0x99 answers (programming date); 0xC1/0x96 -> 7F (not supported); 0x92/0x97 answer but
    # all-0xFF filler, so their O006 labels are not value-confirmed on this ECU.
    0xC1: ("Hardware Number",     [("Hardware Number",     0, None, "ascii")]),
    0x92: ("Marelli Hardware No", [("Marelli Hardware No", 0, None, "ascii")]),
    0x96: ("Marelli Software No", [("Marelli Software No", 0, None, "ascii")]),
    0x97: ("Engine Code",         [("Engine Code",         0, None, "ascii")]),
    0x99: ("Programming Date",    _prog_date),
}


def parse_ident(id: int, record: bytes) -> list[tuple[str, str]]:
    """Labelled fields for a KWP 0x1A identifier record (the payload after the 5A <id>
    header), or [] if the identifier is unknown or carries no real data (empty, or all
    0xFF - the 8DS answers some identifiers with filler rather than a negative response)."""
    entry = IDENTS.get(id)
    if not entry:
        return []
    if not record or all(b == 0xFF for b in record):
        return []
    handler = entry[1]
    if callable(handler):
        return handler(record)
    return parse_fields(record, handler)
