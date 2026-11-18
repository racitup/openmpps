"""
suzuki.py - Suzuki / Opel / GM Marelli 6-series (MJD 6xx / 603) ECU identification.

The 8DS (Suzuki Swift) and its Opel/GM siblings answer the older KWP service 0x1A
(ReadECUIdentification), NOT UDS 0x22 ReadDataByIdentifier like the Fiat 8-series (see
diagnostics.fiat). Identify reads a set of single-value identifiers, each `1A <id>`,
with no SecurityAccess. Layouts recovered from O006.dll (Uds_ReadEcuIdent_1A + its ident
display); the one DLL serves Opel/GM/Suzuki, so its "Opel ..." labels are generalised
here. Each identifier is an entry in IDENTS (same (name, handler) model as fiat.DIDS);
the standard field parsers and the dispatch live in diagnostics.records.

Hardware-verified identifier set on the 8DS (from a read-only CAN sniff + our own identify
trace): 0x8E (part number "33920-60P0"), 0x8A (part number + '*'), 0x90 (VIN), 0x8D
(2 bytes, 00 01) and 0x99 (programming date, e.g. 2013-06-27). 0x92/0x97 are supported
but returned all-0xFF filler on the test car; 0xC1/0x96 are not supported (7F). parse_ident
skips (skip_ff) any identifier the ECU does not answer or that is all-FF filler.
"""
from .records import decode, field

# KWP 0x1A identifier -> (name, handler). Built with records.field() so each is a
# standard single-value parser; the fmt picks the data type (ascii / hex / bcd_date).
# Labels follow O006.dll's ident display with its "Opel" prefix dropped (shared DLL).
IDENTS: dict[int, tuple] = {
    # 8DS set - confirmed from the read-only sniff. Labels for 0x8A/0x8D are PROVISIONAL
    # (meaning not yet confirmed - see the driver); 0x8E is clearly the part number.
    0x8E: field("Component ID"),
    0x8A: field("Part Number"),
    0x8D: field("Version", "hex"),
    # Common to both 8DS and 6-series:
    0x90: field("VIN"),
    # 6-series set (O006.dll labels) - all tested on the 8DS (identify trace 261111_1906):
    # 0x99 answers (programming date); 0xC1/0x96 -> 7F (not supported); 0x92/0x97 answer but
    # all-0xFF filler, so their O006 labels are not value-confirmed on this ECU.
    0xC1: field("Hardware Number"),
    0x92: field("Marelli Hardware No"),
    0x96: field("Marelli Software No"),
    0x97: field("Engine Code"),
    0x99: field("Programming Date", "bcd_date"),
}


def parse_ident(id: int, record: bytes) -> list[tuple[str, str]]:
    """Labelled fields for a KWP 0x1A identifier record (the payload after the 5A <id>
    header), or [] if the identifier is unknown or carries no real data (empty, or all
    0xFF - the 8DS answers some identifiers with filler rather than a negative response)."""
    return decode(IDENTS, id, record, skip_ff=True)
