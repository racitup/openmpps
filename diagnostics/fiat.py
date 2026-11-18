"""
fiat.py - Fiat / Marelli manufacturer-specific UDS data identifiers and formatting.

Shared by the Fiat / Alfa Romeo / Lancia Marelli drivers (F011, and the Suzuki MJD
variant later, which reuses much of this). The DID layouts are manufacturer
conventions recovered from the MPPS driver DLLs (e.g. F011.dll PrintEcuIdent /
Uds_ReadEcuIdent_22F1A0 / Uds_ReadImmoOdoStatus); the standard field parsers and the
dispatch live in diagnostics.records, and the standard ISO DIDs in diagnostics.generic.

Each DID is an entry in DIDS (the shared (name, handler) model - see records): field()
for a standard single value, block() for a packed multi-field layout, special() for the
few that need real decoding (status bit-fields, odometer scaling), known() for a DID we
recognise but have no layout for yet. parse_did() dispatches on that.
"""
from . import services
from .records import block, decode, field, known, publish_names, special

# -- DID 0xF1A0: packed ECU identification block (verified against F011.dll) -----
F1A0_IDENT = [
    ("Fiat Hardware Number",         0, 11, "ascii"),
    ("Marelli Hardware Number",     28, 11, "ascii"),
    ("Marelli Software Number",     40, 11, "ascii"),
    ("Fiat Identification Number",  53,  6, "ascii"),
    ("Fiat Iso Code",               59,  6, "hex"),
]

# -- DIDs 0x2000..0x2003, 0x2010: immobiliser / odometer (Uds_ReadImmoOdoStatus) --
# Bit b of the 0x2000 status byte -> (text when set, text when clear | None).
_IMMO_BITS = [
    (0, "New or virgin ECU", None),
    (1, "Start disabled", "Start enabled"),
    (2, "Universal code received", None),
    (3, "Recovery in use", None),
    (4, "Comfort strategy active", None),
    (5, "Faulty key or code error", None),
    (6, "Unknown code", None),
    (7, "No code received", None),
]


def _immo_status(record: bytes) -> list[tuple[str, str]]:
    "0x2000: immobiliser status bit-field (the status byte is record[1] per F011.dll)."
    if len(record) < 2:
        return []
    status, out = record[1], []
    for bit, on, off in _IMMO_BITS:
        if (status >> bit) & 1:
            if on:
                out.append(("ECU Status", on))
        elif off:
            out.append(("ECU Status", off))
    return out


def _odo_km(record: bytes) -> int:
    "24-bit big-endian tenths-of-km at record[0:3] -> km (F011.dll divides by 10)."
    return ((record[0] << 16) | (record[1] << 8) | record[2]) // 10


def _odometer(record):       # 0x2001
    return [("Odometer (km)", str(_odo_km(record)))] if len(record) >= 3 else []


def _odometer_prog(record):  # 0x2002
    return [("Odometer at last programming (km)", str(_odo_km(record)))] \
        if len(record) >= 3 else []


def _prog_status(record):    # 0x2010
    if len(record) < 4:
        return []
    val = (record[0] << 24) | (record[1] << 16) | (record[2] << 8) | record[3]
    return [("ECU programming status", f"{val:04X}")]


# DID -> (name, handler). Built with the records constructors: field/block are
# declarative standard parsers, special wraps a bespoke decoder, known = no layout yet.
DIDS: dict[int, tuple] = {
    0xF1A0: block("ECU Identification", F1A0_IDENT),
    0x2000: special("Immobiliser Status", _immo_status),
    0x2001: special("Odometer", _odometer),
    0x2002: special("Odometer At Last Programming", _odometer_prog),
    0x2003: field("ECU Flash Count", "int", 0, 1),
    0x2010: special("ECU Programming Status", _prog_status),
    0xF184: known("Application Software Fingerprint"),    # 13 raw bytes (F011.dll)
    0xF185: known("Application Data Fingerprint"),        # 13 raw bytes (F011.dll)
}

# Publish the names to the shared DID table (trace decode etc.), without clobbering.
publish_names(DIDS, services.DID_NAME)


def parse_did(did: int, record: bytes) -> list[tuple[str, str]]:
    """Labelled fields for a Fiat DID record, or [] if the DID is unknown or has no
    layout. `record` is the response payload after the 62 <DID> header."""
    return decode(DIDS, did, record)
