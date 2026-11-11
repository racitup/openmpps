"""
generic.py - standard ISO 14229 (UDS) data identifiers and their usual formats.

udsoncan defines the standard DID *numbers and names* (udsoncan.common.dids.
DataIdentifier) but no *format* - a ReadDataByIdentifier value is raw bytes until
you say how to read it. This fills that gap for the common identification DIDs (the
0xF18x / 0xF19x range), almost all ASCII strings, so any driver gets them labelled
for free. Manufacturer modules (fiat.py, ...) add their own DIDs and packed layouts.
"""
from . import services
from .records import parse_fields

# DID -> format for standard single-value identification DIDs; the whole record is
# the value. Names come from services.DID_NAME (seeded below from udsoncan where
# available). 'hex' for the binary ones, 'ascii' otherwise.
STANDARD_FMT: dict[int, str] = {
    0xF180: "ascii",   # Boot Software Identification
    0xF181: "ascii",   # Application Software Identification
    0xF182: "ascii",   # Application Data Identification
    0xF183: "ascii",   # Boot Software Fingerprint
    0xF184: "ascii",   # Application Software Fingerprint
    0xF185: "ascii",   # Application Data Fingerprint
    0xF186: "hex",     # Active Diagnostic Session
    0xF187: "ascii",   # Spare Part Number
    0xF188: "ascii",   # ECU Software Number
    0xF189: "ascii",   # ECU Software Version
    0xF18A: "ascii",   # System Supplier Identifier
    0xF18B: "ascii",   # ECU Manufacturing Date
    0xF18C: "ascii",   # ECU Serial Number
    0xF190: "ascii",   # VIN
    0xF191: "ascii",   # ECU Hardware Number
    0xF192: "ascii",   # Supplier ECU Hardware Number
    0xF193: "ascii",   # Supplier ECU Hardware Version
    0xF194: "ascii",   # Supplier Software Number
    0xF195: "ascii",   # Supplier Software Version
}

# Seed any missing names into the shared DID table from udsoncan's standard set, so
# the trace decoder and parse_did() have a name for every DID above.
try:
    from udsoncan.common.dids import DataIdentifier
    _NAME_FROM_ID = DataIdentifier.name_from_id
except Exception:                                    # noqa: BLE001 - names optional
    _NAME_FROM_ID = None

for _did in STANDARD_FMT:
    if _did not in services.DID_NAME and _NAME_FROM_ID:
        name = _NAME_FROM_ID(_did)
        if name:
            services.DID_NAME[_did] = name


def parse_did(did: int, record: bytes) -> list[tuple[str, str]]:
    "One labelled field for a standard DID, or [] if it is not a known standard DID."
    fmt = STANDARD_FMT.get(did)
    if fmt is None:
        return []
    return parse_fields(record, [(services.did_name(did), 0, None, fmt)])
