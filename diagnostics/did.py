"""
did.py - read one ECU data identifier and turn it into labelled fields.

The wrapper the drivers use to build an identity log: hand it the UDS client, an
identifier and a parser (did, record) -> [(label, value), ...]. The parser can be a
manufacturer module (diagnostics.fiat.parse_did) or the standard one
(diagnostics.generic.parse_did). One identifier may yield several fields (e.g. the Fiat
immobiliser status), so each read returns a list:

    fields = []
    fields += read_did_uds(uds, 0xF1A0, fiat.parse_did)    # Fiat ECU id (UDS 22 F1A0)
    fields += read_did_uds(uds, 0xF190, generic.parse_did) # standard VIN

read_did_uds / read_did_kwp share the same shape but differ in the post-parser fallback:
UDS DIDs fall back to the standard DID catalogue; KWP 0x1A ids (manufacturer-specific, no
catalogue) treat the parser as authoritative. An identifier the ECU does not answer
(negative response) contributes nothing.
"""
from __future__ import annotations

from ..protocol.uds import UdsError
from . import generic, services


def read_did_uds(uds, did: int, parser=None) -> list[tuple[str, str]]:
    """Read UDS DID `did` (service 0x22) via `uds`, parse it, and return
    [(label, value), ...]. Tries `parser` first, then the standard-DID parser, then a
    raw-hex fallback. Returns [] if the ECU gives no (positive) response for this DID.
    (KWP 0x1A ids use read_did_kwp, which has no standard-catalogue fallback.)"""
    try:
        record = uds.read_ident(did)["data"]
    except UdsError:
        return []                                   # DID not supported / no answer
    fields = parser(did, record) if parser else []
    if not fields:
        fields = generic.parse_did(did, record)
    if not fields:
        fields = [(services.did_name(did), record.hex())]
    return fields


def read_did_kwp(uds, did: int, parser=None) -> list[tuple[str, str]]:
    """Read KWP identifier `did` (service 0x1A) via `uds`, parse it, and return
    [(label, value), ...]. The 0x1A analogue of read_did_uds (which uses UDS 0x22), for
    the Opel/GM/Suzuki Marelli 6-series. The parser is authoritative: unlike read_did_uds
    there is no standard-catalogue fallback (1-byte 0x1A ids are manufacturer-specific),
    so a parser returning [] (all-0xFF filler / an id this ECU doesn't use) skips the row.
    Returns [] if the ECU gives no positive response; without a parser, raw hex."""
    try:
        record = uds.read_ident(did)["data"]        # uds client must be kwp=True (1A)
    except UdsError:
        return []                                   # identifier not supported / no answer
    if parser is not None:
        return parser(did, record)
    return [(f"Identifier {did:#04X}", record.hex())]
