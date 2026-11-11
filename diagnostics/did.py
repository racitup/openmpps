"""
did.py - read one UDS data identifier and turn it into labelled fields.

The wrapper the drivers use to build an identity log: hand it the UDS client, a DID
number and a parser (did, record) -> [(label, value), ...]. The parser can be a
manufacturer module (diagnostics.fiat.parse_did) or the standard one
(diagnostics.generic.parse_did). One DID may yield several fields (e.g. the Fiat
immobiliser status), so each read returns a list:

    fields = []
    fields += read_did(uds, 0xF1A0, fiat.parse_did)      # Fiat ECU identification
    fields += read_did(uds, 0xF190, generic.parse_did)   # standard VIN

A DID the ECU does not answer (negative response) contributes nothing.
"""
from __future__ import annotations

from ..protocol.uds import UdsError
from . import generic, services


def read_did(uds, did: int, parser=None) -> list[tuple[str, str]]:
    """Read `did` via `uds`, parse it, and return [(label, value), ...]. Tries
    `parser` first, then the standard-DID parser, then a raw-hex fallback. Returns
    [] if the ECU gives no (positive) response for this DID."""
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
