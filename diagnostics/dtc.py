"""
dtc.py - read / clear Diagnostic Trouble Codes (UDS services 0x19 and 0x14).

Parallel to did.py: small utilities the drivers use. A DTC comes back as the SAE
J2012 code - a category letter (P/C/B/U, the top 2 bits of the first byte) plus a
14-bit number - e.g. P0401. Each record on the wire is 4 bytes: two code bytes, a
failure-type byte, and a status byte; we surface the code and the status.

read_and_clear() mirrors what F011.dll's EcuData does during identify: read the
stored codes and, if any are present, clear them - some ECUs refuse to start
programming while fault codes are stored.
"""
from __future__ import annotations

import os

from ..protocol.uds import UdsError

_CATEGORY = "PCBU"            # top 2 bits of the first DTC byte -> letter

# DTC description files (ecu/DtcCodes/*.Ini), as MPPS ships them: a [Codes] section
# of CODE=text, looked up by the formatted code (what F011.dll's LookupDtcText does
# via GetPrivateProfileString). Generic.Ini holds the standard OBD-II codes.
_DTC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "ecu", "DtcCodes")
_desc_cache: dict[str, dict[str, str]] = {}


def _load_descriptions(path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        # The MPPS ini files are Windows-1252 (smart quotes, dashes in the 0x80-0x9F
        # range), so decode as cp1252, not latin-1, to render them correctly.
        with open(path, encoding="cp1252", errors="replace") as f:
            section = None
            for line in f:
                s = line.strip()
                if not s or s[0] == ";":
                    continue
                if s[0] == "[" and s.endswith("]"):
                    section = s[1:-1].lower()
                elif section == "codes" and "=" in line:
                    key, val = line.split("=", 1)
                    out[key.strip().upper()] = val.strip()
    except OSError:
        pass                                            # no file -> no descriptions
    return out


def descriptions(ini: str = "Generic.Ini") -> dict[str, str]:
    "Cached {CODE: text} from an ecu/DtcCodes ini ([Codes] section)."
    if ini not in _desc_cache:
        _desc_cache[ini] = _load_descriptions(os.path.join(_DTC_DIR, ini))
    return _desc_cache[ini]


def describe(code: str, ini: str = "Generic.Ini") -> str:
    "Human text for a DTC code (e.g. 'P0401'), or '' if not in the ini."
    return descriptions(ini).get(code.upper(), "")


def _format_dtc(b0: int, b1: int) -> str:
    return f"{_CATEGORY[(b0 >> 6) & 3]}{((b0 & 0x3F) << 8) | b1:04X}"


def read_dtcs(uds, status_mask: int = 0x08) -> list[tuple[str, int]]:
    """ReadDTCInformation reportDTCByStatusMask (19 02 <mask>); F011.dll uses mask
    0x08. Returns [(code, status), ...]; [] if none or on no/negative response.
    Response: 59 02 <availabilityMask> then one 4-byte record per DTC."""
    try:
        resp = uds.request(bytes((0x19, 0x02, status_mask)))
    except UdsError:
        return []
    if not resp or resp[0] != 0x59:
        return []
    records = resp[3:]                               # skip 59, 02, availabilityMask
    out = []
    for i in range(0, len(records) // 4 * 4, 4):
        b0, b1, _ftb, status = records[i:i + 4]
        out.append((_format_dtc(b0, b1), status))
    return out


def clear_dtcs(uds, group: int = 0xFFFFFF) -> bool:
    "ClearDiagnosticInformation (14 <group:3 BE>); F011.dll clears all (0xFFFFFF)."
    try:
        resp = uds.request(bytes((0x14, (group >> 16) & 0xFF,
                                  (group >> 8) & 0xFF, group & 0xFF)))
    except UdsError:
        return False
    return bool(resp) and resp[0] == 0x54


def read_and_clear(uds, status_mask: int = 0x08,
                   group: int = 0xFFFFFF) -> tuple[list[tuple[str, int]], bool]:
    """Read the stored DTCs and, if any, clear them (what F011.dll does before
    programming). Returns (codes_found, cleared) - cleared is False when there was
    nothing to clear or the clear was not acked."""
    codes = read_dtcs(uds, status_mask)
    cleared = clear_dtcs(uds, group) if codes else False
    return codes, cleared
