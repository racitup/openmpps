"""
dtc.py - read / clear Diagnostic Trouble Codes, in two protocol flavours.

Parallel to did.py: small utilities the drivers use. A DTC comes back as the SAE
J2012 code - a category letter (P/C/B/U, the top 2 bits of the first byte) plus a
14-bit number - e.g. P0401. We surface the code and a status byte.

Two families of ECU, two service sets - same code format, different wire services:

  * UDS (ISO 14229) - the Fiat 8-series (F011). read_dtcs_uds()/clear_dtcs_uds():
      read  = 19 02 <statusMask>  -> 59 02 <availMask> + 4-byte records
              (code_hi, code_lo, failureType, status)
      clear = 14 <group:3 BE>     -> 54          (group 0xFFFFFF = all)
  * KWP2000 (ISO 14230) - the Suzuki/Opel/GM 6-series (O006). read_dtcs_kwp()/
    clear_dtcs_kwp():
      read  = 18 <statusFilter> <group:2 BE> -> 58 <count> + 3-byte records
              (code_hi, code_lo, status)      (NB different service 0x18, and a
              shorter record - no failure-type byte)
      clear = 14 <group:2 BE>    -> 54          (SAME service 0x14, but a 2-byte
              group 0xFF00, not UDS's 3-byte 0xFFFFFF)

read_and_clear_uds() / read_and_clear_kwp() mirror what the DLLs' EcuData does during
identify: read the stored codes and, if any are present, clear them - some ECUs
refuse to start programming while fault codes are stored.
"""
from __future__ import annotations

import importlib.util
import os
import threading

from ..protocol.uds import UdsError

_CATEGORY = "PCBU"            # top 2 bits of the first DTC byte -> letter

# DTC descriptions come from the Wal33D dtc-database (git submodule at
# diagnostics/DtcCodes/dtc-database, MIT). We use ITS Python client (python/dtc_database.py,
# which reads the bundled SQLite db) rather than parsing the data ourselves. The client is
# not an installed package, so load it by file path, once. If the submodule has not been
# initialised ('git submodule update --init', run by Setup.bat), lookups just return ''.
_CLIENT_PY = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),                       # openmpps/diagnostics/
    "DtcCodes", "dtc-database", "python", "dtc_database.py")
_client_class = None                     # cached DTCDatabase class, False if unavailable
_client_lock = threading.Lock()


def _load_client():
    "Wal33D's DTCDatabase class (loaded from the submodule by path, once). None if absent."
    global _client_class
    if _client_class is None:
        with _client_lock:
            if _client_class is None:
                _client_class = _import_client()
    return _client_class or None


def _import_client():
    import sys
    try:
        spec = importlib.util.spec_from_file_location("wal33d_dtc_database", _CLIENT_PY)
        if spec is None or spec.loader is None:
            return False
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod         # the module's @dataclass needs it registered
        spec.loader.exec_module(mod)
        return mod.DTCDatabase
    except Exception:                        # submodule not initialised, import error, ...
        return False


def describe(code: str, manufacturer: str | None = None) -> str:
    """Human text for a DTC (e.g. 'P0401') from the dtc-database, or '' if unknown or the
    submodule is not initialised. `manufacturer` is the vehicle OEM (the make shown in the
    UI dropdown / driver descriptor, e.g. 'Suzuki'): the lookup is manufacturer-first,
    generic-second (their get_description) - an OEM-specific definition wins, else the
    standard SAE text, else ''. With no manufacturer it is generic-ONLY: we drop their
    manufacturer=None fallback, which would otherwise return an arbitrary brand's meaning
    for a code with no generic row (e.g. P1642 -> a GM definition)."""
    cls = _load_client()
    if cls is None:
        return ""
    try:
        db = cls()                           # opens the bundled SQLite db (per call, thread-safe)
    except Exception:
        return ""
    try:
        if manufacturer:
            return db.get_description(code, manufacturer) or ""
        dtc = db.get_dtc(code)               # generic-only: reject a manufacturer-only row
        return dtc.description if (dtc and dtc.is_generic) else ""
    except Exception:
        return ""
    finally:
        try:
            db.close()
        except Exception:
            pass


# statusOfDTC decode. UDS (ISO 14229, service 0x19) uses the independent bit flags in
# _STATUS_BITS; KWP2000 (ISO 14230-3, service 0x18) packs fields instead - see
# _decode_status_kwp. The MIL bit (0x80) is common to both. The O006/F011 DLLs never
# decoded the byte.
_STATUS_BITS = (
    (0x01, "testFailed"),
    (0x02, "testFailedThisOperationCycle"),
    (0x04, "pendingDTC"),
    (0x08, "confirmedDTC"),
    (0x10, "testNotCompletedSinceLastClear"),
    (0x20, "testFailedSinceLastClear"),
    (0x40, "testNotCompletedThisOperationCycle"),
    (0x80, "warningIndicatorRequested"),     # MIL / warning lamp requested
)
MIL = 0x80                                   # warningIndicatorRequested bit (UDS and KWP)

# KWP2000 statusOfDTC: bit 7 warningLamp, bits 6-5 storageState, bit 4 readinessFlag,
# bits 3-0 fault symptom.
_KWP_STORAGE_STATE = (
    "noDTCDetected",                         # 00
    "storedNotPresent",                      # 01: stored, not present at time of request
    "maturingIntermittent",                  # 10
    "presentAtTimeOfRequest",                # 11
)


def _decode_status_kwp(status: int) -> list[str]:
    out = [_KWP_STORAGE_STATE[(status >> 5) & 3]]
    out.append("testNotComplete" if status & 0x10 else "testComplete")
    if status & 0x0F:
        out.append(f"symptom 0x{status & 0x0F:X}")
    if status & MIL:
        out.append("warningLampOn")
    return out


def decode_status(status: int, kwp: bool = False) -> list[str]:
    """The statusOfDTC as names, for the trace: ISO 14229 bit names (low bit first), or
    the ISO 14230-3 fields when kwp=True (byte from KWP2000 service 0x18)."""
    if kwp:
        return _decode_status_kwp(status)
    return [name for mask, name in _STATUS_BITS if status & mask]


def status_value(status: int, description: str = "") -> str:
    """Identify-window Value for a DTC: '<description> (0xNN)', with ' [MIL]' appended when
    the warning-indicator (MIL) bit is set. The raw status byte is always shown; the full
    bit decode goes to the trace at TraceLevel.DECODED (see decode_status)."""
    hexpart = f"(0x{status:02X})"
    val = f"{description} {hexpart}" if description else hexpart
    return f"{val} [MIL]" if status & MIL else val


def _format_dtc(b0: int, b1: int) -> str:
    return f"{_CATEGORY[(b0 >> 6) & 3]}{((b0 & 0x3F) << 8) | b1:04X}"


def read_dtcs_uds(uds, status_mask: int = 0x08) -> list[tuple[str, int]]:
    """UDS ReadDTCInformation reportDTCByStatusMask (19 02 <mask>); F011.dll uses mask
    0x08. Returns [(code, status), ...]; [] if none or on no/negative response.
    Response: 59 02 <availabilityMask> then one 4-byte record per DTC. (KWP2000 ECUs use
    the different service read_dtcs_kwp - 0x18 - instead.)"""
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


def clear_dtcs_uds(uds, group: int = 0xFFFFFF) -> bool:
    """UDS ClearDiagnosticInformation (14 <group:3 BE>); F011.dll clears all (0xFFFFFF).
    Same service number as clear_dtcs_kwp (0x14), but a 3-byte group vs KWP's 2-byte."""
    try:
        resp = uds.request(bytes((0x14, (group >> 16) & 0xFF,
                                  (group >> 8) & 0xFF, group & 0xFF)))
    except UdsError:
        return False
    return bool(resp) and resp[0] == 0x54


def read_and_clear_uds(uds, status_mask: int = 0x08,
                       group: int = 0xFFFFFF) -> tuple[list[tuple[str, int]], bool]:
    """Read the stored DTCs and, if any, clear them (what F011.dll does before
    programming), over UDS. Returns (codes_found, cleared) - cleared is False when there
    was nothing to clear or the clear was not acked. (KWP2000 ECUs use
    read_and_clear_kwp.)"""
    codes = read_dtcs_uds(uds, status_mask)
    cleared = clear_dtcs_uds(uds, group) if codes else False
    return codes, cleared


# -- KWP2000 (ISO 14230) variants - Suzuki/Opel/GM 6-series (O006.dll) ---------

def read_dtcs_kwp(uds, status: int = 0x00,
                  group: int = 0xFF00) -> list[tuple[str, int]]:
    """KWP2000 readDiagnosticTroubleCodesByStatus (18 <statusFilter> <group:2 BE>);
    O006.dll (Uds_ReadDtcByStatus_18) uses statusFilter 0x00, group 0xFF00 (all). The
    KWP2000 analogue of read_dtcs_uds - a DIFFERENT service number (0x18, not UDS's 0x19 02)
    with a different response: 58 <count> then one 3-byte record per DTC (code_hi,
    code_lo, status), vs UDS's 59 02 <availMask> and 4-byte records (the KWP record has
    no failure-type byte). The code format (P/C/B/U + 14-bit) is identical. Returns
    [(code, status), ...]; [] if none or on no/negative response."""
    try:
        resp = uds.request(bytes((0x18, status, (group >> 8) & 0xFF, group & 0xFF)))
    except UdsError:
        return []
    if not resp or resp[0] != 0x58:
        return []
    count = resp[1]                                  # 58 <count> then 3-byte records
    records = resp[2:]
    out = []
    for i in range(0, min(count, len(records) // 3) * 3, 3):
        b0, b1, status_b = records[i:i + 3]
        out.append((_format_dtc(b0, b1), status_b))
    return out


def clear_dtcs_kwp(uds, group: int = 0xFF00) -> bool:
    """KWP2000 clearDiagnosticInformation (14 <group:2 BE>); O006.dll
    (Uds_ClearDtc_14) clears group 0xFF00 (all). The service number (0x14) and positive
    response (0x54) are the SAME as the UDS clear_dtcs_uds; the only difference is the group
    is 2 bytes here (0xFF00) vs UDS's 3 bytes (0xFFFFFF)."""
    try:
        resp = uds.request(bytes((0x14, (group >> 8) & 0xFF, group & 0xFF)))
    except UdsError:
        return False
    return bool(resp) and resp[0] == 0x54


def read_and_clear_kwp(uds, status: int = 0x00,
                       group: int = 0xFF00) -> tuple[list[tuple[str, int]], bool]:
    """KWP2000 read-then-clear, mirroring O006.dll's Uds_ReadAndClearDTCs (read via
    0x18; if any codes, clear via 0x14). The KWP2000 analogue of read_and_clear_uds.
    Returns (codes_found, cleared)."""
    codes = read_dtcs_kwp(uds, status)
    cleared = clear_dtcs_kwp(uds, group) if codes else False
    return codes, cleared
