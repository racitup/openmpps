"""
Shared UDS service / NRC / DID name tables, built from udsoncan, with hooks for
manufacturer-specific additions. Used by the decoder (decode.py) and the builder
(build.py). KWP2000 reuses these where its SIDs overlap UDS (added later).
"""
from udsoncan import Response
import udsoncan.services as _svc

NEGATIVE_RESPONSE_SID = 0x7F

# Built once from udsoncan: request-SID and positive-response-SID -> name/class.
REQUEST_SID_NAME: dict[int, str] = {}
RESPONSE_SID_NAME: dict[int, str] = {}
SERVICE_BY_REQUEST_SID: dict[int, type] = {}

for _n in dir(_svc):
    _c = getattr(_svc, _n)
    if isinstance(_c, type) and _n[0].isupper() and hasattr(_c, "request_id"):
        try:
            _rq, _rs = _c.request_id(), _c.response_id()
        except Exception:            # noqa: BLE001 - skip anything without a clean SID pair
            continue
        REQUEST_SID_NAME[_rq] = _c.get_name()
        RESPONSE_SID_NAME[_rs] = _c.get_name()
        SERVICE_BY_REQUEST_SID[_rq] = _c

# Manufacturer-specific / vendor SIDs the UDS set doesn't cover (e.g. MPPS
# programming modes). Register at startup: register_manufacturer_sid(0xBA, "StartRoutine").
MANUFACTURER_SID_NAME: dict[int, str] = {}


def register_manufacturer_sid(sid: int, name: str) -> None:
    MANUFACTURER_SID_NAME[sid] = name


def sid_name(sid: int) -> str:
    """Human name for any SID (request, positive-response, or manufacturer)."""
    return (REQUEST_SID_NAME.get(sid)
            or RESPONSE_SID_NAME.get(sid)
            or MANUFACTURER_SID_NAME.get(sid)
            or f"SID 0x{sid:02X}")


def nrc_name(code: int) -> str:
    """Human name for a negative-response code (NRC)."""
    try:
        name = Response.Code.get_name(code)
    except Exception:                # noqa: BLE001
        name = None
    return name or f"NRC 0x{code:02X}"


# Well-known / standard DIDs -> name. Extend with vehicle/manufacturer DIDs.
DID_NAME: dict[int, str] = {
    0xF186: "Active Session",
    0xF187: "Spare Part Number",
    0xF188: "ECU Software Number",
    0xF189: "ECU Software Version",
    0xF18A: "System Supplier Identifier",
    0xF18C: "ECU Serial Number",
    0xF190: "VIN",
    0xF191: "ECU Hardware Number",
    0xF194: "Supplier SW Number",
    0xF195: "Supplier SW Version",
}


def did_name(did: int) -> str:
    return DID_NAME.get(did, f"DID 0x{did:04X}")
