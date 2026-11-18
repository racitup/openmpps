"""
kwp.py - KWP2000 (ISO 14230) over K-line, as a thin client over the generic Cable API.

This is the K-line counterpart to uds.py. It needs almost nothing of its own because the
cable already frames K-line the way it frames ISO-TP for CAN: the driver opens the channel
with cable.open_kline(... target, source ...), and from then on cable.write()/cable.read()
move plain service bytes (the cable adds/strips the KWP [fmt][target][source] header and the
checksum). So every message-level service inherited from UdsClient - security_access (0x27),
read_memory_by_address (0x23), read_ident (1A), the bare-3E tester_present - works unchanged
over K-line; this subclass adds only the one thing K-line has that CAN does not: the fast-init
StartCommunication handshake that brings the session up.

    cable.open_kline(baud, 8, 0, 1, target=0x10, source=0x01)   # channel + addressing
    kwp = KwpClient(cable)
    kwp.start_communication()                                   # fast-init (this module)
    kwp.security_access(level, key_fn, seed_len=2)              # inherited from UdsClient
    data = kwp.read_memory_by_address(addr, length)            # inherited from UdsClient

The physical layer (fast-init pulse, half-duplex timing, checksum) is the cable's; the service
semantics are UdsClient's; this file is just the KWP session glue between them.
"""
from __future__ import annotations

from .uds import UdsClient, UdsError


class KwpClient(UdsClient):
    """UdsClient specialised for KWP2000 over K-line. Uses the KWP dialect (kwp=True: bare 3E,
    1A ident) and adds start_communication()/stop_communication(); all request/response I/O,
    SecurityAccess and ReadMemoryByAddress are inherited and run over the cable's K-line
    write()/read() branch. The caller opens/closes the channel (cable.open_kline / close_kline)
    exactly as the CAN drivers call open_can / close_can."""

    # StartCommunication positive response SID = service + 0x40 (0x81 -> 0xC1).
    _SC_POSITIVE = 0xC1

    def __init__(self, cable):
        super().__init__(cable, kwp=True)

    def start_communication(self, service: bytes = b"\x81") -> bytes:
        """KWP2000 StartCommunication. The APPLICATION logic is here: we send service 0x81 and
        require a 0xC1 (= 0x81 + 0x40) reply. The physical fast-init (wake pulse + framing) is
        delegated to the cable (kline_fast_init), the one part the protocol layer cannot do
        itself. Returns the stripped reply; raises UdsError if the ECU did not answer (bad
        K-line pin/baud, wrong address, or ignition off)."""
        resp = self.cable.kline_fast_init(bytes(service))
        if not resp or resp[0] != self._SC_POSITIVE:
            raise UdsError(
                "K-line StartCommunication: no fast-init response "
                f"(want {self._SC_POSITIVE:#04x} ..., got {resp.hex() if resp else '(none)'})")
        return resp

    def stop_communication(self) -> bytes | None:
        """KWP2000 StopCommunication (0x82) - tidy session teardown. Best-effort: returns the
        reply (0xC2 on success) or None. Most reads just reset the ECU (11) instead."""
        try:
            return self.request(b"\x82")
        except UdsError:
            return None
