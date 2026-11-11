"""
Generic passive decoder base for the trace view.

A CanDecoder turns the bytes a cable reads/writes into trace rows
(id, data, direction, decode_text) for the UI. By DEFAULT it treats each payload as
an actual CAN frame's data field and runs ISO-TP (ISO 15765-2, via can-isotp) + UDS
(ISO 14229, via udsoncan) over it - a plain, cable-agnostic CAN decoder that handles
both 11- and 29-bit ids and multi-frame reassembly.

Cables whose read/write bytes are NOT raw CAN frames (e.g. the MPPS AMT cable's
in-band command protocol) subclass this and override _decode_tx / _decode_rx; the
shared pieces - channel state, the TX/RX dispatch, id formatting, and the UDS
interpretation - are reused.

The arbitration ids are set once at open via OpenCAN (they are not in the per-frame
bytes), so the decoder fills the ID column from them, picking RX or TX by direction.
"""
from __future__ import annotations

from typing import Optional, TYPE_CHECKING

from isotp import CanMessage
from isotp.protocol import PDU
from udsoncan import Request, Response

from . import services as svc

if TYPE_CHECKING:                       # type hints only - avoids a protocol<->cable cycle
    from ..protocol.transport import CANTransportMode

# One decoded trace row: (id, data_hex, direction, decode_text).
TraceRow = tuple[str, str, str, str]

_FC_FLAG = {0: "CTS", 1: "WAIT", 2: "OVFLW"}


class _Reasm:
    """A partial multi-frame ISO-TP message (one per direction)."""
    __slots__ = ("total", "buf")

    def __init__(self, total: int, buf: bytearray) -> None:
        self.total = total
        self.buf = buf


class CanDecoder:
    """Base / default CAN trace decoder: treats each payload as a CAN frame and does
    ISO-TP + UDS. Keep one instance per session so the channel ids and multi-frame
    reassembly persist across frames. Subclass and override _decode_tx / _decode_rx
    for cables whose bytes are framed differently (e.g. MppsCanDecoder)."""

    def __init__(self) -> None:
        self.rx_id: Optional[int] = None            # id we receive on
        self.tx_id: Optional[int] = None            # id we send on
        self.mode: Optional[CANTransportMode] = None  # transport mode of the open channel
        self._asm: dict[bool, _Reasm] = {}          # is_rx -> partial multi-frame message
        # False = framing/reassembly only, no UDS interpretation (the Tracer's
        # FRAMES level); the decode column is then dropped anyway.
        self.describe: bool = True

    def reset(self) -> None:
        self._asm = {}

    def OpenCAN(self, rx_id: Optional[int], tx_id: Optional[int],
                mode: Optional[CANTransportMode]) -> None:
        """Record the channel a cable just opened: the arbitration ids (which are not
        present in the per-frame bytes, so the decoder needs them to fill the ID
        column) and the CANTransportMode. Subclasses may extend this."""
        self.rx_id = rx_id
        self.tx_id = tx_id
        self.mode = mode
        self.reset()

    # --------------------------------------------------------------- entry
    def decode(self, data: bytes, is_rx: bool) -> Optional[TraceRow]:
        """Decode one read/write payload into a TraceRow
        (id_str, data_hex, direction, decode_text) for the UI trace table, or None to
        suppress the row (e.g. an intermediate read of a split response)."""
        data = bytes(data)
        return self._decode_rx(data) if is_rx else self._decode_tx(data)

    def _decode_tx(self, data: bytes) -> Optional[TraceRow]:
        return self._decode_frame(data, self.tx_id, is_rx=False)

    def _decode_rx(self, data: bytes) -> Optional[TraceRow]:
        return self._decode_frame(data, self.rx_id, is_rx=True)

    # ----------------------------------------------------- generic CAN frame
    def _decode_frame(self, data: bytes, arb_id: Optional[int], is_rx: bool) -> TraceRow:
        """Decode `data` as a raw CAN frame's data field: parse the ISO-TP PCI (via
        can-isotp's PDU), reassemble multi-frame messages, and interpret the UDS.
        Works for 11- and 29-bit ids alike (the id only affects how it is shown and
        the extended-id flag; the ISO-TP PCI is identical for both)."""
        id_str = self._id_str(arb_id)
        direction = "RX" if is_rx else "TX"
        data_hex = self._hex(data)
        if not data:
            return (id_str, "", direction, "(empty)")
        try:
            msg = CanMessage(arbitration_id=arb_id or 0, data=data,
                             extended_id=(arb_id or 0) > 0x7FF)
            pdu = PDU(msg)
        except Exception:                            # noqa: BLE001 - not a valid ISO-TP frame
            return (id_str, data_hex, direction, "(not ISO-TP)")

        if pdu.type == PDU.Type.SINGLE_FRAME:
            return (id_str, data_hex, direction, "SF: " + self._uds(bytes(pdu.data)))

        if pdu.type == PDU.Type.FIRST_FRAME:
            self._asm[is_rx] = _Reasm(pdu.length, bytearray(pdu.data))
            return (id_str, data_hex, direction,
                    f"FF len={pdu.length}: " + self._uds(bytes(pdu.data), partial=True))

        if pdu.type == PDU.Type.CONSECUTIVE_FRAME:
            r = self._asm.get(is_rx)
            if r is None:
                return (id_str, data_hex, direction, f"CF seq={pdu.seqnum} (no FirstFrame)")
            r.buf += pdu.data
            if len(r.buf) >= r.total:
                full = bytes(r.buf[:r.total])
                del self._asm[is_rx]
                return (id_str, data_hex, direction, f"CF seq={pdu.seqnum} -> " + self._uds(full))
            return (id_str, data_hex, direction, f"CF seq={pdu.seqnum}")

        if pdu.type == PDU.Type.FLOW_CONTROL:
            fs = _FC_FLAG.get(pdu.flow_status, pdu.flow_status)
            return (id_str, data_hex, direction,
                    f"FC {fs} bs={pdu.blocksize} st=0x{pdu.stmin:02X}")

        return (id_str, data_hex, direction, "?")

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _id_str(arb_id: Optional[int]) -> str:
        if arb_id is None:
            return ""
        return f"{arb_id:08X}" if arb_id > 0x7FF else f"{arb_id:03X}"

    @staticmethod
    def _hex(data: bytes) -> str:
        return data.hex(" ").upper()

    @staticmethod
    def _u16be(hi: int, lo: int) -> int:
        return (hi << 8) | lo

    # --------------------------------------------------------------- UDS
    def _uds(self, pdu: bytes, partial: bool = False) -> str:
        """Interpret a UDS PDU (SID + data) into a readable string."""
        if not pdu or not self.describe:
            return ""
        sid = pdu[0]
        tail = " ..." if partial else ""
        try:
            if sid == svc.NEGATIVE_RESPONSE_SID:
                req_sid = pdu[1] if len(pdu) > 1 else 0
                nrc = pdu[2] if len(pdu) > 2 else 0
                return f"NegResp {svc.sid_name(req_sid)}: {svc.nrc_name(nrc)}{tail}"
            if not partial and sid in svc.RESPONSE_SID_NAME:
                resp = Response.from_payload(pdu)
                return f"{resp.service.get_name()} resp{self._detail(resp.service.get_name(), pdu)}{tail}"
            if not partial and sid in svc.REQUEST_SID_NAME:
                req = Request.from_payload(pdu)
                sub = f" sub=0x{req.subfunction:02X}" if req.subfunction is not None else ""
                return f"{req.service.get_name()} req{sub}{self._detail(req.service.get_name(), pdu)}{tail}"
        except Exception:                            # noqa: BLE001 - fall back to a name + raw
            pass
        return f"{svc.sid_name(sid)}{tail}"

    @staticmethod
    def _detail(name: str, pdu: bytes) -> str:
        """Small per-service extras (e.g. the DID for Read/WriteDataByIdentifier)."""
        if name in ("ReadDataByIdentifier", "WriteDataByIdentifier") and len(pdu) >= 3:
            return " " + svc.did_name((pdu[1] << 8) | pdu[2])
        return ""
