"""
MPPS-specific CAN trace decoder - the AMT cable in-band command protocol.

This does NOT decode raw CAN frames. The bytes handed to AM_Write / AM_Read are the
AMT cable's own in-band COMMAND protocol over USB, not vehicle-bus frames. The cable
firmware adds/strips the CAN arbitration id and the ISO-TP framing itself; the host
only ever sees:

  TX data (older CAN fw) : 30 11 <lenHi> <lenLo> <len> <uds...>
  TX data (newest fw)    : 25 02 <lenHi> <lenLo> <addr> <len> <uds...>
  TX control             : 30 10 ... (open) / 30 18 mm (transport mode) / 30 09 / 30 0A
                           and every other 0x20-0x30 command (see mpps_opcodes.py)
  RX ack (control/raw)   : single 'U' (0x55)
  RX data response       : <len> [<sid>] <uds...> across several reads

Confirmed from F011.dll (Can_Open_Ids 0x40644c, Can_SendRaw_3011 0x4064a8,
Uds_Request 0x4055e0, Uds_ReadResponse 0x405698) and A025.dll (Uds_Request 0x4046ac,
Uds_ReadResponse_ExtLen 0x40478c). The firmware builds/reassembles the ISO-TP; the
host just hands/receives [len][uds] (+ the SID on its own read in mode 9).

The arbitration ids are set once at open (not in the per-frame bytes), so the tracer
passes them in via OpenCAN together with the generic CANTransportMode; this
decoder reads the two traits it cares about from that profile:
  * transport RAW  -> payload is a bare frame, no ISO-TP length byte
  * long_length    -> responses carry a 16-bit length header [hi][lo] that counts
                      the whole UDS message incl. the SID (firmware mode 9, as
                      read by A025's FUN_00404b08). Other modes send one length
                      byte (the ISO-TP SF PCI / FF low byte).

The Data column shows ONLY the vehicle-bus payload - the cable opcode + length
header is stripped (see mpps_opcodes.py). Internal cable commands (OpenCanConfig /
SetMode / Close / Finish / the 'U' ack) carry no bus data, so their rows have an
empty ID and empty Data; the Decode column names the command.
"""
from __future__ import annotations

from typing import Optional, TYPE_CHECKING

from .decode import CanDecoder, TraceRow
from ..protocol import mpps_opcodes as opcodes
from ..protocol.transport import CANTransport

if TYPE_CHECKING:
    from ..protocol.transport import CANTransportMode


class MppsCanDecoder(CanDecoder):
    """Decode AMT (MPPS) cable in-band command bytes into trace rows."""

    def __init__(self) -> None:
        super().__init__()
        self._await: Optional[str] = None       # next RX kind: 'ack' | 'response' | None
        self._rx_target: Optional[int] = None   # declared response length while reassembling
        self._rx_buf = bytearray()              # response bytes accumulated so far
        self._raw = False                       # RAW transport: no ISO-TP length byte
        self._extlen = False                    # long_length (mode 9): 16-bit length header
        self._reply_n = 0                       # reply size parameter from the opcode spec
        self._reply_name = ""                   # opcode name the pending reply belongs to

    def reset(self) -> None:
        super().reset()                 # clears the base ISO-TP reassembly (unused here)
        self._await = None
        self._rx_target = None
        self._rx_buf = bytearray()

    def OpenCAN(self, rx_id: Optional[int], tx_id: Optional[int],
                mode: Optional[CANTransportMode]) -> None:
        super().OpenCAN(rx_id, tx_id, mode)     # stores ids/mode and calls self.reset()
        # The MPPS framing traits come straight from the generic profile.
        self._raw = mode is not None and mode.transport is CANTransport.RAW
        self._extlen = mode is not None and mode.long_length

    # --------------------------------------------------------------- TX
    def _decode_tx(self, data: bytes) -> Optional[TraceRow]:
        "Returns id_str, data_hex, direction, decode_text (data_hex = bus payload only)."
        tx = self._id_str(self.tx_id)
        # A new TX command means any prior response is finished; drop stale
        # reassembly so a mis-estimated length can't wedge the decoder.
        self._rx_target = None
        self._rx_buf = bytearray()

        m = opcodes.match(data)
        if m is None:                           # unrecognised command - not known CAN data,
            if not data:                        # so no id / no Data (like an internal command)
                return ("", "", "TX", "(empty)")
            self._expect("ack", "")             # firmware NAKs (0xAA) unknown commands
            return ("", "", "TX", f"MPPS Opcode: {self._hex(data[:2])} (unknown)")
        key, op = m
        args = data[len(key):]

        if not op.carries_data:
            # Internal cable command: no vehicle-bus data -> no id, no Data column.
            self._expect(op.reply, op.name)
            return ("", "", "TX", f"MPPS Opcode: {op.name}{self._args(op, args)}")

        # Data-bearing send: strip the opcode / length / extra header to the payload.
        hdr = len(key) + (2 if op.has_len16 else 0) + op.extra_header
        if op.has_len16:
            n = self._u16be(data[len(key)], data[len(key) + 1])
            payload = data[hdr:hdr + n]
        else:
            payload = data[hdr:]

        if op.reply != "response":
            # K-line sends: the payload is the bus bytes as-is (no [len][uds] framing;
            # the firmware adds the KWP checksum where the opcode says so).
            self._expect(op.reply, op.name)
            return ("", self._hex(payload), "TX", f"[{op.name}]")

        if op.name == "SendCan" and self._raw:
            # Raw CAN: payload is a bare 8-byte frame, no ISO-TP/length byte.
            self._expect("ack", op.name)
            return (tx, self._hex(payload), "TX", "RAW CAN")

        # ISO-TP modes: payload = [len][uds...]; the firmware builds the framing, so
        # the UDS starts after that leading length byte.
        uds = payload[1:] if payload else b""
        self._expect("response", op.name)
        return (tx, self._hex(payload), "TX", f"[{op.name}] " + self._uds(uds))

    def _args(self, op: opcodes.CableOpcode, args: bytes) -> str:
        "Short argument text for an internal command's Decode column."
        if not args:
            return ""
        if op.name == "CanSetTransportMode":
            mode = opcodes.TRANSPORT_MODES.get(args[0], "unknown")
            return f" {args[0]} ({mode})"
        if op.name == "ChecksumUnlock" and len(args) >= 2:
            return f" len={self._u16be(args[0], args[1])}"
        shown = self._hex(args[:8])
        return f" {shown}" + (f" ...(+{len(args) - 8})" if len(args) > 8 else "")

    def _expect(self, reply: str, name: str) -> None:
        "Set up the RX side for the reply an opcode's `reply` spec describes."
        kind, _, n = reply.partition(":")
        self._await = None if kind == "none" else kind
        self._reply_n = int(n) if n else 0
        self._reply_name = name

    # --------------------------------------------------------------- RX
    def _decode_rx(self, data: bytes) -> Optional[TraceRow]:
        "Returns id_str, data_hex, direction, decode_text"
        rx = self._id_str(self.rx_id)
        if not data:
            return (rx, "", "RX", "(empty)")

        if self._await == "response":
            return self._rx_accumulate(rx, data)
        if self._await in ("bytes", "ack+", "status", "lenstr"):
            return self._rx_fixed(data)
        if self._await == "raw":                # unframed bytes - show each read as-is
            return ("", self._hex(data), "RX", f"{self._reply_name} data")

        # Single 'U' (0x55) ack for a control command or a raw-mode send - an
        # internal cable status, not bus data: no id, no Data.
        if len(data) == 1 and data[0] == opcodes.ACK_U:
            self._await = None
            return ("", "", "RX", "Opcode Success")
        # Single 0xAA: the firmware's NAK (unknown / rejected command).
        if self._await == "ack" and len(data) == 1 and data[0] == opcodes.NAK_AA:
            self._await = None
            return ("", "", "RX", "Opcode Failed (NAK)")

        # Unsolicited / out-of-band RX - best-effort decode.
        return (rx, self._hex(data), "RX", self._uds(data))

    def _rx_fixed(self, data: bytes) -> Optional[TraceRow]:
        """Reassemble a fixed-shape command reply ('bytes:N', 'ack+:N', 'status:N',
        'lenstr') that may arrive across several AM_Read calls; None while filling."""
        self._rx_buf += data
        buf, kind, n, name = self._rx_buf, self._await, self._reply_n, self._reply_name
        if kind == "ack+" and buf[0] == opcodes.NAK_AA:
            need = 1
        elif kind == "ack+":
            need = 1 + n
        elif kind == "status":
            need = n + (1 if buf[0] == opcodes.NAK_AA else 0)
        elif kind == "lenstr":
            need = 1 + buf[0]
        else:                                   # bytes:N
            need = n
        if len(buf) < need:
            return None
        reply = bytes(buf[:need])
        self._await = None
        self._rx_buf = bytearray()
        if kind == "ack+":
            if reply[0] != opcodes.ACK_U:
                return ("", "", "RX", f"{name}: Failed (NAK)")
            return ("", self._hex(reply[1:]), "RX", f"{name}: OK")
        if kind == "status":
            note = " (controller not running)" if reply[0] == opcodes.NAK_AA and n else ""
            body = reply[1:] if note else reply
            return ("", self._hex(body), "RX", f"{name}{note}")
        if kind == "lenstr":
            text = reply[1:].split(b"\0", 1)[0].decode("ascii", "replace")
            return ("", self._hex(reply), "RX", f"{name}: {text!r}")
        return ("", self._hex(reply), "RX", name)

    def _rx_accumulate(self, rx: str, data: bytes) -> Optional[TraceRow]:
        """Reassemble a framed response that arrives across several AM_Read calls
        (the DLL reads the length with ReadPort, then the payload with ReadKwp).
        Accumulate until the declared length is reached, then decode once.
          8-bit modes : [len][uds...]       len counts the whole UDS incl. the SID
          long_length : [hi][lo][uds...]    16-bit length, also incl. the SID
                        (firmware mode 9; A025 reads it the same way, FUN_00404b08)
        Returns None (suppress) while still filling."""
        if self._rx_target is None:
            self._rx_buf += data
            if self._extlen:
                if len(self._rx_buf) < 2:
                    return None                 # high length byte only so far
                self._rx_target = (self._rx_buf[0] << 8) | self._rx_buf[1]
                self._rx_buf = self._rx_buf[2:]
            else:
                if self._rx_buf[0] in (0x00, 0x80) and len(self._rx_buf) == 1:
                    self._rx_buf = bytearray()
                    return None                 # length prefix; real length follows
                self._rx_target = self._rx_buf[0]
                self._rx_buf = self._rx_buf[1:]
        else:
            self._rx_buf += data
        if len(self._rx_buf) >= self._rx_target:
            pdu = bytes(self._rx_buf[:self._rx_target])
            self._await = None
            self._rx_target = None
            self._rx_buf = bytearray()
            return (rx, self._hex(pdu), "RX", self._uds(pdu))
        return None                             # still accumulating; suppress row
