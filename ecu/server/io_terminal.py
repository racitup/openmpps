"""
io_terminal.py - the "IOTerminal" bridge server.

Hosts the localhost TCP endpoint the FTD2XX shim (dropped next to
iot_OPFIMMECUv47.exe) connects to, and relays each CAN-KWP transaction onto the
vehicle bus through the openmpps cable. The app thinks it is talking to an FTDI
device; the shim turns every FT_Write(128)/FT_Read(128) into one request/response
over TCP, and this server is the other end.

SOCKET CONTRACT (confirmed from the shim):
  - We LISTEN on 127.0.0.1:57000; the shim is the TCP client (connects on
    FT_OpenEx, closes on FT_Close). One persistent connection per device session.
  - Strictly synchronous, one transaction at a time: recv EXACTLY 128 bytes =
    one command; send EXACTLY 128 bytes = its response. We MUST always reply with
    128 bytes (even an error frame) or the app's blocking FT_Read hangs.

FRAME (usb_transact128 @ app 0x47c1b0), 128 bytes, byte[0] = additive checksum:
    sum = 0; for c in 1..0x80: sum += frame[c]; frame[0] = sum & 0xFF
  The app recomputes this over our reply and aborts on mismatch ("Usb rx crc
  error"). We stamp byte[0] the same way (_checksum). The one-past-end index in
  the app loop is noted in the spec as VERIFY-BY-CAPTURE; sum(frame[1:128]) is the
  rule to confirm against a real logged frame.

COMMAND LAYER inside the frame:
    [1] = class/sub byte (0x20 = CAN-KWP class)
    [2] = command id (0x02 WRITE_FL_BLOCK, 0x88 CAN_KWP_TX_RX, ...)

CAN_KWP_TX_RX (0x88), the request frame (cmd_CAN_KWP_TX_RX @ app 0x489dbc):
    [3:5]  = param_7   (u16 BE)
    [5:7]  = param_6   (u16 BE)   observed 0x03E8 - timeout ms and/or a CAN id
    [7:11] = param_8   (u32 BE)   observed 0x98DA10F1 - the 29-bit request id
    [0xb]  = mode byte
    then the KWP request sub-buffer, [0]=len, len service bytes.  Its start
    offset and the response payload offset are INFERRED (REQ_OFFSET /
    RESP_OFFSET); confirm against a real capture and adjust RelayConfig if needed.

Response we return for 0x88 (confirmed from the app's parser):
    [1]    = 0x20
    [3:5]  = tx_len (u16 BE, nonzero)
    [5:7]  = rx_len (u16 BE = KWP reply length)
    [RESP_OFFSET:] = the KWP reply bytes
    [0]    = checksum

GENERAL RULE: RX[1] always ECHOES the request's class byte TX[1], and RX[2] the
cmd id. The app gates per class on RX[1]==TX[1] (wrong echo => "boot frmwk" /
"jc framework function failed"). Classes: 0x00 cable-mgmt, 0x20 CAN-KWP, 0x80
jc/RAM-image upload. Handled cable-mgmt: 0x00 INIT, 0x04 GET_DEVICE_STATE, 0xFF
DEVICE_STATE_SWITCH; class-0x80 chunks are fake-accepted; unknown/flash get a
benign class-echo OK stub so the app keeps running and we log them.

The whole cable-mgmt + jc driver-upload handshake is pure synthesis (the app
thinks it loaded its ECU driver into an ULTIMA I/O TERMINAL cable). Only the real
ECU traffic - CAN_KWP_TX_RX (0x88), later also CAN_CONFIG / CAN_TX_RX_FRAME - is
translated onto the openmpps cable.
"""
from __future__ import annotations

import socket
import threading
from typing import Callable, Optional

from ...cable.cable import CANTransportMode
from ...utils.tracer import TraceLevel

HOST, PORT = "127.0.0.1", 57000
FRAME_LEN = 0x80                      # 128-byte fixed transport block

# command-layer bytes (confirmed). RX[1] always ECHOES the request class TX[1]
# (0x00 cable-mgmt, 0x20 CAN-KWP, 0x80 jc/RAM-image upload); a wrong echo fails
# the app's per-class gate ("boot frmwk" / "jc framework function failed").
CLASS_CABLE_MGMT = 0x00
CLASS_CAN_KWP = 0x20
CLASS_JC_UPLOAD = 0x80                 # jc framework / RAM-image driver upload
CMD_INIT = 0x00
CMD_WRITE_FL_BLOCK = 0x02
CMD_GET_DEVICE_STATE = 0x04
CMD_CAN_KWP_TX_RX = 0x88
CMD_DEVICE_STATE_SWITCH = 0xFF
CMD_EXECUTE_RAM = 0xFE          # jump to the uploaded RAM image (FUN_004818d0) -> RAMP state

# jc-framework sub-commands (all class 0x80). The app talks to the CABLE's jc
# (JavaCard/ISO7816) framework here - this is still cable-firmware config, NOT the
# ECU yet. Each is gated on RX[1]==0x80 and RX[2]==<cmd>; we fake them all. The
# actual ECU payload only flows inside JC_ISO7816_T1 (0x15) later.
JC_UPLOAD = 0x00        # outgoing-APDU chunk (also RAM-image); TX[3:5]=off TX[5:7]=len
                        #   TX[7:]=data; needs RX[1]=0x80 RX[2]=0x00 RX[3]!=0 (continue)
JC_DOWNLOAD = 0x01      # read response-APDU chunk back; TX[3:5]=off TX[5:7]=len
                        #   needs RX[1]=0x80 RX[2]=0x01 RX[3]!=0, RX[4:4+len]=data
JC_SET_UART = 0x02      # set UART; only RX[1]/RX[2] checked
JC_GET_ATR = 0x10       # reset "card", return ATR: RX[3]=len(ATR)!=0, RX[4:]=ATR
JC_SEND_PPS = 0x11      # protocol/params select (send)
JC_RECV_PPS = 0x12      # protocol/params select (recv)
JC_ISO7816_T1 = 0x15    # transmit the uploaded T=1 block + fetch the response:
                        #   fn@0x482bb4 uploads DAT_005a70a0 (JC_UPLOAD), then this
                        #   frame has TX[3]=param TX[4:6]=block-len; success needs
                        #   RX[1]=0x80 RX[2]=0x15 RX[3]!=0 RX[4:6]=resp-len (&0x7fff),
                        #   then the app pulls the response via JC_DOWNLOAD.

# KWP2000 service ids, to name the INF[0] of a captured ISO7816 T=1 block.
KWP_SID = {
    0x10: "StartDiagnosticSession", 0x11: "ECUReset", 0x14: "ClearDTC",
    0x1a: "ReadEcuId", 0x21: "ReadDataByLocalId", 0x22: "ReadDataByCommonId",
    0x23: "ReadMemoryByAddress", 0x27: "SecurityAccess", 0x2e: "WriteDataByCommonId",
    0x31: "StartRoutine", 0x34: "RequestDownload", 0x35: "RequestUpload",
    0x36: "TransferData", 0x37: "RequestTransferExit", 0x3b: "WriteDataByLocalId",
    0x3d: "WriteMemoryByAddress", 0x3e: "TesterPresent", 0x81: "StartCommunication",
    0x82: "StopCommunication", 0x83: "AccessTimingParams", 0x85: "ReadDtcByStatus",
}

# ATR we hand back for JC_GET_ATR. Minimal valid ISO7816 T=1 ATR:
#   TS=3B (direct), T0=80 (TD1 present, 0 historical), TD1=01 (T=1), TCK=80^01=81.
# This is cable-level fakery (the app parses it to pick protocol params, which we
# also fake via PPS); only the APDU bytes inside JC_ISO7816_T1 reach the real ECU.
JC_ATR = bytes.fromhex("3b800181")

# GET_DEVICE_STATE fields. The version (RX[8:0x12]) is display-only on the
# app-installed=0 path. The Bootloader ID (RX[0x12:0x32]) is a HARD compatibility
# gate: the app strcmp's the whole 32-byte field against this exact string
# (space-padded, NOT null-padded) or rejects with "Hardware not compatible".
_BOOTLOADER_VERSION = b"07.1D\x00\x00\x00\x00\x00"              # 10 bytes, display-only
_BOOTLOADER_ID = b"ULTIMA I/O TERMINAL BOOTLOADER".ljust(32, b" ")  # 32 bytes, exact match
# App-name (RX[0x34:], parsed only when app-installed=1). The app derives a version:
#   Delete(s,1,21) drops a 21-char prefix, Delete(s,5,1) drops one separator, then
#   StrToInt(s). So: 21 ignored chars + 10 digits -> "999999999" = 999_999_999,
#   above any realistic minimum and below int32 max (no overflow). app-installed=1
#   + this is the CLEAN path; app-installed=0 routes to the firmware-update prompt.
_APP_NAME = b"ULTIMA IO TERMINAL AP" + b"9999999999"           # 21-char prefix + 10 digits = 31
_DEVICE_STATES = ("BOOT", "APPL", "RAMP")
# RAM-image identity reported in the RAMP state (GET_DEVICE_STATE after cmd 0xFE). The app
# only displays these (FUN_00481c6c) and never validates them, so the values are cosmetic.
_RAM_IMG_VERSION = b"01.00.0000"              # 10 bytes -> RX[8:0x12]
_RAM_IMG_NAME = b"MARELLI 8DS SIM"            # RX[0x13:], length at RX[0x12]

# CAN_KWP_TX_RX request-frame field offsets (confirmed)
OFF_P7, OFF_P6, OFF_P8, OFF_MODE = 3, 5, 7, 0x0B
# KWP request sub-buffer start (INFERRED, ~[0xc]) - [0]=len, then service bytes.
REQ_OFFSET = 0x0C
# response payload start (INFERRED, likely [7]).
RESP_OFFSET = 7


def _checksum(frame: bytes) -> int:
    "byte[0] = additive sum of bytes 1..127, &0xFF (see the module docstring)."
    return sum(frame[1:FRAME_LEN]) & 0xFF


class RelayConfig:
    """How a CAN-KWP request frame maps onto an openmpps cable CAN send. The CAN-id
    and offset fields are INFERRED from one observed caller; set them from a real
    capture if the ECU does not answer."""

    def __init__(
        self,
        baud: int = 500_000,
        transport: Optional[CANTransportMode] = None,
        tx_id: Optional[int] = None,     # None = derive from the frame's param_8
        rx_id: Optional[int] = None,     # None = derive (ISO-TP physical response)
        read_timeout: Optional[float] = None,  # None = from param_6 (ms), else default
        req_offset: int = REQ_OFFSET,
        resp_offset: int = RESP_OFFSET,
        capture_only: bool = False,      # True = never touch the bus, just log + stub
    ) -> None:
        self.baud = baud
        self.transport = transport if transport is not None else CANTransportMode()
        self.tx_id = tx_id
        self.rx_id = rx_id
        self.read_timeout = read_timeout
        self.req_offset = req_offset
        self.resp_offset = resp_offset
        self.capture_only = capture_only

    def derive_ids(self, param_8: int) -> tuple[int, int]:
        """(tx_id, rx_id). Default: param_8's low 29 bits are the request id; the
        physical response id swaps the ISO-TP target/source bytes
        (0x18DA10F1 -> 0x18DAF110). Overridden by tx_id/rx_id when set."""
        tx = self.tx_id if self.tx_id is not None else (param_8 & 0x1FFFFFFF)
        if self.rx_id is not None:
            rx = self.rx_id
        elif tx > 0x7FF:
            rx = (tx & 0xFFFF0000) | ((tx & 0xFF) << 8) | ((tx >> 8) & 0xFF)
        else:
            rx = tx                      # 11-bit: unknown pairing; set rx_id yourself
        return tx, rx


class IOTerminalServer:
    """Threaded TCP bridge: accept the shim, relay each 128-byte CAN-KWP
    transaction to the cable, frame the reply back. All cable I/O runs under the
    shared io_lock (so it never races the UI's voltage poll)."""

    def __init__(
        self,
        cable_provider: Callable[[], object],
        io_lock,
        log: Callable[..., None],
        *,
        host: str = HOST,
        port: int = PORT,
        config: Optional[RelayConfig] = None,
    ) -> None:
        self._cable_provider = cable_provider
        self._io_lock = io_lock
        self._log_cb = log
        self.host, self.port = host, port
        self.cfg = config or RelayConfig()
        self._srv: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._chan_key: Optional[tuple] = None   # (id(cable), tx_id, rx_id) of the open channel
        self._dev_state = "APPL"                  # emulated cable state (GET/SWITCH DEVICE_STATE)
        self._pps = b""                           # last PPS request (echoed back on RX-PPS)
        self._apdu_tx = bytearray()               # reassembled outgoing card APDU (JC_UPLOAD)
        self._apdu_rx = b""                        # card response APDU to serve (JC_DOWNLOAD)
        self._apdu_forwarder = None               # optional fn(apdu)->resp to a real SAM/card

    # ------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(1)
        srv.settimeout(0.5)              # so the accept loop can see _stop
        self._srv = srv
        self._thread = threading.Thread(target=self._serve, daemon=True,
                                        name="ioterminal")
        self._thread.start()
        self._info(f"[ioterm] listening on {self.host}:{self.port} - launch the app")

    def stop(self) -> None:
        self._stop.set()
        srv, self._srv = self._srv, None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        t, self._thread = self._thread, None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(2.0)
        self._close_channel()
        self._info("[ioterm] stopped")

    # ---------------------------------------------------------------- accept
    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._info(f"[ioterm] shim connected from {addr}")
            self._serve_conn(conn)

    def _serve_conn(self, conn: socket.socket) -> None:
        conn.settimeout(0.5)
        self._dev_state = "APPL"         # fresh session: back to bootloader app state
        try:
            while not self._stop.is_set():
                frame = self._recv_exact(conn, FRAME_LEN)
                if frame is None:
                    break                # client closed (incl. the connect/close probe)
                try:
                    resp = self._handle(frame)
                except Exception as e:   # noqa: BLE001 - a bad frame must not drop the reply
                    self._err(f"[ioterm] handler crashed: {e!r}")
                    resp = self._error_frame(frame)
                if len(resp) != FRAME_LEN:   # the app aborts ("Usb rx error") on a short read
                    self._err(f"[ioterm] response was {len(resp)}B - padding to {FRAME_LEN}")
                    resp = (bytes(resp) + bytes(FRAME_LEN))[:FRAME_LEN]
                conn.sendall(resp)
        except (OSError, ConnectionError) as e:
            self._dbg(f"[ioterm] connection closed: {e!r}")
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._info("[ioterm] shim disconnected")
            self._close_channel()        # fresh channel for the next session

    def _error_frame(self, frame: bytes) -> bytes:
        "Last-resort valid 128-byte reply (class echo) when a handler raises."
        resp = bytearray(FRAME_LEN)
        try:
            resp[1], resp[2] = frame[1], frame[2]
        except (IndexError, TypeError):
            pass
        resp[0] = _checksum(resp)
        return bytes(resp)

    def _recv_exact(self, conn: socket.socket, n: int) -> Optional[bytes]:
        "Read exactly n bytes; None on disconnect or stop."
        buf = b""
        while len(buf) < n:
            if self._stop.is_set():
                return None
            try:
                chunk = conn.recv(n - len(buf))
            except socket.timeout:
                continue                 # no byte yet; re-check _stop and wait
            if not chunk:
                return None              # peer closed
            buf += chunk
        return buf

    # --------------------------------------------------------------- dispatch
    def _handle(self, frame: bytes) -> bytes:
        cls, cmd = frame[1], frame[2]
        self._frame(f"[ioterm] RX cmd=0x{cmd:02x} class=0x{cls:02x} "
                    f"cksum=0x{frame[0]:02x}(calc 0x{_checksum(frame):02x})")
        try:
            if cmd == CMD_CAN_KWP_TX_RX:            # the ECU path (class 0x20)
                return self._handle_can_kwp(frame)
            if cls == CLASS_JC_UPLOAD:              # cable ISO7816/smartcard framework (class 0x80)
                return self._handle_jc(frame)
            # cable-management commands (class 0x00) keyed by cmd id
            if cmd == CMD_INIT:
                return self._mgmt_response(frame)
            if cmd == CMD_GET_DEVICE_STATE:
                return self._handle_get_state(frame)
            if cmd == CMD_DEVICE_STATE_SWITCH:
                return self._handle_state_switch(frame)
            if cmd == CMD_EXECUTE_RAM:
                return self._handle_execute_ram(frame)
        except Exception as e:           # noqa: BLE001 - never kill the loop
            self._err(f"[ioterm] handler error on cmd 0x{cmd:02x}: {e!r}")
        # unknown / flash: log the whole frame and return a benign class-echo OK.
        self._info(f"[ioterm] unhandled cls=0x{cls:02x} cmd=0x{cmd:02x} -> OK stub; "
                   f"frame={frame.hex(' ')}")
        return self._mgmt_response(frame)

    def _handle_can_kwp(self, frame: bytes) -> bytes:
        p7 = int.from_bytes(frame[OFF_P7:OFF_P7 + 2], "big")
        p6 = int.from_bytes(frame[OFF_P6:OFF_P6 + 2], "big")
        p8 = int.from_bytes(frame[OFF_P8:OFF_P8 + 4], "big")
        mode = frame[OFF_MODE]
        off = self.cfg.req_offset
        n = frame[off]
        service = bytes(frame[off + 1:off + 1 + n])
        tx_id, rx_id = self.cfg.derive_ids(p8)
        timeout = (self.cfg.read_timeout if self.cfg.read_timeout is not None
                   else (p6 / 1000.0 if p6 else None))
        self._info(f"[ioterm] CAN_KWP tx=0x{tx_id:x} rx=0x{rx_id:x} mode=0x{mode:02x} "
                   f"p6=0x{p6:04x} p7=0x{p7:04x} req[{n}]={service.hex(' ')}")
        reply = None if self.cfg.capture_only else self._can_transact(tx_id, rx_id, service, timeout)
        if reply is not None:
            self._info(f"[ioterm] KWP reply[{len(reply)}]={reply.hex(' ')}")
        return self._kwp_response(frame, len(service), reply)

    # ----------------------------------------------------------------- relay
    def _can_transact(self, tx_id: int, rx_id: int, service: bytes,
                      timeout: Optional[float]) -> Optional[bytes]:
        cable = self._cable_provider()
        if cable is None:
            self._err("[ioterm] no cable configured - cannot relay")
            return None
        with self._io_lock:
            if getattr(cable, "unresponsive", False):
                self._err("[ioterm] cable unresponsive (CAN no-ack hang) - replug it")
                return None
            try:
                self._ensure_channel(cable, tx_id, rx_id)
                cable.write(service)
                return cable.read(timeout)
            except Exception as e:       # noqa: BLE001 - surface, keep serving
                self._err(f"[ioterm] relay failed: {e!r}")
                return None

    def _ensure_channel(self, cable, tx_id: int, rx_id: int) -> None:
        "Open the CAN channel once per (cable, ids); reuse it across transactions."
        key = (id(cable), tx_id, rx_id)
        if self._chan_key == key and getattr(cable, "opened", False) == "CAN":
            return
        if getattr(cable, "opened", False):
            try:
                cable.close_can()
            except Exception:            # noqa: BLE001
                pass
        cable.open_can(self.cfg.baud, self.cfg.transport, rx_id, tx_id)
        self._chan_key = key
        self._info(f"[ioterm] CAN open rx=0x{rx_id:x} tx=0x{tx_id:x} "
                   f"{self.cfg.baud} bps {self.cfg.transport}")

    def _close_channel(self) -> None:
        cable = self._cable_provider()
        self._chan_key = None
        if cable is None or getattr(cable, "opened", False) != "CAN":
            return
        if getattr(cable, "unresponsive", False):
            return                       # hung firmware: sending anything just blocks
        try:
            with self._io_lock:
                cable.close_can()
        except Exception as e:           # noqa: BLE001
            self._dbg(f"[ioterm] channel close: {e!r}")

    # -------------------------------------------------------------- responses
    def _kwp_response(self, frame: bytes, tx_len: int, reply: Optional[bytes]) -> bytes:
        resp = bytearray(FRAME_LEN)
        resp[1] = frame[1]               # echo class (0x20)
        resp[2] = frame[2]               # echo cmd (0x88)
        off = self.cfg.resp_offset
        cap = FRAME_LEN - off
        if reply is None:
            rx_len = 0                   # no answer: app reports an rx error, no hang
        else:
            if len(reply) > cap:
                self._err(f"[ioterm] reply {len(reply)}B exceeds {cap}B frame - truncated")
                reply = reply[:cap]
            resp[off:off + len(reply)] = reply
            rx_len = len(reply)
        resp[OFF_P7:OFF_P7 + 2] = (tx_len & 0xFFFF).to_bytes(2, "big")
        resp[OFF_P6:OFF_P6 + 2] = rx_len.to_bytes(2, "big")
        resp[0] = _checksum(resp)
        return bytes(resp)

    # ------------------------------------------------------ cable-management
    def _mgmt_response(self, frame: bytes, payload: bytes = b"") -> bytes:
        """Cable-mgmt reply: RX[1]=echoed class TX[1] (0x00 here, status OK),
        RX[2]=echoed cmd id, then command-specific payload from RX[3]. The app
        gates on RX[1]==TX[1] first, so the class echo is mandatory."""
        resp = bytearray(FRAME_LEN)
        resp[1] = frame[1]               # echo class (= status OK on the 0x00 path)
        resp[2] = frame[2]               # echo cmd id
        if payload:
            resp[3:3 + len(payload)] = payload[:FRAME_LEN - 3]
        resp[0] = _checksum(resp)
        return bytes(resp)

    def _handle_jc(self, frame: bytes) -> bytes:
        """Cable ISO7816/smartcard framework (class 0x80), dispatched by cmd id.
        These are all cable-firmware operations we FAKE (the real cable is a
        different device): the app configures the framework (get ATR, set UART,
        PPS) before any ECU traffic. The ONLY command carrying real ECU payload is
        JC_ISO7816_T1 (0x15) - a T=1 block whose INF is the ECU request; we log it
        for capture and (for now) stub the reply so we can see the APDUs before
        wiring the transport. Each reply must echo RX[1]=0x80 and RX[2]=cmd or the
        app's per-cmd gate fails ("jc framework function <op> failed")."""
        cmd = frame[2]
        if cmd == JC_UPLOAD:                         # outgoing-APDU chunk -> reassemble
            off = int.from_bytes(frame[3:5], "big")
            n = int.from_bytes(frame[5:7], "big")
            data = bytes(frame[7:7 + n])
            if off == 0:                             # start of a new block
                self._apdu_tx = bytearray()
            if len(self._apdu_tx) < off + len(data):
                self._apdu_tx.extend(b"\x00" * (off + len(data) - len(self._apdu_tx)))
            self._apdu_tx[off:off + len(data)] = data
            self._frame(f"[ioterm] jc upload off=0x{off:04x} len={n} -> accept")
            return self._jc_reply(frame, rx3=0x01)
        if cmd == JC_DOWNLOAD:                        # app reads the response APDU back
            off = int.from_bytes(frame[3:5], "big")
            n = int.from_bytes(frame[5:7], "big")
            chunk = self._apdu_rx[off:off + n]
            self._frame(f"[ioterm] jc download off=0x{off:04x} len={n} -> {len(chunk)}B")
            return self._jc_reply(frame, rx3=0x01, data=chunk)
        if cmd == JC_ISO7816_T1:                      # *** transmit block + fetch response ***
            return self._handle_iso7816_t1(frame)
        if cmd == JC_GET_ATR:                         # reset -> return ATR (faked, see JC_ATR)
            self._info(f"[ioterm] jc GET_ATR -> {JC_ATR.hex(' ')} (faked T=1 ATR)")
            return self._jc_reply(frame, rx3=len(JC_ATR), data=JC_ATR)
        if cmd == JC_SEND_PPS:                        # TX PPS: transmit ack only (needs RX[3]!=0)
            n = self._pps_len(frame, 4)
            self._pps = bytes(frame[4:4 + n]) if n else bytes(frame[4:8])
            self._info(f"[ioterm] jc TX-PPS req={self._pps.hex(' ')} -> ack")
            return self._jc_reply(frame, rx3=(n or 1))
        if cmd == JC_RECV_PPS:                        # RX PPS: card echoes the PPS request
            echo = self._pps or bytes(frame[4:8])
            self._info(f"[ioterm] jc RX-PPS -> echo {echo.hex(' ')}")
            return self._jc_reply(frame, rx3=len(echo), data=echo)
        # set UART (0x02) and anything else: fake-accept and log.
        self._info(f"[ioterm] jc cmd 0x{cmd:02x} -> fake OK; frame={frame.hex(' ')}")
        return self._jc_reply(frame, rx3=0)

    def _handle_iso7816_t1(self, frame: bytes) -> bytes:
        """JC_ISO7816_T1 (0x15): the app has uploaded a command APDU via JC_UPLOAD
        (now in self._apdu_tx) and asks the cable to send it to its ISO7816 card and
        return the response APDU. The uploaded bytes are the RAW card APDU
        (CLA INS P1 P2 [Lc data][Le]) - the real cable adds the T=1 framing itself,
        so at our layer there is nothing to unwrap. This card is the cable's own
        GlobalPlatform secure element (a JavaCard / SAM), NOT the ECU; the ECU path
        is CAN_KWP_TX_RX (0x88). We can only answer if a real SAM forwarder is wired
        (self._apdu_forwarder); otherwise we log the APDU and report 'not sent'
        (RX[3]=0 -> 'could not send packet'), which is the capture path."""
        apdu_len = int.from_bytes(frame[4:6], "big")
        apdu = bytes(self._apdu_tx[:apdu_len]) if apdu_len else bytes(self._apdu_tx)
        self._info(f"[ioterm] *** ISO7816 APDU -> card: {apdu.hex(' ')}  "
                   f"[{self._apdu_name(apdu)}]")
        resp = self._relay_apdu(apdu)
        if resp is None:
            self._apdu_rx = b""
            self._info("[ioterm]     no card response (no SAM forwarder wired) "
                       "-> reporting 'could not send packet'")
            return self._jc_reply(frame, rx3=0)
        self._apdu_rx = resp
        self._info(f"[ioterm]     card resp: {resp.hex(' ')}")
        return self._jc_reply(frame, rx3=0x01, data=len(resp).to_bytes(2, "big"))

    def _relay_apdu(self, apdu: bytes) -> Optional[bytes]:
        """Forward a command APDU to a real ISO7816 card / SAM and return its
        response APDU, IF a forwarder is wired (self._apdu_forwarder = fn(apdu)->resp,
        e.g. a genuine IOTerminal cable via Ap02.dll AM_* or a PC/SC reader holding the
        card). Without one we cannot answer a GlobalPlatform challenge (no card keys),
        so return None and stay in capture mode."""
        fwd = self._apdu_forwarder
        if fwd is None or not apdu:
            return None
        try:
            return fwd(apdu)
        except Exception as e:           # noqa: BLE001
            self._err(f"[ioterm] APDU forward failed: {e!r}")
            return None

    @staticmethod
    def _apdu_name(apdu: bytes) -> str:
        "Name a command APDU; GlobalPlatform secure-channel commands in particular."
        if len(apdu) < 4:
            return "short/empty APDU"
        cla, ins, p1, p2 = apdu[0], apdu[1], apdu[2], apdu[3]
        gp = {0x50: "GP INITIALIZE UPDATE", 0x82: "GP EXTERNAL AUTHENTICATE",
              0xe6: "GP INSTALL", 0xe8: "GP LOAD", 0xd8: "PUT KEY", 0xe4: "DELETE",
              0xca: "GET DATA", 0xf2: "GET STATUS", 0xa4: "SELECT"}
        if (cla & 0x80) and ins in gp:
            extra = f" keyver={p1} keyid={p2}" if ins == 0x50 else ""
            return f"{gp[ins]} (CLA={cla:02x}){extra}"
        return f"CLA={cla:02x} INS={ins:02x} P1={p1:02x} P2={p2:02x}"

    @staticmethod
    def _pps_len(frame: bytes, off: int) -> int:
        "ISO7816 PPS frame length from PPSS+PPS0: 2 + present(PPS1..PPS3) + PCK."
        if len(frame) < off + 2:
            return 0
        pps0 = frame[off + 1]
        return 2 + sum(1 for b in (4, 5, 6) if pps0 & (1 << b)) + 1

    def _jc_reply(self, frame: bytes, rx3: int = 0, data: bytes = b"") -> bytes:
        """class-0x80 reply: RX[1]=0x80 (class echo), RX[2]=cmd echo (mandatory
        per-cmd gate), RX[3]=status/length, RX[4:]=optional payload (e.g. the ATR)."""
        resp = bytearray(FRAME_LEN)
        resp[1] = 0x80                   # class echo (framework)
        resp[2] = frame[2]               # cmd echo
        resp[3] = rx3 & 0xFF
        if data:
            resp[4:4 + len(data)] = data[:FRAME_LEN - 4]
        resp[0] = _checksum(resp)
        return bytes(resp)

    def _handle_get_state(self, frame: bytes) -> bytes:
        """GET_DEVICE_STATE (0x04): a state-dependent record the app parses.
        BOOT/APPL (bootloader, FUN_0047ccf8): name@[4], version@[8](10B),
          id@[0x12](32B), app-installed@[0x32], app-name@[0x34].
        RAMP (running RAM image, FUN_00480ff8): name@[4], version@[8](10B),
          name-len@[0x12], name@[0x13]. Reached after cmd 0xFE (EXECUTE_RAM)."""
        name = self._dev_state.encode("ascii")[:4]
        resp = bytearray(FRAME_LEN)
        resp[1] = frame[1]               # echo class (0x00)
        resp[2] = CMD_GET_DEVICE_STATE
        resp[3] = len(name)                       # state-name length
        resp[4:4 + len(name)] = name              # "BOOT"/"APPL"/"RAMP"
        if self._dev_state == "RAMP":             # running RAM-image identity (display-only)
            resp[8:0x12] = _RAM_IMG_VERSION[:10].ljust(10, b"\x00")
            resp[0x12] = len(_RAM_IMG_NAME)
            resp[0x13:0x13 + len(_RAM_IMG_NAME)] = _RAM_IMG_NAME
        else:                                     # bootloader record (BOOT/APPL)
            resp[8:0x12] = _BOOTLOADER_VERSION    # 10 bytes, display-only
            resp[0x12:0x32] = _BOOTLOADER_ID      # 32 bytes, exact compatibility gate
            resp[0x32] = 0x01                     # app-installed=yes -> no update prompt
            resp[0x33] = len(_APP_NAME)           # app-name length (0x1F)
            resp[0x34:0x34 + len(_APP_NAME)] = _APP_NAME  # parses to version 999999999
        resp[0] = _checksum(resp)
        self._info(f"[ioterm] GET_DEVICE_STATE -> {self._dev_state}")
        return bytes(resp)

    def _handle_execute_ram(self, frame: bytes) -> bytes:
        """EXECUTE_RAM (0xFE, FUN_004818d0): the app uploaded the RAM image and now
        jumps to it. On a real cable the image starts running; we flip the emulated
        state to RAMP so the follow-up GET_DEVICE_STATE reports a running image.
        Success check (app): RX[1]=0, RX[2]=0xFE, RX[3]!=1 (we send 0)."""
        self._dev_state = "RAMP"
        self._info("[ioterm] EXECUTE_RAM -> state RAMP")
        return self._mgmt_response(frame, b"\x00")

    def _handle_state_switch(self, frame: bytes) -> bytes:
        """DEVICE_STATE_SWITCH (0xFF): move the (emulated) cable BOOT<->APPL. The
        app re-reads GET_DEVICE_STATE expecting the new state. Target taken from a
        state name in the TX frame, else toggled. RX[3]=0x00 = success."""
        target = next((s for s in _DEVICE_STATES if s.encode() in bytes(frame)), None)
        if target is None:
            target = "BOOT" if self._dev_state == "APPL" else "APPL"
        self._dev_state = target
        self._info(f"[ioterm] DEVICE_STATE_SWITCH -> {target}")
        return self._mgmt_response(frame, b"\x00")

    # ----------------------------------------------------------------- logging
    def _emit(self, msg: str, level: TraceLevel) -> None:
        try:
            self._log_cb(msg, level)
        except TypeError:
            self._log_cb(msg)            # a plain log(msg) callback
        except Exception:                # noqa: BLE001 - logging must never break the relay
            pass

    def _info(self, msg: str) -> None:
        self._emit(msg, TraceLevel.INFO)

    def _err(self, msg: str) -> None:
        self._emit(msg, TraceLevel.ERROR)

    def _frame(self, msg: str) -> None:
        self._emit(msg, TraceLevel.FRAMES)

    def _dbg(self, msg: str) -> None:
        self._emit(msg, TraceLevel.DEBUG)
