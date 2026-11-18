"""
Base Class for all cables
"""
from __future__ import annotations

from ..utils.tracer import Tracer, TraceLevel  # noqa: F401 - TraceLevel for subclasses
from ..diagnostics.decode import CanDecoder
# The transport description lives in protocol/ (so decoders can use it without an
# import cycle); re-exported here because it is part of the Cable API.
from ..protocol.transport import CANTransport, CANAddressing, CANTransportMode  # noqa: F401

class Cable:
    # The trace decoder class for this cable's framing. Defaults to the generic
    # CanDecoder (treats read/write bytes as real CAN frames: ISO-TP + UDS).
    # Subclasses override it when their bytes are framed differently (e.g. MPPSCable).
    # __init__ hands it to this cable's own Tracer.
    decoder_cls: type[CanDecoder] = CanDecoder

    def __init__(self, render_cb):
        # Each cable owns its tracer + decoder. The caller (the UI) just supplies a
        # render callback (rows, level); changing the cable swaps the whole trace
        # stack, so there is nothing to re-wire elsewhere.
        self.tracer = Tracer(render_cb, self.decoder_cls)

    def open_can(self,
        baud: int,          # bps
        tpMode: CANTransportMode,   # transport profile; the id width follows from the ids
        rx_ID: int,         # RX arbitration id (id we receive on, 11/29 bit)
        tx_ID: int,         # TX arbitration id (id we send on, 11/29 bit)
        # TODO: inspect the cable firmware for what these actuall do and make the timing params cable-agnostic
        delay: int = 0x0A,          # post-open send-timer delay (cable-specific units)
        cf_separation: int = 0x02,  # consecutive-frame separation time for OUR multi-frame TX
        fc_stmin: int | None = None,  # None = cable default; int = the STmin the cable puts in the
                                      # flow-control it sends the ECU, pacing the ECU's RESPONSE frames
                                      # (0 = no gap -> fast bulk reads). Cable-specific; ignored if unsupported.
    ) -> None:
        """Open (or re-open) the CAN channel and apply the post-open timing (delay +
        consecutive-frame separation, as Can_Open_Ids does). `fc_stmin` optionally overrides the
        response flow-control STmin for fast bulk reads. Raises if the transport is unsupported or
        the channel will not open, so callers can just open and carry on."""
        raise NotImplementedError
    def close_can(self) -> None:
        raise NotImplementedError

    def open_kline(self,
        baud: int,          # bps
        dataBits: int,
        parity: int,
        stopBits: int,
        target: int = 0x00,         # ECU (destination) KWP address - put in each frame header
        source: int = 0x00,         # tester (our) KWP address - put in each frame header
        *,
        init_const: int = 0x19,     # fast-init low-pulse constant for kline_start_comm (25ms)
        read_first_timeout: float = 0.6,  # s to wait for the FIRST reply byte (slow single wire)
        read_idle_gap: float = 0.04,      # s of RX silence that marks a reply complete
        read_max_total: float = 1.5,      # s hard cap on one reply accumulate
    ) -> bool:
        """Open a K-line (single-wire serial) channel. Like open_can, the ADDRESSING lives
        here (target/source go into every KWP frame header the cable builds), so the protocol
        layer above moves plain service bytes through write()/read() exactly as it does on CAN.
        The read_* timings tune the accumulate-until-idle reply read (K-line has no length
        framing and is slow, ~1ms/byte); init_const is the fast-init pulse for kline_start_comm."""
        raise NotImplementedError
    def close_kline(self) -> None:
        raise NotImplementedError

    def kline_fast_init(self, message: bytes,
                        init_const: int | None = None) -> bytes | None:
        """Perform a K-line fast-init (ISO 14230-2, DATALINK layer): emit the wake pulse, then
        send `message` (addressed with the target/source from open_kline) and return the ECU's
        reply as stripped service bytes, or None if it did not answer. This is the physical init
        only - toggling the wire is something only the cable can do, which is why it lives here
        and not in the protocol client. The APPLICATION meaning (that `message` is a KWP2000
        StartCommunication 0x81 and a good reply is 0xC1) belongs to the caller; see
        protocol/kwp.py KwpClient.start_communication, which passes the service and checks the
        reply. `init_const` overrides the open_kline pulse constant for this call."""
        raise NotImplementedError

    # --- Transport-aware message I/O --------------------------------------
    # read()/write() are THE interface the protocol layer uses, and they move one
    # application MESSAGE (plain service bytes), framed per the channel that is open:
    #   open_can ISO-TP / VW-TP : a whole payload (e.g. a UDS service), the cable doing
    #                    the segmentation - in firmware (MPPS) or via a protocol/
    #                    transport module the cable composes over its raw frames.
    #   open_can RAW   : one CAN frame's data byte-for-byte.
    #   open_kline     : a KWP2000 service; the cable adds the [fmt][target][source]
    #                    header (addressing from open_kline) + checksum on write, and
    #                    strips them on read - the K-line analogue of ISO-TP framing.
    # All cable-specific framing (the MPPS 30 11 opcode, the ISO-TP length byte, the
    # [len][payload] reply, the KWP header/checksum) lives in the cable, so the protocol
    # layer above (UdsClient over CAN, KwpClient over K-line) is identical for every
    # cable. This is why a cable that hangs with no reply (the MPPS firmware on an unacked
    # CAN frame) must still turn that into a read() timeout here, not a block - "no
    # response" is a uniform outcome. The K-line session handshake is the one extra step,
    # done once via kline_fast_init before read()/write() carry normal requests.
    #
    # Whether a cable frames a transport in hardware or runs a protocol/ transport
    # module over its raw frames is the cable's own business, decided inside open_can /
    # open_kline (which fail if they can do neither); nothing above the cable needs to know.

    def write(self, message: bytes) -> int:
        """Send one message (plain service bytes), framed per the open channel - the ISO-TP/
        VW-TP/RAW transport from open_can, or the KWP header+checksum for an open_kline
        channel. Returns bytes sent."""
        raise NotImplementedError
    def read(self, timeout: float | None = None) -> bytes | None:
        """Return the next response message (its service-byte payload, transport framing
        stripped), or None if none arrives within `timeout` (None = the cable's default).
        Serves both open_can and open_kline channels. MUST NOT block indefinitely: a link
        that stops answering surfaces as None, uniformly across cables."""
        raise NotImplementedError

    # --- Passive sniffing (listen-only; must never transmit on the bus) ---
    def sniff_can(self,
        baud: int,                 # bps
        can_id: int = 0,           # acceptance id (see mask)
        mask: int = 0,             # 0 = accept ALL ids (promiscuous); a set bit must match can_id,
                                   # i.e. a frame passes when (frame_id & mask) == (can_id & mask)
        *,
        extended: bool = True,     # 29-bit (True) or 11-bit (False) arbitration ids
        idle_timeout: float | None = None,  # stop after this many seconds with no frame (None = run forever)
    ):
        """Passively capture CAN frames. A GENERATOR yielding (arb_id: int, data: bytes) for each
        received frame whose id passes (frame_id & mask) == (can_id & mask) - mask=0 captures the
        whole bus. Listen-only: it MUST NOT transmit. Opens the channel on the first iteration and
        closes it when the generator is closed or exhausted; `idle_timeout` ends iteration after that
        long with no traffic. Use for capturing an exchange between two other nodes (e.g. a genuine
        tool and the ECU)."""
        raise NotImplementedError

    def sniff_kline(self,
        baud: int = 10400,         # bps (10400 = KWP2000 default)
        *,
        data_bits: int = 8,
        parity: int = 0,           # 0 none, 1 odd, 2 even
        stop_bits: int = 1,
        idle_timeout: float | None = None,
    ):
        """Passively capture K-line traffic (single-wire ISO 9141 / 14230 serial). A GENERATOR
        yielding raw byte chunks as they arrive - K-line has no hardware address filter, so this
        sees the whole half-duplex line (both tester and ECU bytes). Defaults to 10400 8N1. Listen-
        only: it MUST NOT transmit. `idle_timeout` ends iteration after that long idle (None = forever)."""
        raise NotImplementedError

    def read_queue_len(self) -> int:
        raise NotImplementedError
    def empty_read_queue(self) -> bool:
        """Discard buffered link-level bytes. A byte/frame-level flush (not a
        message read), so it does NOT go through read(); cables override it."""
        raise NotImplementedError

    def get_volts(self) -> float:
        raise NotImplementedError
    def unload(self) -> None:
        raise NotImplementedError
