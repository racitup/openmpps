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
        cf_separation: int = 0x02,  # consecutive-frame separation time for multi-frame TX
    ) -> None:
        """Open (or re-open) the CAN channel and apply the post-open timing (delay +
        consecutive-frame separation, as Can_Open_Ids does). Raises if the transport is
        unsupported or the channel will not open, so callers can just open and carry on."""
        raise NotImplementedError
    def close_can(self) -> None:
        raise NotImplementedError

    def open_kline(self,
        baud: int,          # bps
        dataBits: int,
        parity: int,
        stopBits: int,
    ) -> bool:
        "Low datarate single wire serial comms"
        raise NotImplementedError
    def close_kline(self) -> None:
        raise NotImplementedError

    # --- Transport-aware message I/O --------------------------------------
    # read()/write() are THE interface the protocol layer uses, and they move one
    # application MESSAGE, framed per the CANTransportMode given to open_can:
    #   ISO-TP / VW-TP : a whole payload (e.g. a UDS service), the cable doing the
    #                    segmentation - in firmware (MPPS) or via a protocol/
    #                    transport module the cable composes over its raw frames.
    #   RAW            : one CAN frame's data byte-for-byte.
    # All cable-specific framing (the MPPS 30 11 opcode, the ISO-TP length byte,
    # the [len][payload] reply) lives in the cable, so the protocol layer above is
    # identical for every cable. This is why a cable that hangs with no reply (the
    # MPPS firmware on an unacked CAN frame) must still turn that into a read()
    # timeout here, not a block - "no response" is a uniform outcome.
    #
    # Whether a cable frames a transport in hardware or runs a protocol/ transport
    # module over its raw frames is the cable's own business, decided inside open_can
    # (which fails if it can do neither); nothing above the cable needs to know.

    def write(self, message: bytes) -> int:
        "Send one message, framed per the transport open_can set. Returns bytes sent."
        raise NotImplementedError
    def read(self, timeout: float | None = None) -> bytes | None:
        """Return the next response message (its payload), or None if none arrives
        within `timeout` (None = the cable's default). MUST NOT block indefinitely:
        a link that stops answering surfaces as None, uniformly across cables."""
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
