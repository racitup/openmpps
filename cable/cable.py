"""
Base Class for all cables
"""
from ..utils.tracer import Tracer, TraceLevel
from ..protocol.decode import CanDecoder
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
    ) -> bool:
        "High datarate two wire differential comms"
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

    def read(self) -> bytes:
        raise NotImplementedError
    def read_queue_len(self) -> int:
        raise NotImplementedError
    def empty_read_queue(self) -> bool:
        while n := self.read_queue_len():
            data = self.read()
            self.tracer.string(f"EmptyReadQueue: Discarded {len(data)} bytes", TraceLevel.DEBUG)
        return True

    def write(self, data: bytes) -> int:
        raise NotImplementedError

    def get_volts(self) -> float:
        raise NotImplementedError
    def unload(self) -> None:
        raise NotImplementedError
