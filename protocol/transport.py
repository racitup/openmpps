"""
Generic CAN transport-layer description, independent of any particular cable.

A CANTransportMode says HOW messages are carried over CAN, along the axes cable
firmwares actually differ on (verified against the MPPS AMT cable's AmtFlash 1.08.21
transport modes - see TRANSPORT_MODES in protocol/mpps_opcodes.py):

  transport    RAW (payload = frame data), ISO-TP (ISO 15765-2), VW TP 2.0, or a
               vendor-specific framing
  addressing   ISO-TP normal / extended (one address byte before the PCI) / mixed
  padded       every frame padded to 8 bytes (DLC 8) vs exact-length frames
  long_length  messages over 255 bytes: the full 12-bit ISO-TP length end to end
               (an 8-bit-length transport truncates them)
  fc_block_size  block size of the flow control the receiver sends: 0 = one flow
               control per message, N = another after every N consecutive frames

The CAN id width (11 / 29 bit) is deliberately NOT part of it: it follows from the
arbitration ids themselves.

Lives in protocol/ (not cable/) so both the cables and the trace decoders can import
it at runtime without an import cycle; cable.cable re-exports it.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto


class CANTransport(Enum):
    RAW = auto()            # no transport layer: the payload is the CAN frame data
    ISOTP = auto()          # ISO 15765-2
    VWTP20 = auto()         # VW TP 2.0 (opcode/sequence nibble, ACK per block)
    PROPRIETARY = auto()    # vendor-specific multi-frame framing


class CANAddressing(Enum):
    NORMAL = auto()         # PCI is the first data byte
    EXTENDED = auto()       # one target-address byte, then the PCI
    MIXED = auto()          # address-extension byte (gateways), then the PCI


@dataclass(frozen=True)
class CANTransportMode:
    transport: CANTransport = CANTransport.ISOTP
    addressing: CANAddressing = CANAddressing.NORMAL
    padded: bool = True
    long_length: bool = False
    fc_block_size: int = 0

    @property
    def name(self) -> str:
        "Compact label for traces, e.g. 'ISOTP/NORMAL/padded/long'."
        parts = [self.transport.name]
        if self.transport is CANTransport.ISOTP:
            parts.append(self.addressing.name)
            parts.append("padded" if self.padded else "unpadded")
            if self.long_length:
                parts.append("long")
            if self.fc_block_size:
                parts.append(f"bs{self.fc_block_size}")
        return "/".join(parts)

    def __str__(self) -> str:
        return self.name


# Common profiles, for readability at call sites.
RAW = CANTransportMode(CANTransport.RAW, padded=False)
ISOTP = CANTransportMode()                                      # normal, padded, 8-bit length
ISOTP_UNPADDED = CANTransportMode(padded=False)
ISOTP_LONG = CANTransportMode(long_length=True)                 # e.g. UDS on 0x7E0/0x7E8
ISOTP_EXTENDED = CANTransportMode(addressing=CANAddressing.EXTENDED)
VWTP20 = CANTransportMode(CANTransport.VWTP20)
