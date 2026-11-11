"""
connection.py - a udsoncan Connection over the generic Cable message interface.

This is the ENTIRE adapter between the application protocol layer (udsoncan.Client,
or our own message-level helpers) and any cable. Because a Cable's read()/write()
already move whole messages - the cable framing each one per the transport its
channel was opened with (ISO-TP in the MPPS firmware, or a protocol/ transport
module a raw cable composes) - this Connection is cable-agnostic and trivial:

    specific_send(payload)      -> cable.write(payload)
    specific_wait_frame(timeout)-> cable.read(timeout)

The exchange is half-duplex (send, then wait for the matching response); the cable
absorbs the 0x7F..0x78 "response pending" handshake and turns a dead link (an
unplugged / unacked ECU) into a timeout -> None, so "no response" looks the same to
every caller.
"""
from __future__ import annotations

from typing import Optional

from udsoncan.connections import BaseConnection


class CableConnection(BaseConnection):
    def __init__(self, cable, name: str = "cable"):
        super().__init__(name)
        self.cable = cable
        self._open = True

    # The cable channel is opened/closed by the driver (cable.open_can), not here;
    # this just tracks the flag udsoncan checks before each request.
    def open(self) -> "CableConnection":
        self._open = True
        return self

    def close(self) -> None:
        self._open = False

    def is_open(self) -> bool:
        return self._open

    def specific_send(self, payload: bytes, timeout: Optional[float] = None) -> None:
        self.cable.write(payload)

    def specific_wait_frame(self, timeout: Optional[float] = None) -> Optional[bytes]:
        return self.cable.read(timeout)

    def empty_rxqueue(self) -> None:
        self.cable.empty_read_queue()
