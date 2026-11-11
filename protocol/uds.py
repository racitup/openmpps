"""
uds.py - a small UDS (ISO 14229) client for the ECU drivers.

The standard, well-behaved services go through udsoncan.Client (which rides on our
cable-agnostic CableConnection, so it works over any cable). The few places an ECU
departs from the standard get their own message-level handling here, rather than
fighting udsoncan's (correct) assumptions:

  * SecurityAccess - F011 uses request-seed sub-function 0x62 and send-key 0x63, the
    reverse of the usual odd-seed/even-key parity, so udsoncan would normalise the
    sub-functions to the wrong values. We build the two 27 requests directly.
  * ReadDataByIdentifier - the ident DIDs are manufacturer-specific with no codec;
    we just want the raw bytes, so we read them at the message level too.

Everything else (DiagnosticSessionControl, TesterPresent, and any future standard
service) should be added as a thin pass-through to udsoncan.Client.
"""
from __future__ import annotations

import logging

from udsoncan.client import Client

from .connection import CableConnection


class UdsError(Exception):
    "An unexpected or missing UDS response (negative response, or a dead link)."


class UdsClient:
    """UDS over a cable. The caller opens the diagnostic channel (cable.open_can) and
    then drives the services here; nothing about the channel is held, so several
    protocols can share the cable - one in use at a time."""

    def __init__(self, cable):
        self.cable = cable
        self.conn = CableConnection(cable)
        # udsoncan.Client for the standard services; the default config raises on a
        # negative response, which is what we want (an NRC aborts the op).
        self.client = Client(self.conn)
        # udsoncan reports timeouts / negative responses through its own logger at
        # ERROR ('[TimeoutException] : ...'); with no handler that goes to stderr.
        # Give it a private, unregistered logger that renders into the cable's trace.
        tracer = getattr(cable, "tracer", None)
        if tracer is not None:
            logger = logging.Logger("openmpps.uds")   # standalone (not in the registry)
            logger.setLevel(logging.DEBUG)
            logger.addHandler(tracer.log_handler())
            self.client.logger = logger

    # -- standard services, via udsoncan -----------------------------------
    def tester_present(self):
        "TesterPresent (3E). Keeps the session alive / probes the ECU is answering."
        return self.client.tester_present()

    def session(self, level: int):
        "DiagnosticSessionControl (10 <level>)."
        return self.client.change_session(level)

    # -- message-level helpers for the non-standard parts ------------------
    def request(self, payload: bytes, timeout: float | None = None) -> bytes:
        """Send one UDS payload and return the response payload, or raise UdsError on
        a dead link. A negative response (7F ..) is returned as-is for the caller to
        check against the expected positive-response SID."""
        self.conn.send(bytes(payload))
        resp = self.conn.wait_frame(timeout=timeout)
        if not resp:
            raise UdsError(f"no response to {bytes(payload).hex()}")
        return resp

    def read_ident(self, did: int) -> dict:
        """ReadDataByIdentifier (22 <did>) -> {'did', 'data'} with the raw bytes.
        Positive response is 62 <did_hi> <did_lo> <data...>."""
        resp = self.request(bytes((0x22, (did >> 8) & 0xFF, did & 0xFF)))
        if resp[0] != 0x62:
            raise UdsError(f"ReadDID {did:#06x} failed: {resp.hex()}")
        return {"did": did, "data": resp[3:]}

    def security_access(self, level: int, key_fn) -> bool:
        """SecurityAccess seed/key. Request seed with sub-function `level` (F011:
        0x62), compute key = key_fn(seed) over the 4-byte big-endian seed, send it
        with sub-function `level + 1` (0x63). Positive responses echo SID 0x67.
        Seed response: 67 <level> <seed0..3>; key response: 67 <level+1>."""
        resp = self.request(bytes((0x27, level)))
        if resp[0] != 0x67:
            raise UdsError(f"SecurityAccess seed request failed: {resp.hex()}")
        seed = int.from_bytes(resp[2:6], "big")
        key = key_fn(seed) & 0xFFFFFFFF
        resp = self.request(bytes((0x27, level + 1)) + key.to_bytes(4, "big"))
        if resp[0] != 0x67:
            raise UdsError(f"SecurityAccess key rejected: {resp.hex()}")
        return True
