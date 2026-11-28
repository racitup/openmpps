"""
uds.py - a small UDS (ISO 14229) client for the ECU drivers.
Also implements the extra KWP2000 (ISO 14230) services.

The standard, well-behaved services go through udsoncan.Client (which rides on our
cable-agnostic CableConnection, so it works over any cable). The few places an ECU
departs from the standard get their own message-level handling here, rather than
fighting udsoncan's (correct) assumptions:

  * SecurityAccess - F011 uses request-seed sub-function 0x62 and send-key 0x63, the
    reverse of the usual odd-seed/even-key parity, so udsoncan would normalise the
    sub-functions to the wrong values. We build the two 27 requests directly.
  * ReadDataByIdentifier / ReadECUIdentification - the ident DIDs are manufacturer-
    specific with no codec; we just want the raw bytes, so we read them at the message
    level too (read_ident, which also covers the KWP 1A form - see below).

udsoncan is UDS-only, so every KWP2000 service (bare 3E, 1A, 18/14) is handled here at
the message level; udsoncan is used only for the genuinely-standard UDS path. A `kwp`
flag on the client (see UdsClient) selects the dialect for the services that differ.
Other standard services (DiagnosticSessionControl, and any future one shared by both
specs) can be a thin pass-through to udsoncan.Client.
"""
from __future__ import annotations

import logging

from udsoncan.client import Client

from .connection import CableConnection


class UdsError(Exception):
    "An unexpected or missing UDS response (negative response, or a dead link)."


class UdsClient:
    """UDS/KWP over a cable. The caller opens the diagnostic channel (cable.open_can)
    and then drives the services here; nothing about the channel is held, so several
    protocols can share the cable - one in use at a time.

    `kwp` selects the dialect for the two services that actually differ between the
    UDS (ISO 14229) and KWP2000 (ISO 14230) ECUs we talk to:
      * tester_present - UDS sends 3E 00 (udsoncan), KWP sends a bare 3E.
      * read_ident     - UDS reads a 2-byte DID (22 <did>), KWP a 1-byte identifier
                         (1A <id>); different positive-response SID and header length.
    The rest (session 10, security_access 27) use the same service number in both and
    are parameterised by the caller, so they need no branch. Default kwp=False (UDS) -
    the Fiat 8-series (F011); the Suzuki/Opel 6-series (O006) passes kwp=True."""

    def __init__(self, cable, kwp: bool = False):
        self.cable = cable
        self.kwp = kwp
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

    # -- standard services -------------------------------------------------
    def tester_present(self):
        """TesterPresent (3E). Keeps the session alive / probes the ECU is answering.
        UDS (kwp=False): 3E 00 via udsoncan, expecting 7E 00. KWP (kwp=True): a bare
        single-byte 3E at the message level (udsoncan is UDS-only and cannot emit the
        bare form), expecting 7E - the older ECUs reject the UDS sub-function byte or
        reply with a bare 7E udsoncan would not match."""
        if self.kwp:
            resp = self.request(b"\x3e")               # bare 3E, no sub-function
            if resp[0] != 0x7e:
                raise UdsError(f"TesterPresent (KWP) failed: {resp.hex()}")
            return resp
        return self.client.tester_present()

    def session(self, level: int):
        "DiagnosticSessionControl (10 <level>). Same SID in UDS and KWP; via udsoncan."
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

    def read_ident(self, ident: int) -> dict:
        """Read one manufacturer identifier -> {'ident', 'data'} with the raw bytes
        (the ident DIDs have no standard codec; the caller parses the bytes). One method,
        two dialects on the `kwp` flag:
          * UDS (kwp=False): ReadDataByIdentifier, 22 <did_hi> <did_lo>; positive
            response 62 <did_hi> <did_lo> <data...> - strip the 3-byte echo.
          * KWP (kwp=True):  ReadECUIdentification, 1A <id>; positive response
            5A <id> <data...> - strip the 2-byte echo. The older one-byte identify
            service used by the Opel/GM/Suzuki Marelli 6-series.
        `ident` is a 2-byte DID (e.g. 0xF1A0) for UDS or a 1-byte id (e.g. 0x90) for KWP."""
        if self.kwp:
            resp = self.request(bytes((0x1A, ident & 0xFF)))
            if resp[0] != 0x5A:
                raise UdsError(f"ReadEcuIdent 1A {ident:#04x} failed: {resp.hex()}")
            return {"ident": ident, "data": resp[2:]}
        resp = self.request(bytes((0x22, (ident >> 8) & 0xFF, ident & 0xFF)))
        if resp[0] != 0x62:
            raise UdsError(f"ReadDID {ident:#06x} failed: {resp.hex()}")
        return {"ident": ident, "data": resp[3:]}

    def security_access(self, level: int, key_fn, seed_len: int = 4) -> int:
        """SecurityAccess seed/key (service 0x27). Request the seed with sub-function
        `level`, compute key = key_fn(seed) over the big-endian seed, and send it with
        sub-function `level + 1`. Positive responses echo SID 0x67.
          seed response: 67 <level>   <seed[0 .. seed_len-1]>
          key  response: 67 <level+1>
        `seed_len` is the seed/key width in bytes - 4 for F011 (0x62/0x63) and O006, 2 for
        the Suzuki 8DS (0x01/0x02). The key is masked to that width and sent as `seed_len`
        big-endian bytes. Returns the seed (int) so the caller can log/verify it; raises
        UdsError on a negative or too-short response."""
        resp = self.request(bytes((0x27, level)))
        if resp[0] != 0x67 or len(resp) < 2 + seed_len:
            raise UdsError(f"SecurityAccess seed request failed: {resp.hex()}")
        seed = int.from_bytes(resp[2:2 + seed_len], "big")
        if seed == 0:
            # An all-zero seed is the ECU's "already unlocked" signal (ISO 14229/14230
            # convention): once SecurityAccess has been granted, requestSeed (27 <level>)
            # replies with a zero seed and expects NO sendKey. Worse, the firmware keeps the
            # STALE expected-key from the earlier unlock (it does not recompute it on the
            # already-unlocked path), so sending a freshly-computed key is rejected
            # 7F 27 35 (InvalidKey). This happens when a prior op unlocked on another channel
            # that was reopened within the ECU's P3 timeout (the unlock flag + session persist
            # across the cable-side channel close). Treat it as already unlocked: skip the key.
            return seed
        key = key_fn(seed) & ((1 << (8 * seed_len)) - 1)
        resp = self.request(bytes((0x27, level + 1)) + key.to_bytes(seed_len, "big"))
        if resp[0] != 0x67:
            raise UdsError(f"SecurityAccess key rejected: {resp.hex()}")
        return seed

    def read_memory_by_address(self, addr: int, length: int, *,
                               addr_len: int = 3, len_len: int = 1, echo_len: int = 0) -> bytes:
        """ReadMemoryByAddress (service 0x23): 23 <addr:addr_len BE> <length:len_len BE> ->
        63 [<echo_len echoed bytes>] <data...> [trailer]. Returns exactly `length` data bytes
        (resp[1+echo_len : 1+echo_len+length]); any trailing bytes are ignored. Raises UdsError on
        a negative response or one too short to hold the data. Field widths vary by ECU: the
        Suzuki/Marelli 8DS KWP form is addr_len=3, len_len=1, no leading echo (echo_len=0), and it
        APPENDS a 3-byte trailer (the address) after the data - hence the exact-length slice rather
        than 'rest of response'. Set echo_len if an ECU instead echoes the address before the data."""
        req = bytes((0x23,)) + addr.to_bytes(addr_len, "big") + length.to_bytes(len_len, "big")
        resp = self.request(req)
        if not resp or resp[0] != 0x63:
            raise UdsError(f"ReadMemoryByAddress 23 @{addr:#x}/{length} failed: "
                           f"{resp.hex() if resp else '(no reply)'}")
        data = resp[1 + echo_len : 1 + echo_len + length]
        if len(data) != length:
            raise UdsError(f"ReadMemoryByAddress @{addr:#x}: requested {length}, response held "
                           f"only {len(data)} after header ({resp.hex()})")
        return data

    def request_download(self, addr: int, length: int, *, fmt: int = 0x00,
                         addr_len: int = 3, len_len: int = 3,
                         raise_on_negative: bool = False) -> bytes:
        """RequestDownload (service 0x34): arm a memory/flash download; the data then follows via
        TransferData (0x36) and ends with RequestTransferExit (0x37). This method sends ONLY the
        0x34 arm and returns the raw response - a positive `74 ...` or a negative `7F 34 <nrc>`
        (e.g. 0x33 securityAccessDenied, 0x43 requestOutOfRange, 0x78 responsePending). It never
        transfers or erases. With `raise_on_negative`, a 7F raises UdsError; by default the NRC is
        returned for the caller to inspect.

        Field order is the Marelli 8-series form `34 <addr:addr_len BE> <fmt:1> <len:len_len BE>`,
        where `fmt` is the download format/mode byte the handler reads between address and length
        (the 8DS mode-3 handler needs its low nibble set, e.g. 0x0F). On the 8DS, RequestDownload
        only ARMS the transfer - no flash is modified until TransferData/erase - so it is safe to
        issue and then abandon (reset/close) without ever calling 0x36/0x31."""
        req = (bytes((0x34,)) + addr.to_bytes(addr_len, "big")
               + bytes((fmt & 0xFF,)) + length.to_bytes(len_len, "big"))
        resp = self.request(req)
        if raise_on_negative and resp and resp[0] == 0x7F:
            raise UdsError(f"RequestDownload 34 @{addr:#x}/{length} rejected: {resp.hex()}")
        return resp

    def transfer_data(self, data: bytes, *, addr: int | None = None, block_seq: int | None = None,
                      addr_len: int = 3, raise_on_negative: bool = False) -> bytes:
        """TransferData (service 0x36): send one data block of a download armed by request_download.
        Positive response echoes 0x76. Two request forms (pass exactly one of addr/block_seq):
          * Marelli 8DS mode-3 CAN: 36 <addr:3 BE> <data...>  - the block carries its flash address,
            which must continue contiguously from the download base (the handler tracks it).
          * standard UDS/KWP:       36 <blockSequenceCounter:1> <data...>

        *** WRITES FLASH when a download is armed (programs `data` at the block address). It is only
        non-destructive when NO download is armed - then the handler rejects it 7F 36 22/24 before
        touching flash. Returns the raw response (NRC as-is unless raise_on_negative). ***"""
        if (addr is None) == (block_seq is None):
            raise ValueError("transfer_data: pass exactly one of addr / block_seq")
        if addr is not None:
            req = bytes((0x36,)) + addr.to_bytes(addr_len, "big") + bytes(data)
        else:
            req = bytes((0x36, block_seq & 0xFF)) + bytes(data)
        resp = self.request(req)
        if raise_on_negative and resp and resp[0] == 0x7F:
            raise UdsError(f"TransferData 36 rejected: {resp.hex()}")
        return resp

    def request_transfer_exit(self, args: bytes = b"", *, raise_on_negative: bool = False) -> bytes:
        """RequestTransferExit (service 0x37): finish a download after the last TransferData, so the
        ECU finalises/validates the programmed region. Bare `37` (the 8DS form; `args` appends any
        trailing bytes an ECU needs). Positive response echoes 0x77. With no download in progress it
        rejects 7F 37 22 before any flash action. Returns the raw response unless raise_on_negative."""
        resp = self.request(bytes((0x37,)) + bytes(args))
        if raise_on_negative and resp and resp[0] == 0x7F:
            raise UdsError(f"RequestTransferExit 37 rejected: {resp.hex()}")
        return resp
