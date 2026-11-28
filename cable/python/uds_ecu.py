"""
uds_ecu.py - a minimal UDS/KWP2000 ECU *server* simulation, presented as a Cable.

This is the ECU side of the bench: where mpps_cable.MPPSCable drives a real ECU, a
UdsEcu *is* the ECU. It subclasses Cable so it drops straight into any cable_provider
(e.g. IOTerminalServer) with no bridge changes - the bridge keeps doing ISO-TP/CAN
framing and hands us plain service bytes through write(), and read() returns the ECU's
service-byte reply. ISO-TP/transport is the bridge's job, not the ECU's, so nothing here
needs the isotp/can libraries; udsoncan is used only for readable NRC names.

Two layers (see sim_8ds.Sim8DS):
  - UdsEcu: the generic server - request dispatch, session + SecurityAccess state, a
    SecurityLevel helper that both verifies keys AND harvests (seed,key) pairs (the oracle).
  - a subclass: one ECU's identity, services and security config.

mode = "uds" | "kwp": a positive response is SID+0x40 in both; mode only gates the
KWP-only link services (StartCommunication 0x81 / StopCommunication 0x82).
"""
from __future__ import annotations

import random
from typing import Callable, Optional

from ..cable import Cable, CANTransportMode  # noqa: F401

try:                                   # readable NRC names; fall back if udsoncan absent
    from udsoncan import Response as _UdsResponse
    _NRC = _UdsResponse.Code
    NRC_GENERAL_REJECT = _NRC.GeneralReject
    NRC_SERVICE_NOT_SUPPORTED = _NRC.ServiceNotSupported
    NRC_SUBFUNC_NOT_SUPPORTED = _NRC.SubFunctionNotSupported
    NRC_INVALID_FORMAT = _NRC.IncorrectMessageLengthOrInvalidFormat
    NRC_CONDITIONS_NOT_CORRECT = _NRC.ConditionsNotCorrect
    NRC_REQUEST_SEQUENCE_ERROR = _NRC.RequestSequenceError
    NRC_SECURITY_DENIED = _NRC.SecurityAccessDenied
    NRC_INVALID_KEY = _NRC.InvalidKey
    NRC_EXCEED_ATTEMPTS = _NRC.ExceedNumberOfAttempts
    NRC_TIME_DELAY = _NRC.RequiredTimeDelayNotExpired
except Exception:                      # pragma: no cover - minimal fallback
    NRC_GENERAL_REJECT = 0x10; NRC_SERVICE_NOT_SUPPORTED = 0x11
    NRC_SUBFUNC_NOT_SUPPORTED = 0x12; NRC_INVALID_FORMAT = 0x13
    NRC_CONDITIONS_NOT_CORRECT = 0x22; NRC_REQUEST_SEQUENCE_ERROR = 0x24
    NRC_SECURITY_DENIED = 0x33; NRC_INVALID_KEY = 0x35
    NRC_EXCEED_ATTEMPTS = 0x36; NRC_TIME_DELAY = 0x37

POS = 0x40                             # positive-response SID offset (UDS and KWP)


class EcuNrc(Exception):
    "Raise inside a handler to return a negative response with this NRC."
    def __init__(self, code: int):
        super().__init__(code); self.code = code


class SecurityLevel:
    """One SecurityAccess level. Models the ECU side of a 0x27 seed/key exchange AND
    doubles as the harvesting oracle: every key the tool sends is recorded against the
    seed we issued, so driving a tool against this ECU yields (seed,key) pairs.

      width   - seed/key length in bytes (8DS: 2 for diagnostic L1, 4 for mode-0/boot)
      seeds   - chosen seeds to issue in order (ints or bytes); None = random each time.
                This is the lever: feed structured seeds (0,1,bit-walks,0xFFFFFFFF) to
                recover the cipher analytically - far stronger than random boot pairs.
      key_fn  - optional callable(seed_int)->key_int to VERIFY the tool's key (grant vs
                InvalidKey). None = accept any key (pure oracle; we only want to capture).
      on_pair - optional callback(seed_bytes, key_bytes) called for every captured pair.
    """
    def __init__(self, width: int = 4, *, seeds=None, key_fn: Optional[Callable] = None,
                 on_pair: Optional[Callable] = None, reissue_on_unlock: bool = True):
        self.width = width
        self.key_fn = key_fn
        self.on_pair = on_pair
        self.reissue_on_unlock = reissue_on_unlock
        self._seeds = [self._as_bytes(s) for s in seeds] if seeds else None
        self._i = 0
        self.pairs: list[tuple[bytes, bytes]] = []   # harvested (seed, key)

    def _as_bytes(self, s) -> bytes:
        return s if isinstance(s, (bytes, bytearray)) else int(s).to_bytes(self.width, "big")

    def next_seed(self) -> bytes:
        if self._seeds:
            s = self._seeds[self._i % len(self._seeds)]; self._i += 1
            return bytes(s)
        return random.randbytes(self.width)

    def record(self, seed: Optional[bytes], key: bytes) -> None:
        self.pairs.append((seed, key))
        if self.on_pair:
            self.on_pair(seed, key)

    def verify(self, seed: Optional[bytes], key: bytes) -> bool:
        if self.key_fn is None or seed is None:
            return True
        exp = self.key_fn(int.from_bytes(seed, "big")) & ((1 << (8 * self.width)) - 1)
        return int.from_bytes(key, "big") == exp


class UdsEcu(Cable):
    """Generic UDS/KWP ECU server as a Cable. write(req)->compute, read()->reply."""

    def __init__(self, mode: str = "uds", *, render_cb: Optional[Callable] = None,
                 name: str = "UdsEcu"):
        super().__init__(render_cb or (lambda rows, level: None))
        self.mode = mode
        self.name = name
        # transport state the bridge inspects
        self.opened = False
        self.unresponsive = False
        self._ids = None
        self._resp: Optional[bytes] = None
        # protocol state
        self.session = 0x01
        self.security_unlocked = False
        self._pending_sub: Optional[int] = None
        self._pending_seed: Optional[bytes] = None
        self.sec_levels: dict[int, SecurityLevel] = {}   # keyed by requestSeed sub-function
        self.ident: dict[int, bytes] = {}                # service 0x1A / 0x21 records
        self.handlers: dict[int, Callable] = {}
        self._install_defaults()

    # ---------------------------------------------------------- dispatch core
    def request(self, req: bytes) -> Optional[bytes]:
        "Map one service request to a response; None = stay silent."
        req = bytes(req)
        if not req:
            return None
        sid = req[0]
        h = self.handlers.get(sid)
        if h is None:
            return self.nrc(sid, NRC_SERVICE_NOT_SUPPORTED)
        try:
            return h(req)
        except EcuNrc as e:
            return self.nrc(sid, e.code)

    def nrc(self, sid: int, code: int) -> bytes:
        return bytes((0x7F, sid, code & 0xFF))

    def positive(self, req: bytes, data: bytes = b"") -> bytes:
        return bytes((req[0] + POS,)) + data

    # ---------------------------------------------------------- default services
    def _install_defaults(self) -> None:
        self.handlers[0x3E] = self._sid_3E          # TesterPresent
        self.handlers[0x10] = self._sid_10          # (Start)DiagnosticSession
        self.handlers[0x27] = self._sid_27          # SecurityAccess
        self.handlers[0x1A] = self._sid_1A          # ReadEcuIdentification (KWP)
        self.handlers[0x21] = self._sid_21          # ReadDataByLocalId (KWP)
        if self.mode == "kwp":
            self.handlers[0x81] = self._sid_81      # StartCommunication
            self.handlers[0x82] = self._sid_82      # StopCommunication

    def _sid_3E(self, req):                         # bare 3E -> 7E (8DS style)
        return bytes((0x7E,)) if len(req) == 1 else self.positive(req, req[1:2])

    def _sid_10(self, req):
        # default: no session supported (matches the 8DS: 10 xx -> 7F 10 12)
        raise EcuNrc(NRC_SUBFUNC_NOT_SUPPORTED)

    def _sid_81(self, req):                         # KWP StartCommunication -> C1 <keybytes>
        return bytes((0xC1, 0xEA, 0x8F))

    def _sid_82(self, req):                         # KWP StopCommunication -> C2
        return bytes((0xC2,))

    def _sid_1A(self, req):
        if len(req) < 2:
            raise EcuNrc(NRC_INVALID_FORMAT)
        rec = req[1]
        data = self.ident.get(rec)
        if data is None:
            raise EcuNrc(NRC_SUBFUNC_NOT_SUPPORTED)
        return self.positive(req, bytes((rec,)) + data)

    def _sid_21(self, req):
        if len(req) < 2:
            raise EcuNrc(NRC_INVALID_FORMAT)
        rec = req[1]
        data = self.ident.get(0x2100 | rec)
        if data is None:
            raise EcuNrc(NRC_SUBFUNC_NOT_SUPPORTED)
        return self.positive(req, bytes((rec,)) + data)

    def _sid_27(self, req):
        if len(req) < 2:
            raise EcuNrc(NRC_INVALID_FORMAT)
        sub = req[1]
        if sub & 1:                                 # requestSeed (odd sub-function)
            lvl = self.sec_levels.get(sub)
            if lvl is None:
                raise EcuNrc(NRC_SUBFUNC_NOT_SUPPORTED)
            if self.security_unlocked and lvl.reissue_on_unlock:
                return self.positive(req, bytes((sub,)) + bytes(lvl.width))  # all-zero = already open
            seed = lvl.next_seed()
            self._pending_sub, self._pending_seed = sub, seed
            return self.positive(req, bytes((sub,)) + seed)
        # sendKey (even sub-function = requestSeed sub + 1)
        req_sub = sub - 1
        lvl = self.sec_levels.get(req_sub)
        if lvl is None:
            raise EcuNrc(NRC_SUBFUNC_NOT_SUPPORTED)
        key = bytes(req[2:2 + lvl.width])
        seed = self._pending_seed if self._pending_sub == req_sub else None
        lvl.record(seed, key)                       # <-- harvest the (seed,key) pair
        if lvl.verify(seed, key):
            self.security_unlocked = True
            self._pending_sub = self._pending_seed = None
            return self.positive(req, bytes((sub,)))
        raise EcuNrc(NRC_INVALID_KEY)

    # ---------------------------------------------------------- Cable transport
    # The bridge calls open_can -> write(service) -> read(); we compute on write and
    # return on read. All framing/ISO-TP already handled above us.
    def open_can(self, baud, tpMode, rx_ID, tx_ID, delay=0x0A, cf_separation=0x02,
                 fc_stmin=None) -> None:
        self._ids = (tx_ID, rx_ID); self.opened = "CAN"; self.unresponsive = False

    def close_can(self) -> None:
        self.opened = False

    def open_kline(self, baud, dataBits, parity, stopBits, target=0x00, source=0x00,
                   **kw) -> bool:
        self._ids = (source, target); self.opened = "KLINE"; self.unresponsive = False
        return True

    def close_kline(self) -> None:
        self.opened = False

    def kline_fast_init(self, message: bytes, init_const=None):
        return self.request(bytes(message))

    def write(self, message: bytes) -> int:
        self._resp = self.request(bytes(message))
        return len(message)

    def read(self, timeout=None):
        r, self._resp = self._resp, None
        return r

    def empty_read_queue(self) -> bool:
        self._resp = None; return True

    def read_queue_len(self) -> int:
        return 1 if self._resp is not None else 0

    def get_volts(self) -> float:
        return 12.4

    def unload(self) -> None:
        pass
