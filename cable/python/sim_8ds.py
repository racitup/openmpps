"""
sim_8ds.py - Marelli 8DS (Suzuki) ECU simulation, as a drop-in Cable.

Sim8DS specialises UdsEcu for the 8DS: KWP2000-over-CAN, 11-bit 0x7E0/0x7E8, bare-3E
keep-alive, no 10-session (10 xx -> 7F 10 12), the hardware-observed identify records,
and a 0x23 flash read gated on SecurityAccess. All matches ecu/python/Suzuki_Marelli_8DS.py
(the tester-side driver) so the sim answers the real 8DS way.

SecurityAccess, two uses:
  * diagnostic L1 (2 bytes): the SOLVED algorithm - key_8ds_2byte, seed 0x5142 -> 0x7492.
    Used when oracle=False (a faithful bench ECU that verifies keys).
  * mode-0 / boot (4 bytes): the UNKNOWN IOTerminal algorithm. With oracle=True the sim is
    a CHOSEN-SEED ORACLE: it issues seeds we pick and records whatever key the tool computes.
    Drive the real iot_OPFIMMECUv47 against this (via the FTD2XX shim + io_terminal bridge,
    with SAM auth patched out) and harvest (seed,key) pairs for structured seeds - the data
    that cracks the cipher where the 40 random boot pairs did not.
"""
from __future__ import annotations

import os
from typing import Callable, Optional

from .uds_ecu import UdsEcu, SecurityLevel, EcuNrc, NRC_SECURITY_DENIED, NRC_INVALID_FORMAT


def structured_seeds(width: int = 4) -> list[int]:
    "A chosen-seed set good for cipher recovery: zero, one, single-bit walk, all-ones, ramps."
    bits = 8 * width
    seeds = [0, 1, 2, 3, (1 << bits) - 1]
    seeds += [1 << i for i in range(bits)]                 # single-bit walk (linearity probe)
    seeds += [0x01010101 & ((1 << bits) - 1), 0x80808080 & ((1 << bits) - 1)]
    seeds += [i for i in range(0x10, 0x110)]               # a low ramp (diffusion probe)
    return seeds


class Sim8DS(UdsEcu):
    DIAG_TX, DIAG_RX = 0x7E0, 0x7E8                        # 11-bit diag (tester/ECU)
    BOOT_TX, BOOT_RX = 0x1EE10C1B, 0x1EE10C1A             # 29-bit mode-0/boot

    def __init__(self, render_cb: Optional[Callable] = None, *, oracle: bool = False,
                 oracle_seeds=None, oracle_sub: int = 0x01, oracle_width: int = 4,
                 on_pair: Optional[Callable] = None, flash: bytes = b""):
        # render_cb is first-positional so this is a drop-in Cable (host_ui does
        # cable_cls(render_trace)). oracle defaults OFF = a faithful bench 8DS (verifies
        # keys, serves reads); oracle_run.py passes oracle=True for seed/key harvesting.
        super().__init__(mode="kwp", render_cb=render_cb, name="Sim8DS")
        self.flash = flash
        self.handlers[0x23] = self._sid_23                 # ReadMemoryByAddress
        self._install_idents()
        if oracle:
            self.oracle_level = SecurityLevel(
                width=oracle_width,
                seeds=oracle_seeds if oracle_seeds is not None else structured_seeds(oracle_width),
                key_fn=None, on_pair=on_pair,
                reissue_on_unlock=False)   # oracle: every 27 01 issues a fresh tracked seed
            self.sec_levels[oracle_sub] = self.oracle_level
        else:
            self.oracle_level = None
            self.sec_levels[0x01] = SecurityLevel(width=2, key_fn=self._key_2byte())

    # harvested pairs (oracle mode)
    @property
    def pairs(self) -> list[tuple[bytes, bytes]]:
        return self.oracle_level.pairs if self.oracle_level else []

    @staticmethod
    def _key_2byte():
        "The solved diagnostic key (firmware @0x4788); None if the module isn't importable."
        try:
            from ...programming.marelli import key_8ds_2byte
            return key_8ds_2byte
        except Exception:
            return None

    def _install_idents(self) -> None:
        # service 0x1A records observed on the car (Suzuki_Marelli_8DS.py)
        self.ident[0x8E] = b"33920-60P0"
        self.ident[0x8A] = b"33920-60P0*"
        self.ident[0x8D] = bytes((0x00, 0x01))
        self.ident[0x90] = b"0" * 19                       # VIN field, blank on this car

    def _sid_23(self, req):
        "ReadMemoryByAddress: 23 <addr:3 BE> <len:1> -> 63 <data>; gated on SecurityAccess."
        if not self.security_unlocked:
            raise EcuNrc(NRC_SECURITY_DENIED)
        if len(req) < 5:
            raise EcuNrc(NRC_INVALID_FORMAT)
        addr = int.from_bytes(req[1:4], "big")
        n = req[4]
        data = self.flash[addr:addr + n] if self.flash else b"\xFF" * n
        return self.positive(req, data.ljust(n, b"\xFF"))


class Sim8DSOracle(Sim8DS):
    """Host-UI cable: Sim8DS in chosen-seed ORACLE mode (4-byte, no key verify). Select it
    as the Cable and set Source=IOTerminal to start the bridge; patch the app's SAM
    (work/memdump/patch_auth.py); then drive a Flash/EEPROM read in IOTerminal. Every 27 01
    issues a structured seed and every 27 02 key the real app computes is captured to
    harvested_pairs.txt (and printed) - the chosen-seed data that cracks the cipher.

    A plain Cable (positional render_cb) so it drops into host_ui's CABLES dropdown."""
    OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "harvested_pairs.txt")

    def __init__(self, render_cb: Optional[Callable] = None):
        self._n = 0
        super().__init__(render_cb, oracle=True, on_pair=self._capture)

    def _capture(self, seed, key):
        s = seed.hex() if seed else "????????"
        self._n += 1
        print(f"[8DS ORACLE #{self._n}] seed {s} -> key {key.hex()}  (-> {self.OUT})", flush=True)
        try:
            with open(self.OUT, "a") as f:
                f.write(f"{s} {key.hex()}\n")
        except Exception:
            pass


if __name__ == "__main__":
    # self-test: drive the oracle like a tool would (27 01 seed -> 27 02 key) and show capture
    captured = []
    ecu = Sim8DS(oracle=True, oracle_seeds=[0x00000000, 0x00000001, 0xDB3E24E7],
                 on_pair=lambda s, k: captured.append((s.hex(), k.hex())))
    ecu.open_can(500_000, None, Sim8DS.DIAG_RX, Sim8DS.DIAG_TX)
    for _ in range(3):
        ecu.write(bytes((0x27, 0x01))); seedresp = ecu.read()
        seed = seedresp[2:6]
        # a tool would compute the real key here; we just echo a fake to show capture path
        fake_key = bytes(4)
        ecu.write(bytes((0x27, 0x02)) + fake_key); grant = ecu.read()
        print("seed:", seedresp.hex(), " sendKey grant:", grant.hex())
    print("captured pairs:", captured)
