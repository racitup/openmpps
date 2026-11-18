"""
bosch.py - Bosch EDC-platform ECU SecurityAccess seed->key algorithms.

Companion to programming/marelli.py, for the Bosch ECUs in the MPPS range (EDC15 / EDC16
diesel). Each algorithm is reverse-engineered from a specific MPPS driver DLL and is tagged
with its ORIGIN DLL + Ghidra address so it can be re-verified.

THE BOSCH EDC "LFSR" KEY FAMILY: both drivers examined so far (F014 EDC16C39, C001 EDC15C2)
use the *identical* seed->key transform - a 35-round (0x23) left-shift Galois LFSR over a
4-byte big-endian seed - and differ ONLY in the polynomial constant. So this is one Bosch
scheme parameterised per ECU, which is why _lfsr35() is shared below. (By contrast the key is
NOT shared across suppliers for the same car: F014 ships for the Suzuki Sx4 but carries a FIAT
key, because the 0x27 key tracks the ECU FIRMWARE, not the vehicle badge.)

All 4-byte-seed, so NONE is a donor for the Suzuki 8DS (Marelli, 2-byte seed). UNVERIFIED
against captured pairs - confirm with a real 27 -> key exchange before trusting any of these.
"""
M = 0xFFFFFFFF


def _lfsr35(seed: int, poly: int) -> int:
    """The shared Bosch EDC key transform: 35-round (0x23) left-shift Galois LFSR. Each round
    v <<= 1, and if the shifted-out MSB was set, v ^= poly. seed/key are big-endian u32."""
    v = seed & M
    for _ in range(0x23):                 # 35 rounds
        msb = v & 0x80000000
        v = (v << 1) & M
        if msb:
            v ^= poly
    return v


# =====================================================================
# EDC16C39  (origin: F014.dll)
# =====================================================================
# F014.dll Kwp_SecurityAccess_CalcKey_Fiat @0x402b3c. MPPS DB files F014 under the Suzuki Sx4
# 1.6 DDiS (Bosch EDC16C39), but the DLL is internally a FIAT app (only 'Fiat ...' id strings,
# no 'Suzuki') - so this is FIAT's key on the shared Fiat/Suzuki EDC16 diesel platform.
# Level 0x27 01/02 (template @0x410255), 4-BYTE big-endian seed (read @0x412bff..0x412c02).

def key_edc16c39(seed: int) -> int:
    "EDC16C39 (F014, Fiat) seed->key: 35-round LFSR, polynomial 0xDCA4123F."
    return _lfsr35(seed, 0xDCA4123F)


# =====================================================================
# EDC15C2  (origin: C001.dll)
# =====================================================================
# C001.dll Kwp_SecurityAccess_CalcKey_LFSR35 @0x4024c0 (MPPS DB: Suzuki Gran Vitara 2.0 CDI).
# Same 35-round LFSR as F014; polynomial + level depend on an ECU-variant flag (DAT_00410298):
#   mode 0 -> poly 0x11891475, SecurityAccess level 0x30 (requestSeed) / 0x31 (sendKey)
#   mode 1 -> poly 0x29148885, SecurityAccess level 0x17 (requestSeed) / 0x18 (sendKey)
# 4-BYTE big-endian seed (read @0x40fdc3..0x40fdc6). If the seed is all-zero, access is already
# open and no key is sent.

def key_edc15c2(seed: int, mode: int = 0) -> int:
    "EDC15C2 (C001) seed->key: 35-round LFSR. mode 0 poly 0x11891475; mode 1 poly 0x29148885."
    return _lfsr35(seed, 0x11891475 if mode == 0 else 0x29148885)


if __name__ == "__main__":
    demo = 0x12345678
    print("Bosch EDC LFSR key family (35-round, 4-byte seed):")
    print(f"  key_edc16c39({demo:08X})      = {key_edc16c39(demo):08X}   (F014, poly DCA4123F)")
    print(f"  key_edc15c2({demo:08X}, 0)   = {key_edc15c2(demo, 0):08X}   (C001 mode0, poly 11891475)")
    print(f"  key_edc15c2({demo:08X}, 1)   = {key_edc15c2(demo, 1):08X}   (C001 mode1, poly 29148885)")
