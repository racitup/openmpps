#!/usr/bin/env python3
"""
Marelli MJD 6xx / "603" (Suzuki) - security + download algorithms.
Recovered from the MPPS tester DLL O006.dll (not the ECU firmware), so this is
the TESTER side (compute the key to send). Unlike the 8F3 firmware dump, the DLL
implements only the single level it actually uses.

Contrast with marelli_8F3_security.py (likely a Fiat/Alfa 8F3, part 55255948),
which has five firmware levels. O006's key routine matches NONE of them - which
fits the "algorithms are OEM-specific" theory: this is the Suzuki set, so it is
the best current guess for the Suzuki 8DS (same Marelli codebase, expected to
differ only in security level / 11-vs-29-bit framing / CAN ids / addresses).

O006 facts (from the DLL):
  - SecurityAccess level 0x27 01/02 (request template 02 27 01 / 06 27 02), the
    SAME routine used for diagnostics AND the flash unlock (no separate raw
    12/13 boot-unlock like F011).
  - Boot/flash CAN channel: 11-bit 0x680 (TX) / 0x681 (RX), transport mode 2
    (mode 6 during loader upload).
  - Read regions: 0x000000..0x080000 and 0x880000..0xA00000.
  - Loader uploaded via UDS 0x36 TransferData in 0x40-byte blocks, each passed
    through loader_transform_block() with a chaining key.

STATUS: reconstructed from the DLL, NOT verified against a real 603/8DS seed/key
pair. Confirm key_603() with one real 27 01 -> 27 02 exchange before trusting it.
DAT_004144a4 (the bit31-set XOR constant) reads 0 in the static image; it may be
runtime-initialised, so that branch in particular needs a real pair to confirm.
"""
M = 0xFFFFFFFF


def rotl32(v, n):
    v &= M
    n &= 31
    return ((v << n) | (v >> (32 - n))) & M


def rotl8(b, n):
    b &= 0xFF
    n &= 7
    return ((b << n) | (b >> (8 - n))) & 0xFF


# ---- SecurityAccess seed->key (O006 Uds_SecurityAccess_CalcKey_603 @0x403e28) ----
# Single routine, used for both diagnostic and flash unlock (level 0x27 01/02).
# seed and key are big-endian u32, exactly as they appear on the wire.
BIT31_XOR = 0x00000000          # DAT_004144a4 (reads 0 statically; verify on HW)
NOBIT_XOR = 0xF217984E

def key_603(seed):
    c = seed & M
    for _ in range(16):
        if c & 0x80000000:
            t = rotl32(c, 3) ^ BIT31_XOR
        else:
            t = rotl32(c, 5) ^ NOBIT_XOR
        T3, T2, T1, T0 = (t >> 24) & 0xFF, (t >> 16) & 0xFF, (t >> 8) & 0xFF, t & 0xFF
        # byte-reverse t with each byte nibble-rotated left by 4 ("iVar1")
        iv = (rotl8(T0, 4) << 24) | (rotl8(T1, 4) << 16) | (rotl8(T2, 4) << 8) | rotl8(T3, 4)
        hi16 = (iv >> 16) & 0xFFFF
        lo16 = ((rotl8(T2, 4) << 8) | rotl8(T3, 4)) & 0xFFFF   # low 16 of "uVar2"
        c = ((hi16 * lo16) ^ ((iv + t) & M)) & M
    return c


# ---- Loader download transform (O006 Loader_TransformBlock @0x403cbc) ----
# Applied to each 0x40-byte block of the uploaded loader before UDS 0x36 send.
# key16 chains: first block = the DLL constant @0x40f322; later blocks = the
# previous positive-response bytes. This is secure-download obfuscation, NOT a
# seed/key - included because it is needed to replay/build a flash loader upload.
def loader_transform_block(block, key16):
    out = bytearray(block)
    for i in range(len(out)):
        b = rotl8(out[i], 1)
        b ^= key16[i & 0x0F]
        b ^= i & 0xFF
        out[i] = rotl8(b, 4)
    return bytes(out)


if __name__ == "__main__":
    demo = 0x12345678
    print("Marelli 603 (Suzuki) - reconstructed from O006.dll, UNVERIFIED")
    print(f"  key_603(seed={demo:08X}) = {key_603(demo):08X}")
    # sanity: transform is reversible-shaped; just show it runs
    blk = bytes(range(0x40))
    key = bytes(range(0x10))
    print(f"  loader_transform_block first8 = {loader_transform_block(blk, key)[:8].hex()}")
    print("  >>> capture a real 27 01 -> 27 02 pair and check key_603 before use <<<")
