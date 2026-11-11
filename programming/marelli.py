"""
marelli.py - Marelli ECU programming: SecurityAccess seed->key and the boot loader.

Two independent layers, grouped here because they are reused across the Marelli
range (the carmaker's badge does not change them):

  SECURITY (OEM-tied) - the UDS/KWP SecurityAccess seed->key. Different OEMs set
    different keys on the same Marelli hardware, so these come in platform sets:
      * 8F3 family  (Fiat / Alfa / Lancia; MPPS drivers F007/F009/F011/F018/F021/
        F022) - key_lvl62 and friends.
      * 603 family  (GM / Opel / Suzuki 1.3 CDTI; drivers O006/O007) - key_603.

  BOOT LOADER (CPU-tied) - the raw boot-mode protocol that uploads flash loader code
    into ECU SRAM. This is dictated by the microcontroller: the 8F/8G/MM9 + 6F3/6SF/
    8DF ECUs are Freescale MPC5565 (Power Architecture e200z6, VLE), SRAM @0x40000000,
    and share the 0xABBADEAD loader-upload engine. The loader blobs (PPC VLE code) and
    SRAM addresses are per-ECU parameters a driver supplies; the engine is common.

Recovered from the MPPS driver DLLs (F0xx, O006) and the 8F3 firmware. Only key_lvl62
is verified against real seed/key pairs; the rest are reconstructed - confirm with one
real 27 01 -> 27 02 exchange before trusting them.
"""
M = 0xFFFFFFFF


def rotl(v, n):
    v &= M
    return ((v << n) | (v >> (32 - n))) & M


def rotr(v, n):
    v &= M
    return ((v >> n) | (v << (32 - n))) & M


def rotl8(b, n):
    b &= 0xFF
    n &= 7
    return ((b << n) | (b >> (8 - n))) & 0xFF


# =====================================================================
# SECURITY - 8F3 family (Fiat / Alfa / Lancia)
# =====================================================================
# UDS SecurityAccess seed->key. Recovered from the 8F3 firmware (service 0x27
# handler @0x11038). Seed is big-endian; key = <level fn>(seed). Flash write needs a
# level that sets +0xEA (0x01/0x02 or 0x09/0x0A); 0x62 is read/diag only.

def key_lvl62(seed):
    """Level 0x62/0x63 (and 0x01/0x02 default session), firmware @0x45F0.
    VERIFIED against captured pairs."""
    p = seed & M
    for _ in range(6):
        u1 = ((p + 0x281D4AA3) & M) ^ 0x10478565
        u2 = rotl(u1, 2)
        if u1 & 0x40000000:
            u2 = rotr((u2 ^ 0x5AA11AA1) & M, 4)
        p = (u2 + 0x0512DC1A) & M
    return p


key_lvl01_default = key_lvl62  # same algorithm


# ---- Level 0x01/0x02 non-default session: two 16-bit Lehmer halves (@0x4548) ----
def _s16(v):
    v &= 0xffff
    return v - 0x10000 if v & 0x8000 else v


def _ctrunc(a, b):
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def _lehmer_aa(x):            # @0x43C8:  x*0xAA mod 0x7673
    x = _s16(x); s = _s16(x * 0xAA + _ctrunc(x, 0xB2) * (-0x7673))
    return _s16(s + 0x7673) if s < 0 else s


def _lehmer_ab(x):            # @0x43F8:  x*0xAB mod 0x763D
    x = _s16(x); s = _s16(x * 0xAB + _ctrunc(x, 0xB1) * (-0x763D))
    return _s16(s + 0x763D) if s < 0 else s


def key_lvl01_alt(seed, session_nibble=1):
    c_a, c_b = (0x1454, 0x212) if session_nibble == 5 else (0x1759, 0x1215)
    hi, lo = _s16(seed >> 16), _s16(seed & 0xffff)
    a2 = _lehmer_aa(c_a); a3 = _lehmer_ab(hi)
    a4 = _lehmer_aa(hi);  a2 = _lehmer_ab(_s16(a3 + a2))
    a5 = _lehmer_aa(c_b); a3 = _lehmer_ab(lo)
    a6 = _lehmer_aa(lo);  a5 = _lehmer_ab(_s16(a3 + a5))
    return ((((a2 + a4) & 0xffff) << 16) | ((a5 + a6) & 0xffff)) & M


# ---- Level 0x09 (p2=1) / level 0x01 programming-variant (p2=2)  (@0x489C) ----
def key_lvl09(seed, p2=1):
    uv = 0xB1C83754 if p2 == 1 else 0xA1C86927
    div = (uv >> 24) & 0xff          # 0xB1 / 0xA1
    modv = (uv >> 16) & 0xff         # 0xC8
    b_hi = (((seed & 0xff) * 0x100 + ((seed >> 8) & 0xff)) // div) & 0xff
    hi16 = (seed >> 16) & 0xffff
    b_lo = (((seed >> 16) & 0xff) - ((hi16 // modv) & 0xff) * modv) & 0xff
    return ((b_hi << 24) | (b_lo << 16) | (uv & 0xffff)) & M


# ---- Level 0x05/0x06: keyed CRC over the 4 seed bytes (@0x4744) ----
def _perm7(x):                # @0x4680  bit permutation of low 7 bits
    return ((x >> 5) & 1) | ((x & 1) << 6) | ((x & 2) << 3) | ((x >> 1) & 2) | \
           ((x & 8) << 4) | ((x >> 2) & 4) | ((x >> 1) & 0x20) | ((x >> 4) & 8)


def _crc1929(buf):            # @0x46C8  reflected LFSR, init 0xA5A5, poly 0x1929
    st = 0xA5A5
    for d in buf:
        for _ in range(8):
            lsb = st & 1
            st >>= 1
            if lsb != (d & 1):
                st ^= 0x1929
            d >>= 1
    return st & 0xffff


def key_lvl05(seed):
    b0 = (seed >> 24) & 0xff; b1 = (seed >> 16) & 0xff
    b2 = (seed >> 8) & 0xff;  b3 = seed & 0xff
    arr1 = [0xC2, (((b2 << 8 | b2) ^ 0xffff) >> 2) & 0xff, b0 ^ 0xDC]
    arr2 = [0x92, _perm7(b1) & 0xff, b3 ^ 0x7A]
    return ((_crc1929(arr1) << 16) | (_crc1929(arr2) & 0xffff)) & M


# ---- bench/test level (@0x47B4): 3-round byte Feistel, 16-bit out ----
def key_bench(seed):
    TAB = [0xC1, 0x70, 0x07, 0x21, 0x02, 0x02]
    p = seed & M
    u4 = ((p if p < 0x80000000 else p - 0x100000000) >> 8) & M
    u3 = 0
    for i in range(3):
        u3 = (p ^ TAB[2 * i] ^ 0xff) & M
        u3 = ((u3 * 2 + ((u3 >> 7) & 1)) ^ u4) & M
        u4 = (u3 ^ TAB[2 * i + 1] ^ 0xff) & M
        u4 = ((u4 * 0x10 + ((u4 >> 4) & 0xf)) ^ p) & M
        p = u3
    return (((u4 & 0xff) << 8) | (u3 & 0xff)) & 0xffff


# =====================================================================
# SECURITY - 603 family (GM / Opel / Suzuki 1.3 CDTI)
# =====================================================================
# From the MPPS tester DLL O006.dll (TESTER side). This platform uses ONE level for
# both diagnostics and flash unlock (no separate raw 12/13 boot-unlock), and uploads
# its loader via UDS 0x36 - a different programming path from the 8F3 boot engine
# below. UNVERIFIED; confirm key_603 against a real 27 01 -> 27 02 pair.
BIT31_XOR = 0x00000000          # DAT_004144a4 (reads 0 statically; verify on HW)
NOBIT_XOR = 0xF217984E


def key_603(seed):
    c = seed & M
    for _ in range(16):
        if c & 0x80000000:
            t = rotl(c, 3) ^ BIT31_XOR
        else:
            t = rotl(c, 5) ^ NOBIT_XOR
        T3, T2, T1, T0 = (t >> 24) & 0xFF, (t >> 16) & 0xFF, (t >> 8) & 0xFF, t & 0xFF
        iv = (rotl8(T0, 4) << 24) | (rotl8(T1, 4) << 16) | (rotl8(T2, 4) << 8) | rotl8(T3, 4)
        hi16 = (iv >> 16) & 0xFFFF
        lo16 = ((rotl8(T2, 4) << 8) | rotl8(T3, 4)) & 0xFFFF
        c = ((hi16 * lo16) ^ ((iv + t) & M)) & M
    return c


def loader_transform_block(block, key16):
    """603 secure-download obfuscation (O006 @0x403cbc): each 0x40-byte loader block
    is transformed before the UDS 0x36 send. key16 chains block to block."""
    out = bytearray(block)
    for i in range(len(out)):
        b = rotl8(out[i], 1)
        b ^= key16[i & 0x0F]
        b ^= i & 0xFF
        out[i] = rotl8(b, 4)
    return bytes(out)


# =====================================================================
# BOOT LOADER - MPC5565 / e200-VLE (CPU-tied), the 8F/8G/6F3 platform
# =====================================================================
# Raw boot-mode programming for the Freescale MPC5565 Marelli ECUs. The protocol
# uploads PPC VLE loader code into SRAM (0x40008000 / 0x40010000) and then does the
# bulk flash transfer (services 23 / 3D / 31). The loader blobs + SRAM addresses are
# per-ECU and supplied by the driver; the engine (handshake + XOR upload) is common.

def boot_calc_key(seed):
    """Raw boot-loader unlock key (Boot_Unlock_CalcKey @0x403e6c): 8 rounds. Sent in
    the raw 13 frame after the ECU returns a 4-byte seed to the raw 12 request."""
    k = seed & M
    for _ in range(8):
        u = ((k + 0x23378993) & M) ^ 0x11E1AA44
        k = rotl(u, 1)
        if u & 0x80000000:
            k = rotr((k ^ 0x72324435) & M, 4)
        k = ((k + 0x211AAA88) & M) ^ 0xAD773011
    return k


if __name__ == "__main__":
    print("8F3 level 0x62/0x63 - VERIFIED:")
    for s, k in [(0x449467D6, 0x2F03778A), (0x78E2C6D4, 0x8FFCE3CC)]:
        g = key_lvl62(s)
        print(f"  seed {s:08X} -> key {g:08X}  want {k:08X}  {'OK' if g == k else 'FAIL'}")
    demo = 0x12345678
    print(f"\nboot_calc_key({demo:08X}) = {boot_calc_key(demo):08X}")
    print(f"key_603({demo:08X})       = {key_603(demo):08X}")
