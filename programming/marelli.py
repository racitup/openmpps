"""
marelli.py - Marelli ECU programming: SecurityAccess seed->key and the boot loader.

Two independent layers, grouped here because they are reused across the Marelli
range (the carmaker's badge does not change them):

  SECURITY (OEM-tied) - the UDS/KWP SecurityAccess seed->key. Different OEMs set
    different keys on the same Marelli hardware, so these come in platform sets:
      * 8F3 family  (Fiat / Alfa / Lancia; MPPS drivers F007/F009/F011/F018/F021/
        F022) - key_lvl62 and friends.
      * 603 family  (GM / Opel / Suzuki 1.3 CDTI; drivers O006/O007) - key_603.
      * Suzuki 8DS.P329  (33920-60P01, 8-series firmware) - key_8DS.P329_2byte: a 2-byte seed/key
        the firmware itself carries (shared with the 8F3 image), not a donor-DLL algorithm.

  BOOT LOADER (CPU-tied) - the raw boot-mode protocol that uploads flash loader code
    into ECU SRAM. This is dictated by the microcontroller: the 8F/8G/MM9 + 6F3/6SF/
    8DF ECUs are Freescale MPC5565 (Power Architecture e200z6, VLE), SRAM @0x40000000,
    and share the 0xABBADEAD loader-upload engine. The loader blobs (PPC VLE code) and
    SRAM addresses are per-ECU parameters a driver supplies; the engine is common.

Recovered from the MPPS driver DLLs (F0xx, O006) and the 8F3 firmware. key_lvl62, key_lvl09
and key_603 are Ghidra-verified against their driver CalcKey routines (see the ALGORITHM <->
DRIVER map below); key_lvl62 is also verified against captured seed/key pairs. The remaining
8F3 variants are firmware reconstructions - confirm with a real 27 01 -> 27 02 pair first.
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
# ALGORITHM <-> DRIVER map  (Ghidra-verified SecurityAccess seed->key routines)
# =====================================================================
# Every donor DLL below reads a 4-BYTE seed and returns a 4-byte key:
#   key_lvl62   6 rounds    F018 Uds_SecurityAccess_CalcKey @0x4033c0, F011   (8F3 Fiat, UDS 27 62/63)
#   key_lvl09   //0xA1      F010 Kwp_..._CalcKey @0x403d6c, F012 @0x403cb4     (8F Fiat,  KWP 27 01/02)
#                           (p2=2 key low-16 bits are always 0x6927)
#   key_603     16 rounds   O006 Uds_SecurityAccess_CalcKey_603 @0x403e28      (603 Suzuki/GM, 27 01/02)
#   boot_calc_key 8 rounds  8F3 boot engine Boot_Unlock_CalcKey @0x403e6c      (raw 12/13 boot unlock)
# key_lvl01_alt / key_lvl05 / key_lvl09(p2=1) are 8F3 firmware reconstructions not yet pinned to a
# specific driver DLL.
#   key_8DS.P329_2byte  3 rounds  8DS.P329 fw Kwp_SecurityAccess_CalcKey_8DS.P329_2byte @0x4788 (== 8F3 fw @0x47B4)
#                            SUZUKI 8DS.P329 (33920-60P01), KWP 27 01/02, 2-BYTE seed/key. SOLVED.
# The 8DS.P329 returns a 2-BYTE seed (0x5142) that matches NO 4-byte donor DLL - because its key is NOT a
# donor algorithm at all: it is the 8-series FIRMWARE's own 2-byte transform, present in both the 8DS.P329
# and 8F3 images and used when (*(u8)(_DAT_40000cb4+0x9d) & 0xf) == 3 (the 8DS.P329's runtime config).
# That is why the whole donor survey came up empty - the right source was the ECU firmware, which we
# now have. VERIFIED seed 0x5142 -> key 0x7492 (the on-car 67 01 51 42). (For the record, the donor
# hunt: O006 602/3 CAN = the only 27 donor, 4-byte key_603; O002/O007 K-Line = no SecurityAccess.)
#
# =====================================================================
# SECURITY - 8F3 family (Fiat / Alfa / Lancia)
# =====================================================================
# UDS SecurityAccess seed->key. Recovered from the 8F3 firmware (service 0x27
# handler @0x11038). Seed is big-endian; key = <level fn>(seed). Flash write needs a
# level that sets +0xEA (0x01/0x02 or 0x09/0x0A); 0x62 is read/diag only.

def key_lvl62(seed):
    """Level 0x62/0x63 (and 0x01/0x02 default session), firmware @0x45F0. 6 rounds.
    DRIVERS: F018 Uds_SecurityAccess_CalcKey @0x4033c0 (seed read @0x4032b8, 4-byte), F011.
    VERIFIED both against captured seed/key pairs (see __main__) and the F018 decompile."""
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


# Origin: this Lehmer construction is the 8DS.P329 firmware's 4-byte SecurityAccess key for seed_len=4 modes
# (any mode != 3), = Kwp_SA_CalcKey_4byte_Lehmer @0x4548 in S13_9DE0.ori with consts 0x1759/0x1215. It is
# the key kwp_sid_27 uses for a MODE-0 unlock in normal comms (+0xB7 == 1), i.e. the coding-mode re-code
# path (_can_enable_kline_mode0 calls it with seed_len=4). session_nibble=5 swaps to the 0x1454/0x212 pair.
def key_lvl01_alt(seed, session_nibble=1):
    c_a, c_b = (0x1454, 0x212) if session_nibble == 5 else (0x1759, 0x1215)
    hi, lo = _s16(seed >> 16), _s16(seed & 0xffff)
    a2 = _lehmer_aa(c_a); a3 = _lehmer_ab(hi)
    a4 = _lehmer_aa(hi);  a2 = _lehmer_ab(_s16(a3 + a2))
    a5 = _lehmer_aa(c_b); a3 = _lehmer_ab(lo)
    a6 = _lehmer_aa(lo);  a5 = _lehmer_ab(_s16(a3 + a5))
    return ((((a2 + a4) & 0xffff) << 16) | ((a5 + a6) & 0xffff)) & M


# ---- Level 0x09 (p2=1) / level 0x01 programming-variant (p2=2)  (@0x489C) ----
# key_lvl09(seed, p2=2) is bit-exact to the Fiat KWP CalcKey shared by F010 (@0x403d6c,
# disassembly-verified) and F012 (@0x403cb4) - identical twins, both 4-byte seed. This is
# the Suzuki 8DS.P329's twin-by-hardware but WRONG-by-OEM key; the 8DS.P329 uses key_603, so its driver
# imports that, not this. (The low 16 bits of a p2=2 key are always 0x6927.)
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


# ---- Suzuki 8DS.P329 2-byte SecurityAccess key (the 8DS.P329 answer) ----
# Lifted from the 8DS.P329 firmware S13_9DE0.ori: Kwp_SecurityAccess_CalcKey_8DS.P329_2byte @0x4788, the
# routine kwp_sid_27 (@0x10BC8) calls on requestSeed to fill the expected key. It is the SAME
# function as the 8F3 firmware @0x47B4 (identical 6-byte table + 3 rounds) - the 8DS.P329 is just the
# 8F3 codebase configured for a 2-BYTE seed, selected at runtime by the mode-3 nibble. So on the
# 8DS.P329, THIS - not key_603 - is the live SecurityAccess L1 transform. 16-bit seed -> 16-bit key.
# VERIFIED: seed 0x5142 -> key 0x7492 (matches the on-car 67 01 51 42 exchange).
def key_8ds_2byte(seed):
    """Suzuki 8DS.P329 2-byte SecurityAccess seed->key (firmware @0x4788; 8F3 twin @0x47B4). Three
    rounds over the 6-byte const table @0x19910. `seed` is the 16-bit value from 67 01 <hi><lo>;
    returns the 16-bit key to send as 27 02 <hi><lo>. Verified 0x5142 -> 0x7492."""
    TAB = (0xC1, 0x70, 0x07, 0x21, 0x02, 0x02)   # DAT_00019910 (identical in the 8DS.P329 and 8F3)
    p = seed & 0xFFFF                            # mode-3 seed width is 2 bytes
    u4 = p >> 8                                  # (int)seed >> 8 == high byte (seed is 16-bit)
    u3 = 0
    for i in range(3):                           # do { ... } while (uVar2 < 3)
        u3 = (p ^ TAB[2 * i] ^ 0xFF) & M
        u3 = ((u3 * 2 + ((u3 >> 7) & 1)) ^ u4) & M
        u4 = (u3 ^ TAB[2 * i + 1] ^ 0xFF) & M
        u4 = ((u4 * 0x10 + ((u4 >> 4) & 0xF)) ^ p) & M
        p = u3
    return (((u4 & 0xFF) << 8) | (u3 & 0xFF)) & 0xFFFF


# 8DS download data scramble (the 0x34/0x36 flash-download path, fmt 0x0F). The ECU DESCRAMBLES each
# 8-byte block before programming (FUN_00004344 @0x4344, ECB, constant key DAT_00013cb0) - so plaintext
# sent to it lands as garbage. dl_scramble_8ds() is the verified INVERSE: send dl_scramble_8ds(image)
# and the ECU descrambles it back to `image` in flash. Verified descramble(scramble(x))==x for all x,
# and that descramble(org.Bin)==the garbage a raw (plaintext) write produced.
DL_KEY_8DS = bytes.fromhex("da677839f65b1594")   # firmware DAT_00013cb0 (the per-block descramble key)


def _dl_ror(v, r):
    r &= 7
    return (((v >> r) | (v << (8 - r))) & 0xFF) if r else (v & 0xFF)


def _dl_rol(v, r):
    r &= 7
    return (((v << r) | (v >> (8 - r))) & 0xFF) if r else (v & 0xFF)


def dl_scramble_8ds(data, key=DL_KEY_8DS):
    """Pre-scramble flash-download data for the 8DS so the ECU's per-8-byte-block descramble
    (FUN_00004344) restores the original bytes in flash. Inverse of: for each key byte i, with
    pos=key[i]&7, r=(key[i]>>3)&7: out[pos] = ROT(INV(in[pos])) + key[i], where INV is bitwise-not
    iff key[i]&0x40 and ROT is ROR by r iff key[i]&0x80==0 else ROL by r. `data` must be 8-byte
    aligned (the download regions 0x1C0000.. and 0x020000.. both are). Returns the scrambled bytes."""
    if len(data) % 8:
        raise ValueError("8DS download data must be a multiple of 8 bytes")
    out = bytearray(len(data))
    for base in range(0, len(data), 8):
        blk = data[base:base + 8]
        for i in range(8):
            b2 = key[i]
            pos = b2 & 7
            r = (b2 >> 3) & 7
            t = (blk[pos] - b2) & 0xFF                                  # undo + key byte
            t = _dl_ror(t, 8 - r) if (b2 & 0x80) == 0 else _dl_rol(t, 8 - r)   # undo rotate
            t = (~t) & 0xFF if (b2 & 0x40) else t                       # undo invert
            out[base + pos] = t
    return bytes(out)


# =====================================================================
# SECURITY - 603 family (GM / Opel / Suzuki 1.3 CDTI)
# =====================================================================
# From the MPPS tester DLL O006.dll (TESTER side). This platform uses ONE level for
# both diagnostics and flash unlock (no separate raw 12/13 boot-unlock), and uploads
# its loader via UDS 0x36 - a different programming path from the 8F3 boot engine
# below. key_603 is a byte-for-byte reimplementation of O006 Uds_SecurityAccess_CalcKey_603
# (@0x403e28), decompile-checked 2026-11-15. O006's Uds_SecurityAccess_27 (@0x403d30) reads
# a 4-BYTE seed (response bytes 2..5, big-endian) and sends a 4-byte key.
# NOTE for the Suzuki 8DS.P329 (8-series): despite sharing this OEM platform, the 8DS.P329 does NOT use
# key_603. On the car 27 01 returns a 2-BYTE seed (67 01 51 42); its key is the 8-series firmware's
# own 2-byte transform key_8DS.P329_2byte (above, verified from the 8DS.P329 image), NOT this 4-byte 603 key.
# key_603 stays correct for the 4-byte O006 602/3 CAN ECUs. Still no captured 603 seed/key pair.
BIT31_XOR = 0x00000000          # DAT_004144a4 (reads 0 statically; verify on HW)
NOBIT_XOR = 0xF217984E


def key_603(seed):
    """603/Suzuki SecurityAccess seed->key (O006 CalcKey_603 @0x403e28): 16 rounds of
    rotate + per-byte nibble-swap + byte-reverse + a 16x16 multiply XORed with (iv+t).
    `seed` is the big-endian u32 from the 27 01 response (zero-extend a short seed)."""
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


def coding_mode_key(seed):
    """8DS.P329 CODING-MODE (mode 0) entry key - the 4-byte seed->key for the boot-time CAN challenge-
    response that drops the ECU into coding mode (CodingMode_CalcKey @0x4808 in S13_9DE0.ori). The
    ECU boots listening for `8F 54 62 98 AC DF E2 00`, replies `F8 EF D5 12 <seed>`, and expects
    `8E 65 73 BB <key>` where key = coding_mode_key(seed); matching it sets the mode nibble to 0,
    which unlocks service 0x2E DID 0x3F00 to rewrite calib+0x9D/0x9E (e.g. the K-line-enable bit).
    Distinct from boot_calc_key (the raw boot-loader unlock) - different constants, 5 rounds."""
    k = seed & M
    for _ in range(5):
        u = ((k + 0xA74D2C29) & M) ^ 0x43370346
        k = (u << 1) & M
        if u & 0x80000000:
            k = (((u & 0x7FFFFFFF) | 0x80000000) ^ 0x0985C345) & M
        k = (k ^ 0xB2C3D4E5) & M
    return k


def key_mode0_6round(seed):
    """8DS.P329 MODE-0 SecurityAccess key for the +0xB7 != 1 comms state (Kwp_SA_CalcKey_Mode0_6round @0x45C4 in
    the 8DS.P329 firmware S13_9DE0.ori; kwp_sid_27 @0x10BC8 selects it on the LAB_00011110 path when the mode
    nibble (*(calib+0x9D) & 0xf) == 0). 4-byte seed/key, 6 rounds. CAVEAT: in NORMAL comms (+0xB7 == 1) a
    mode-0 unlock instead uses the Lehmer key_lvl01_alt (= Kwp_SA_CalcKey_4byte_Lehmer @0x4548) - that is the
    path the coding-mode re-code hits, so _can_enable_kline_mode0 uses key_lvl01_alt, not this. This 6-round
    variant is the mode-0 key for the other state; reconstructed from the firmware, confirm vs a real pair."""
    k = seed & M
    for _ in range(6):
        u = ((k + 0x281D4AA3) & M) ^ 0x10478565
        v = rotl(u, 2)                 # firmware: u<<2 | (k+0x281D4AA3)>>30; C2 top 2 bits are 0 => rotl(u,2)
        if u & 0x40000000:
            v = rotr(v ^ 0x5AA11AA1, 4)
        k = (v + 0x0512DC1A) & M
    return k


def _l5_permute8(x):
    """8DS.P329 SecurityAccess LEVEL-5 byte permutation (sa_l5_permute8 @0x4654). Fixed
    bit shuffle of one seed byte: out bit b <- in bit [5,2,4,7,1,6,0,3][b]."""
    x &= 0xFF
    return ((x >> 5 & 1) | ((x & 1) << 6) | ((x & 2) << 3) | (x >> 1 & 2)
            | ((x & 8) << 4) | (x >> 2 & 4) | (x >> 1 & 0x20) | (x >> 4 & 8))


def _l5_crc16(data):
    """8DS.P329 SecurityAccess LEVEL-5 16-bit checksum (sa_l5_crc16 @0x469C). LFSR-style,
    init 0xA5A5, poly 0x1929, processed LSB-first per byte: each bit, shift the register
    right one and XOR the poly UNLESS the shifted-out register bit equals the data bit."""
    crc = 0xA5A5
    for byte in data:
        d = byte
        for _ in range(8):
            match = (crc & 1) == (d & 1)
            crc >>= 1
            if not match:
                crc ^= 0x1929
            d >>= 1
    return crc & 0xFFFF


def key_mode5(seed):
    """8DS.P329 SecurityAccess LEVEL-5 ("mode 5") key - Kwp_SA_CalcKey_Level5 @0x4718 in
    S13_9DE0.ori (kwp_sid_27 sub-function 0x05 requestSeed / 0x06 sendKey, gated by the
    session flag param+0xB4). The level-5 seed is timer-random (FUN_000046F0), so read it
    from the ECU's `67 05 <seed:4>` reply and answer `27 06 <key:4>`.

    key.hi16 = crc16([0xC2, ((s2*0x101)^0xFFFF)>>2 & 0xFF, s0^0xDC])
    key.lo16 = crc16([0x92, permute8(s1),             s3^0x7A])
    with s0..s3 = the seed's 4 bytes, big-endian (s0 = MSB). Byte order is the firmware's
    internal order; confirm against one real 67 05/27 06 pair if a byte-swap is seen.
    DISTINCT from the mode-0 keys (2byte / Lehmer / 6round / coding)."""
    b = (seed & 0xFFFFFFFF).to_bytes(4, "big")
    s0, s1, s2, s3 = b[0], b[1], b[2], b[3]
    hi = _l5_crc16((0xC2, (((s2 << 8 | s2) ^ 0xFFFF) >> 2) & 0xFF, s0 ^ 0xDC))
    lo = _l5_crc16((0x92, _l5_permute8(s1), s3 ^ 0x7A))
    return (hi << 16) | (lo & 0xFFFF)


if __name__ == "__main__":
    print("8F3 level 0x62/0x63 - VERIFIED:")
    for s, k in [(0x449467D6, 0x2F03778A), (0x78E2C6D4, 0x8FFCE3CC)]:
        g = key_lvl62(s)
        print(f"  seed {s:08X} -> key {g:08X}  want {k:08X}  {'OK' if g == k else 'FAIL'}")
    print("\nSuzuki 8DS.P329 2-byte SecurityAccess - VERIFIED (from 8DS.P329 firmware @0x4788):")
    g = key_8ds_2byte(0x5142)
    print(f"  seed 5142 -> key {g:04X}  want 7492  {'OK' if g == 0x7492 else 'FAIL'}"
          f"   (on-car 67 01 51 42 -> send 27 02 {g >> 8:02X} {g & 0xff:02X})")
    demo = 0x12345678
    print(f"\nboot_calc_key({demo:08X}) = {boot_calc_key(demo):08X}")
    print(f"key_603({demo:08X})       = {key_603(demo):08X}")
    print("\n8DS.P329 coding-mode entry + mode-0 SecurityAccess (firmware reconstructions):")
    print(f"  coding_mode_key({demo:08X})  = {coding_mode_key(demo):08X}   (CodingMode_CalcKey @0x4808)")
    print(f"  key_lvl01_alt({demo:08X})    = {key_lvl01_alt(demo):08X}   (mode-0 SA, normal comms @0x4548)")
    print(f"  key_mode0_6round({demo:08X}) = {key_mode0_6round(demo):08X}   (mode-0 SA, +0xB7!=1 @0x45C4)")
