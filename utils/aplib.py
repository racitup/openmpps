"""aPLib / aPsafe decompressor (pure Python)."""
import struct, zlib


def depack(src, start=0):
    s = src; ip = start; dst = bytearray()
    tag = 0; bits = 0

    def getbit():
        nonlocal tag, bits, ip
        if bits == 0:
            tag = s[ip]; ip += 1; bits = 8
        bits -= 1
        b = (tag >> 7) & 1
        tag = (tag << 1) & 0xFF
        return b

    def gamma():
        r = 1
        while True:
            r = (r << 1) + getbit()
            if not getbit():
                return r

    def copy(off, n):
        for _ in range(n):
            dst.append(dst[-off])

    dst.append(s[ip]); ip += 1
    lwm = 0; r0 = 0
    while True:
        if not getbit():                       # 0: literal
            dst.append(s[ip]); ip += 1; lwm = 0
        elif not getbit():                     # 10: gamma-coded match
            off = gamma()
            if lwm == 0 and off == 2:
                copy(r0, gamma())
            else:
                off -= 3 if lwm == 0 else 2
                off = (off << 8) + s[ip]; ip += 1
                n = gamma()
                if off >= 32000: n += 1
                if off >= 1280: n += 1
                if off < 128: n += 2
                copy(off, n); r0 = off
            lwm = 1
        elif not getbit():                     # 110: short match / end
            off = s[ip]; ip += 1
            n = 2 + (off & 1); off >>= 1
            if off == 0:
                break
            copy(off, n); r0 = off; lwm = 1
        else:                                  # 111: single byte, 4-bit offset
            off = 0
            for _ in range(4):
                off = (off << 1) + getbit()
            dst.append(dst[-off] if off else 0); lwm = 0
    return bytes(dst)


def unsafe(blob):
    """Unpack an aPsafe blob ('AP32' header). Returns (data, info)."""
    tag, hsz, psz, pcrc, osz, ocrc = struct.unpack_from('<4sIIIII', blob)
    if tag != b'AP32':
        raise ValueError('not an aPsafe blob (bad tag %r)' % tag)
    packed = blob[hsz:hsz + psz]
    out = depack(packed)
    info = dict(packed_size=psz, orig_size=osz,
                packed_crc_ok=(zlib.crc32(packed) & 0xFFFFFFFF) == pcrc,
                orig_crc_ok=(zlib.crc32(out) & 0xFFFFFFFF) == ocrc,
                size_ok=len(out) == osz)
    return out, info
