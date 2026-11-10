"""Minimal but exact aPLib compressor - inverts aplib.depack (literals + normal
matches only; always-valid subset). Greedy hash-chain matcher."""
import struct, zlib
import aplib  # for round-trip verification


def compress(data):
    out = bytearray()
    tag_pos = -1
    tag_bits = 0

    def put_bit(b):
        nonlocal tag_pos, tag_bits
        if tag_bits == 0:
            tag_pos = len(out); out.append(0); tag_bits = 8
        if b:
            out[tag_pos] |= 1 << (tag_bits - 1)
        tag_bits -= 1

    def put_byte(b):
        out.append(b & 0xFF)

    def put_gamma(v):                     # v >= 2
        rest = bin(v)[3:]                  # drop '0b' and the leading 1
        for i, c in enumerate(rest):
            put_bit(1 if c == '1' else 0)
            put_bit(1 if i < len(rest) - 1 else 0)

    n = len(data)
    if n == 0:
        put_bit(1); put_bit(1); put_bit(0); put_byte(0)
        return bytes(out)

    out.append(data[0])                   # first literal, raw
    lwm = 0
    pos = 1
    heads = {}
    chain = [-1] * n

    def h3(i):
        return data[i] | (data[i + 1] << 8) | (data[i + 2] << 16)

    def insert(i):
        if i + 2 < n:
            k = h3(i); chain[i] = heads.get(k, -1); heads[k] = i

    insert(0)
    MAXCHAIN = 256
    while pos < n:
        best_len = 0; best_off = 0
        if pos + 2 < n:
            k = h3(pos); j = heads.get(k, -1); tries = 0
            maxl = n - pos
            while j >= 0 and tries < MAXCHAIN:
                off = pos - j
                l = 0
                while l < maxl and data[j + l] == data[pos + l]:
                    l += 1
                if l > best_len:
                    best_len = l; best_off = off
                j = chain[j]; tries += 1
        if best_len >= 4:                 # >=4 keeps stored length >= 2 for any offset
            off = best_off
            put_bit(1); put_bit(0)
            gval = (off >> 8) + (3 if lwm == 0 else 2)
            put_gamma(gval)
            put_byte(off & 0xFF)
            sn = best_len
            if off >= 32000: sn -= 1
            if off >= 1280: sn -= 1
            if off < 128: sn -= 2
            put_gamma(sn)
            lwm = 1
            end = pos + best_len
            while pos < end:
                insert(pos); pos += 1
        else:
            put_bit(0); put_byte(data[pos]); insert(pos); pos += 1; lwm = 0

    put_bit(1); put_bit(1); put_bit(0); put_byte(0)   # end marker
    return bytes(out)


def pack_ap32(data):
    packed = compress(data)
    hdr = struct.pack('<4sIIIII', b'AP32', 24, len(packed),
                      zlib.crc32(packed) & 0xFFFFFFFF, len(data),
                      zlib.crc32(data) & 0xFFFFFFFF)
    return hdr + packed


if __name__ == "__main__":
    import sys
    src = open(sys.argv[1], "rb").read()
    blob = pack_ap32(src)
    back, info = aplib.unsafe(blob)
    print("orig", len(src), "packed_blob", len(blob),
          "roundtrip_ok", back == src, "info", info)
