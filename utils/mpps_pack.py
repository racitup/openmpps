"""
mpps_pack.py - pack a plaintext DLL into an MPPS V18 .Drv (the inverse of mpps_unpack).

    .Drv = RC4( aPsafe(dll) )      (RC4 with the recovered .Drv key, see mpps_unpack.KEYS)

Mpps.exe decrypts a .Drv, aPsafe-unpacks it and manually maps the DLL (Mapper_MapImage),
resolving the AM_* exports by name - so a DLL packed here (e.g. a cable shim) is loaded by
genuine MPPS exactly like its own driver. Every pack is verified by decrypting it back the
way MPPS does.

Library use:
    from mpps_pack import pack_drv, pe_info
    drv = pack_drv(open("Ap02_shim.dll", "rb").read())

Command line:
    py -3 mpps_pack.py <in.dll> -o <out.Drv>
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aplib
import aplib_pack
from mpps_unpack import KEYS, rc4_keystream


def _xor_drv(data: bytes) -> bytes:
    ks = rc4_keystream(KEYS['drv'], len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


def pack_drv(dll: bytes, verify: bool = True) -> bytes:
    """Return the .Drv bytes for a plaintext DLL. With verify (the default) the result
    is decrypted and unpacked again and must reproduce the DLL with valid CRCs."""
    drv = _xor_drv(aplib_pack.pack_ap32(dll))
    if verify:
        back, info = aplib.unsafe(_xor_drv(drv))
        if back != dll or not (info['packed_crc_ok'] and info['orig_crc_ok'] and info['size_ok']):
            raise ValueError(f"packed .Drv does not decode back to the DLL: {info}")
    return drv


def pe_info(data: bytes) -> dict:
    """Basic facts about a PE image: 32-bit?, base relocations?, export names and
    imported DLL names - what a shim build must check before packing."""
    e = struct.unpack_from("<I", data, 0x3c)[0]
    opt = e + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dd = opt + (96 if magic == 0x10b else 112)
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    secoff = opt + struct.unpack_from("<H", data, e + 20)[0]
    secs = [struct.unpack_from("<IIII", data, secoff + i * 40 + 8) for i in range(nsec)]

    def r2f(rva):
        for vsz, va, rsz, raw in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + rva - va
        return None

    def cstr(rva):
        o = r2f(rva)
        return data[o:data.index(b"\0", o)].decode("latin1")

    exports = []
    exp_rva = struct.unpack_from("<I", data, dd)[0]
    if exp_rva:
        eo = r2f(exp_rva)
        count, names = struct.unpack_from("<I", data, eo + 24)[0], struct.unpack_from("<I", data, eo + 32)[0]
        exports = [cstr(struct.unpack_from("<I", data, r2f(names) + i * 4)[0]) for i in range(count)]

    imports = []
    imp_rva = struct.unpack_from("<I", data, dd + 8)[0]
    if imp_rva:
        io = r2f(imp_rva)
        while struct.unpack_from("<I", data, io + 12)[0]:
            imports.append(cstr(struct.unpack_from("<I", data, io + 12)[0]))
            io += 20

    return {
        "pe32": magic == 0x10b,
        "relocations": struct.unpack_from("<I", data, dd + 5 * 8 + 4)[0] > 0,
        "exports": exports,
        "imports": imports,
    }


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Pack a plaintext DLL into an MPPS .Drv")
    ap.add_argument("dll")
    ap.add_argument("-o", "--out", required=True, help="output .Drv path")
    args = ap.parse_args()
    dll = open(args.dll, "rb").read()
    drv = pack_drv(dll)
    with open(args.out, "wb") as f:
        f.write(drv)
    print(f"{args.dll}: {len(dll)} bytes -> {args.out}: {len(drv)} bytes (verified)")
