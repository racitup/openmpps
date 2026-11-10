"""
mpps_option_scan.py - work out which UI options each MPPS ECU driver actually uses,
by static analysis of the unpacked driver DLLs, and write the result to
DataBase.json for the UI (which greys out options a driver ignores).

    py -3-32 openmpps/utils/mpps_option_scan.py <ecu-dll-dir> -o <DataBase.json>

Run by Setup.bat after it unpacks the drivers and DataBase.ini.

Why static: at runtime we can only see which host callbacks a driver resolves or
calls, not whether it uses the value it gets back. F011, for example, calls
GetSpeed and AskReadLen at the start of WriteEcu, stores both results in globals
(0x413f1c, 0x413f20) and never reads them again.

Method - plain byte patterns over the code section (the drivers are Borland C++,
whose code for these is stereotyped), so no disassembler dependency:
  1. Resolve: the driver calls GetProcAddress(hHost, "GetSpeed") and stores the
     result: a push / mov of the name's address, then within a few instructions
     `mov [slot], eax` (A3 slot). That gives the callback's pointer slot.
  2. Calls: `call dword ptr [slot]` (FF 15 slot).
  3. Result: if the instruction straight after a call is `mov [G], eax|ax|al`
     (A3 / 66 A3 / A2 G) and G's address appears nowhere else in the code, the
     value is stored and never read. Anything else counts as used.

Per option callback the status is:
  unused   - never resolved, or resolved but never called
  ignored  - every call stores the result in a global nothing reads
  used     - anything else (the safe default: the option stays enabled)
"""
import argparse
import glob
import json
import os
import struct
import sys
import time

# Host callbacks behind each UI option. Security also reaches a driver through
# GetBox, whose return value is the security flag (Mpps.exe GetBox).
OPTION_CALLBACKS = {
    "speed": ("GetSpeed",),
    "data": ("AskReadLen",),
    "comms": ("GetComms",),
    "security": ("GetSecurity", "GetBox"),
}
RESOLVE_WINDOW = 24     # bytes from the name reference to `mov [slot], eax`


class PeImage:
    """Just enough PE parsing: image base, and the executable sections mapped at
    their virtual addresses."""

    def __init__(self, path: str) -> None:
        data = open(path, "rb").read()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("not a PE file")
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        self.base = struct.unpack_from("<I", data, opt + 28)[0]
        size = struct.unpack_from("<I", data, opt + 56)[0]
        self.image = bytearray(size)
        self.code: list[tuple[int, int]] = []          # (rva, size) of code sections
        for i in range(nsec):
            sh = opt + opt_size + 40 * i
            vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", data, sh + 8)
            flags = struct.unpack_from("<I", data, sh + 36)[0]
            n = min(rawsize, vsize or rawsize)
            self.image[rva:rva + n] = data[rawptr:rawptr + n]
            if flags & 0x20000000:                     # IMAGE_SCN_MEM_EXECUTE
                self.code.append((rva, max(vsize, rawsize)))

    def code_bytes(self):
        for rva, size in self.code:
            yield rva, bytes(self.image[rva:rva + size])


def _find_all(buf: bytes, pat: bytes):
    i = buf.find(pat)
    while i != -1:
        yield i
        i = buf.find(pat, i + 1)


def _slots(img: PeImage, name: str):
    """Pointer slots the driver stores this callback's address in, as
    {slot: rva of the store's address field}; None if the name isn't in the
    driver at all."""
    off = img.image.find(b"\0" + name.encode() + b"\0")
    if off == -1:
        return None
    name_va = struct.pack("<I", img.base + off + 1)
    slots: dict[int, set[int]] = {}
    for rva, code in img.code_bytes():
        for i in _find_all(code, name_va):
            window = code[i + 4:i + 4 + RESOLVE_WINDOW]
            j = window.find(b"\xa3")                   # mov [imm32], eax
            if j != -1 and j + 5 <= len(window):
                slot = struct.unpack_from("<I", window, j + 1)[0]
                slots.setdefault(slot, set()).add(rva + i + 4 + j + 1)
    return slots


def _global_read_elsewhere(img: PeImage, g: int, store_sites: set[int]) -> bool:
    """True if G's address appears in the code anywhere except the stores we
    found (i.e. something may read it)."""
    pat = struct.pack("<I", g)
    for rva, code in img.code_bytes():
        for i in _find_all(code, pat):
            if (rva + i) not in store_sites:
                return True
    return False


def _null_checks(img: PeImage, slot: int) -> set[int]:
    """Slot loads that only test the pointer, as ResolveHostCallbacks does for
    every callback ('all resolved?'): mov reg, [slot] then test reg, reg
    (A1 slot / 8B xx slot, followed by 85). Returns their address-field rvas."""
    pat, found = struct.pack("<I", slot), set()
    for rva, code in img.code_bytes():
        for i in _find_all(code, pat):
            load = (i >= 1 and code[i - 1] == 0xA1) or \
                   (i >= 2 and code[i - 2] == 0x8B and code[i - 1] in
                    (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D))
            if load and code[i + 4:i + 5] == b"\x85":
                found.add(rva + i)
    return found


def callback_status(img: PeImage, name: str) -> str:
    """'unused' is only returned when it is certain (name absent, or its slot
    never touched); anything the patterns don't fully explain is 'used', so a
    driver with an unusual code shape keeps its options enabled."""
    slots = _slots(img, name)
    if slots is None:
        return "unused"                                # the driver never names it
    if not slots:
        return "used"                                  # resolved some other way: assume used
    calls = []                                         # (rva, code, index after the call)
    known = set()                                      # rva of every slot reference we explain
    for slot, store_fields in slots.items():
        known |= store_fields
        for rva, code in img.code_bytes():
            for i in _find_all(code, b"\xff\x15" + struct.pack("<I", slot)):
                calls.append((rva, code, i + 6))
                known.add(rva + i + 2)
    for slot in slots:                                 # e.g. mov reg, [slot] / call reg
        known |= _null_checks(img, slot)
        if _global_read_elsewhere(img, slot, known):
            return "used"
    if not calls:
        return "unused"
    stores: dict[int, set[int]] = {}                   # global -> rva of its address field
    for rva, code, k in calls:
        nxt = code[k:k + 7]
        if nxt[:1] in (b"\xa3", b"\xa2"):              # mov [G], eax / al
            g, field = struct.unpack_from("<I", nxt, 1)[0], rva + k + 1
        elif nxt[:2] == b"\x66\xa3":                   # mov [G], ax
            g, field = struct.unpack_from("<I", nxt, 2)[0], rva + k + 2
        else:
            return "used"                              # the result goes somewhere else
        stores.setdefault(g, set()).add(field)
    for g, fields in stores.items():
        if _global_read_elsewhere(img, g, fields):
            return "used"
    return "ignored"


def scan_driver(path: str) -> dict:
    img = PeImage(path)
    options = {}
    for option, callbacks in OPTION_CALLBACKS.items():
        statuses = [callback_status(img, cb) for cb in callbacks]
        # an option is used if any of its callbacks is used
        options[option] = ("used" if "used" in statuses else
                           "ignored" if "ignored" in statuses else "unused")
    return options


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("ecu_dir", help="folder of unpacked ECU driver DLLs (ecu\\dll)")
    ap.add_argument("-o", "--output", required=True, help="DataBase.json to write")
    args = ap.parse_args()

    drivers, failed = {}, []
    for path in sorted(glob.glob(os.path.join(args.ecu_dir, "*.dll"))):
        stem = os.path.splitext(os.path.basename(path))[0]
        try:
            drivers[stem] = {"options": scan_driver(path)}
        except (OSError, ValueError, struct.error) as e:
            failed.append(f"{stem}: {e}")
    out = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "about": "Per ECU driver: whether each UI option's host callback is used "
                 "(used / ignored = value never read / unused = never called). "
                 "Written by utils/mpps_option_scan.py.",
        "drivers": drivers,
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    counts = {s: sum(1 for d in drivers.values() for v in d["options"].values() if v == s)
              for s in ("used", "ignored", "unused")}
    print(f"Scanned {len(drivers)} drivers -> {args.output}  "
          f"(option uses: {counts['used']} used, {counts['ignored']} ignored, "
          f"{counts['unused']} unused)")
    for msg in failed:
        print("  skipped", msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
