"""
mpps_checksum.py - find which MPPS Check*.dll owns a firmware file, the way MPPS
itself does it: by PROBING, not by any DataBase.Ini mapping.

Reverse-engineered from Mpps.exe:ChecksumModule_FindAndRun (0x42cb20) and the
Check module template (e.g. Check061.dll). MPPS has no ECU->checksum table; the
"Checksum" button loads each Check\\Check*.dll in turn and asks the module whether
it recognises the firmware. We replicate that exactly:

  1. Load the firmware file into a buffer sized to the file (MPPS: operator new(size)).
  2. For each Check*.dll (enumerated in name order, as FindFirstFile/FindNextFile):
        GetPerMission()                     # ordinal 1 - arms the module
        rc = Checksum(buffer, size, p3, p4) # ordinal 2
     The module self-identifies by searching the firmware for its own signature
     bytes; rc == 0 means it owns the file (MPPS's exact match test:
        CALL Checksum ; TEST EAX,EAX ; JNZ <next>  -> fall through = matched).
     The first module returning 0 wins; MPPS then calls DriveDisc() to finalise.

ABI notes (from Ghidra, since the decompiler hides call-site args):
  * The probe pushes only (buffer, size), but Checksum is __stdcall `ret 0x10`
    (4 args): buffer, size, p3, p4. MPPS gets away with 2 pushes because every
    Check function uses an EBP frame and restores ESP in its epilogue (the same
    stdcall arg masking noted in mpps_loader.HostCallbacks). We instead pass all
    four explicitly so the ctypes stack stays balanced:
       - p3 must be NON-zero, else Checksum short-circuits to `return 0`
         (0x401322: `if (param3 == 0) return 0`) and would false-match everything.
       - p4 is an output struct the worker writes (block table at +0x640, flags at
         +0x4b0, addresses at +0x190/+0x320); it must point at writable memory
         (~0x2000 bytes) or the module faults. MPPS relies on stack garbage here;
         we give it a real zeroed buffer.
  * GetFile (ordinal 3) is NOT called during the probe - MPPS doesn't either - so
    the module's internal mode (DAT_...010c) stays at its default. We match that.

Firmware must be a full ECU dump (the modules read fixed high offsets, e.g.
0x98000+); the buffer is padded with zeroes so a short/odd file can't fault the
reader, it just won't match.

    from mpps_checksum import find_matching_checksum_dll
    name = find_matching_checksum_dll(r"C:\\dumps\\read.bin")   # -> 'Check061.dll' or None

32-bit Python on Windows only (x86 DLLs); run under an Mpps.exe host (the DLL
name gate) - find_matching_checksum_dll calls ensure_mpps_host() for you.
"""
import ctypes
import glob
import os
import sys

try:
    from .mpps_loader import ensure_mpps_host, LoadedDll
except ImportError:          # run as a script: make the openmpps package importable
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    from openmpps.utils.mpps_loader import ensure_mpps_host, LoadedDll

PTR = ctypes.c_void_p
DWORD = ctypes.c_uint32

# Directory holding the (UPX-unpacked) Check*.dll modules, as unpacked by
# Setup.bat into <repo>/checksum/dll. Override per call.
DEFAULT_CHECK_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "checksum", "dll")

# Padding so the module's fixed high-offset reads (and its 0xcc33 marker write)
# never fall outside our allocation for a short or wrong-sized file.
_PAD = 0x8000
_MIN_BUF = 0xC2000           # largest fixed offset a module touches (+ slack)
_OUT_LEN = 0x2000            # Checksum output struct (writes up to ~+0x650)

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.FreeLibrary.argtypes = [ctypes.c_void_p]
_k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                                ctypes.POINTER(ctypes.c_uint32)]


def _silence_dialogs() -> None:
    """Patch user32 MessageBoxA/W to return IDOK (1) without showing anything.
    A Check module pops a modal "checksum didn't match" box when it recognises a
    firmware whose checksums are wrong - fatal for a headless probe. Overwriting
    the API entry with `mov eax,1; ret 0x10` makes every such call a silent IDOK.
    Process-wide and idempotent (re-patching is harmless)."""
    user32 = ctypes.WinDLL("user32")
    stub = bytes([0xB8, 0x01, 0x00, 0x00, 0x00,   # mov eax, 1  (IDOK)
                  0xC2, 0x10, 0x00])              # ret 0x10    (stdcall, 4 args)
    for name in ("MessageBoxA", "MessageBoxW"):
        addr = ctypes.cast(getattr(user32, name), ctypes.c_void_p).value
        old = ctypes.c_uint32()
        _k32.VirtualProtect(addr, len(stub), 0x40, ctypes.byref(old))
        ctypes.memmove(addr, stub, len(stub))
        _k32.VirtualProtect(addr, len(stub), old.value, ctypes.byref(old))


def _probe(dll: LoadedDll, firmware: bytes, out: ctypes.Array) -> int:
    """Run MPPS's probe on one loaded module. Returns Checksum()'s value
    (0 == this module owns the firmware), or a non-zero sentinel if the module
    can't be probed (missing exports)."""
    if "GetPerMission" not in dll.exports or "Checksum" not in dll.exports:
        return -1
    get_permission = dll.proc("GetPerMission", ctypes.c_int)
    # __stdcall(buffer, size, p3, p4) -> int   (ret 0x10 = 4 args)
    checksum = dll.proc("Checksum", ctypes.c_int, PTR, DWORD, DWORD, PTR)

    # fresh firmware bytes each time: Checksum rewrites corrected blocks in place
    buf = ctypes.create_string_buffer(max(len(firmware), _MIN_BUF) + _PAD)
    ctypes.memmove(buf, firmware, len(firmware))
    ctypes.memset(out, 0, _OUT_LEN)

    get_permission()
    return checksum(ctypes.addressof(buf), len(firmware), 1, ctypes.addressof(out))


def find_matching_checksum_dll(path: str, check_dir: str = DEFAULT_CHECK_DIR,
                               verbose: bool = False):
    """Return the basename of the Check*.dll that owns the firmware at `path`
    (e.g. 'Check061.dll'), or None if no module claims it - exactly MPPS's
    content-probe selection. `check_dir` holds the (unpacked) Check*.dll."""
    ensure_mpps_host()                         # DLL name gate (may re-exec once)
    _silence_dialogs()                         # modules MessageBox on probe

    with open(path, "rb") as f:
        firmware = f.read()

    out = ctypes.create_string_buffer(_OUT_LEN)
    for dll_path in sorted(glob.glob(os.path.join(check_dir, "Check*.dll"))):
        name = os.path.basename(dll_path)
        try:
            dll = LoadedDll(dll_path)
        except Exception as e:                 # noqa: BLE001 - skip unloadable
            if verbose:
                print(f"  {name}: load failed ({e!r})")
            continue
        try:
            rc = _probe(dll, firmware, out)
        except Exception as e:                 # noqa: BLE001 - skip bad probe
            if verbose:
                print(f"  {name}: probe error ({e!r})")
            _k32.FreeLibrary(dll.dll._handle)
            continue
        blocks = ctypes.c_uint32.from_buffer(out, 0x640).value   # recognition signal
        if verbose:
            print(f"  {name}: Checksum -> {rc}  (blocks={blocks})")
        if rc == 0:                            # MPPS's match test
            return name
        _k32.FreeLibrary(dll.dll._handle)      # free non-matches, like MPPS
    return None


if __name__ == "__main__":
    ensure_mpps_host()
    if len(sys.argv) < 2:
        sys.exit("usage: py -3 mpps_checksum.py <firmware-file> [check-dir]")
    cd = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_CHECK_DIR
    match = find_matching_checksum_dll(sys.argv[1], cd, verbose=True)
    print(f"\nmatch: {match}" if match else "\nno checksum module matched")
