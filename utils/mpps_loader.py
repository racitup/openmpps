"""
mpps_loader.py - one loader for all MPPS DLLs (cable + ECU), superseding the
pe_mapper / ecu_mapper / ecu_host experiments. The cable drivers (Ap0x.dll, via
cable/mpps_cable.py) and the ECU drivers both load through LoadedDll.

How MPPS DLLs load (what we learned):
  * They only initialise if the host process EXE name starts with "Mpps" (an
    init-time GetModuleFileName(NULL) check). ensure_mpps_host() satisfies it by
    re-exec'ing under an Mpps.exe copy of the interpreter.
  * They are normal Borland PE DLLs - ctypes.WinDLL loads them (no manual PE
    mapping, no borlndmm; those were workarounds for the name gate).
  * An ECU DLL doesn't touch hardware: its LoadDrvData() export runs
    ResolveHostCallbacks(), which GetModuleHandle(NULL)+GetProcAddress's ~31
    host functions from the host EXE. We IAT-hook GetProcAddress inside the DLL
    so those names resolve to HostCallbacks' methods.

HostCallbacks routes each callback, wired in at the same time so a UI and a real
cable coexist:
  * device/transport  -> a ECU_DLL_IO (WriteData/ReadKwp/OpenCan/SendData/SetBaud/...).
                         CanECU_DLL_IO and KLineECU_DLL_IO are the bus-specific variants.
  * UI / files / timing -> the `ui` object directly (WriteLine/ShowProgress/
                         SaveReadFile/SetDelay/...). It just needs those methods
                         (HostUI in ui/host_ui.py has them); omit it and those
                         callbacks return canned no-op values for headless runs.

CAN vs K-line: both DLL families export the same driver functions (ActivateKey,
LoadDrvData, EcuData, ReadEcu, WriteEcu, FileData). They differ only in the
transport callbacks they resolve - CAN uses OpenCan (+ ini helpers); K-line uses
SendData/SetBaud and no OpenCan - hence the ECU_DLL_IO variants.

Pointers and lengths reach the callbacks as plain Python ints (ctypes converts
c_void_p/c_uint32 to int), so signatures are int-typed; 'buf' is an address you
read with ctypes.string_at. char* text args are decoded to str before dispatch.

Usage:
    ensure_mpps_host()                                     # once, before any load
    ecu = load_ecu_dll("dll/F011.dll", CanECU_DLL_IO(am), host) # am = AM_* cable
    ecu.proc("ReadEcu", ctypes.c_int)()

32-bit Python on Windows only (x86 DLLs).
"""
import ctypes
import os
import shutil
import struct
import sys
import time
from ctypes import wintypes
from typing import Any, Callable, Optional
from .tracer import Tracer, TraceLevel

DWORD = ctypes.c_uint32
PTR = ctypes.c_void_p

_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.GetProcAddress.restype = ctypes.c_void_p
_k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
                                ctypes.POINTER(wintypes.DWORD)]
_k32.FreeLibrary.argtypes = [ctypes.c_void_p]


def is_mpps_host() -> bool:
    """True if this process's EXE name starts with 'Mpps' - the MPPS DLLs'
    init-time name gate (their DllMain fails with WinError 1114 otherwise)."""
    return os.path.basename(sys.executable)[:4].lower() == "mpps"


def ensure_mpps_host() -> None:
    """Re-run under an Mpps.exe copy of this interpreter if the host EXE name
    doesn't already start with 'Mpps' (the DLL init name gate), wait for it and
    exit with its code. No-op if OK. Call it first thing in a program, before
    any state is built.

    Uses subprocess (a plain CreateProcess), NOT os.execv: the MSVC spawn behind
    execv passes the C runtime's inherited-handle table in STARTUPINFO.lpReserved2
    (64 handles). The ECU drivers' Borland runtime reads that count at load and
    fills its fixed handle table past the end, over its _mbctype table (F011
    0x4149a4..0x414a9a): characters 0x00-0x35 then count as DBCS lead bytes, so
    the drivers' sprintf skips any conversion after a space ('Odometer Km: %d'
    stays unformatted). Genuine MPPS, started by Explorer, gets no such table.
    Waiting for the child also stops the shell prompt returning early."""
    if is_mpps_host():
        return
    exe = sys.executable
    mpps = os.path.join(os.path.dirname(exe), "Mpps.exe")
    if not os.path.exists(mpps):
        shutil.copy(exe, mpps)
    import subprocess
    sys.exit(subprocess.call([mpps, *sys.argv]))


DTC_SRC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "diagnostics", "DtcCodes")


def ensure_dtc_codes() -> None:
    """Put the DTC description files where the ECU drivers look for them.

    Each driver's DllMain (F011 LoadDtcIniPath @0x405930) builds the path
    <folder of the host EXE>\\DtcCodes\\Generic.ini from GetModuleFileName(NULL)
    and later looks codes up with GetPrivateProfileString("Codes", "P0190", ...).
    Our host EXE is the Mpps.exe copy of Python, so the files must sit in the
    Python install folder; without them DTCs print with empty descriptions. Copies
    diagnostics/DtcCodes/*.ini (from Setup.bat) there when missing or out of date.
    Best effort: a failure only loses the descriptions."""
    if not os.path.isdir(DTC_SRC_DIR):
        return
    dst_dir = os.path.join(os.path.dirname(sys.executable), "DtcCodes")
    try:
        os.makedirs(dst_dir, exist_ok=True)
        for name in os.listdir(DTC_SRC_DIR):
            src, dst = os.path.join(DTC_SRC_DIR, name), os.path.join(dst_dir, name)
            if not os.path.isfile(src):
                continue
            if (not os.path.exists(dst) or os.path.getsize(dst) != os.path.getsize(src)
                    or os.path.getmtime(dst) < os.path.getmtime(src)):
                shutil.copy2(src, dst)
    except OSError:
        pass


def _u32(a: int) -> int:
    return ctypes.c_uint32.from_address(a).value


def _u16(a: int) -> int:
    return ctypes.c_uint16.from_address(a).value


class LoadedDll:
    """ctypes.WinDLL wrapper that also enumerates exports and reaches
    non-exported code/data by image VA (relocation-aware).

    Exports are also reachable WinDLL-style as attributes, e.g.
        dll.AM_GetDevice.argtypes = [...]; dll.AM_GetDevice(...)
    and every call captures the Win32 last error (ctypes.get_last_error())."""

    def __init__(self, path: str) -> None:
        if struct.calcsize("P") != 4:
            raise RuntimeError("32-bit Python required for these x86 DLLs")
        self.path: str = os.path.abspath(path)
        os.add_dll_directory(os.path.dirname(self.path))
        self.dll: ctypes.WinDLL = ctypes.WinDLL(self.path, use_last_error=True)
        self.base: Optional[int] = ctypes.cast(self.dll._handle, ctypes.c_void_p).value
        # The image base the disassembler shows (VA -> loaded address in at()).
        self.pref_base: int = _u32(self.base + _u32(self.base + 0x3c) + 24 + 28)
        self.exports: dict[str, int] = self._read_exports()

    def __getattr__(self, name: str) -> Any:
        # Only reached for names not found normally: expose the DLL's exports
        # WinDLL-style (ctypes caches each function object, so argtypes stick).
        if name in self.__dict__.get("exports", {}):
            return getattr(self.__dict__["dll"], name)
        raise AttributeError(name)

    def free(self) -> None:
        """FreeLibrary the module (its DllMain gets DLL_PROCESS_DETACH). Safe to
        call twice; .base is None afterwards."""
        if self.base is not None:
            _k32.FreeLibrary(ctypes.c_void_p(self.dll._handle))
            self.base = None

    def _read_exports(self) -> dict[str, int]:
        nt = self.base + _u32(self.base + 0x3c)
        exp_rva = _u32(nt + 24 + 96)                 # data dir [0] = export table
        if not exp_rva:
            return {}
        exp = self.base + exp_rva
        nnames = _u32(exp + 24)
        funcs = self.base + _u32(exp + 28)
        names = self.base + _u32(exp + 32)
        ords = self.base + _u32(exp + 36)
        out: dict[str, int] = {}
        for i in range(nnames):
            nm = ctypes.string_at(self.base + _u32(names + i * 4)).decode("latin1")
            out[nm] = self.base + _u32(funcs + _u16(ords + i * 2) * 4)
        return out

    def at(self, va: int) -> int:
        "Loaded address for an image VA (as the disassembler shows it), relocation-aware."
        return self.base + (va - self.pref_base)

    def proc(self, name: str, restype: Any = ctypes.c_int, *argtypes: Any) -> Callable[..., Any]:
        if name not in self.exports:
            raise KeyError(f"no export {name!r} in {os.path.basename(self.path)}")
        return ctypes.WINFUNCTYPE(restype, *argtypes, use_last_error=True)(self.exports[name])

    def internal(self, va: int, restype: Any = ctypes.c_int, argtypes: tuple = (),
                 cdecl: bool = False) -> Callable[..., Any]:
        factory = ctypes.CFUNCTYPE if cdecl else ctypes.WINFUNCTYPE
        return factory(restype, *tuple(argtypes), use_last_error=True)(self.at(va))

    def read(self, va: int, n: int) -> bytes:
        return ctypes.string_at(self.at(va), n)

    def write_u32(self, va: int, value: int) -> None:
        ctypes.c_uint32.from_address(self.at(va)).value = value & 0xFFFFFFFF


# ===========================================================================
# ECU_DLL_IO - the device/transport the ECU DLL talks to. One method per cable
# callback, named exactly as HostCallbacks calls it (PascalCase 1:1 passthrough).
# The base returns canned values so an ECU DLL runs headless; subclass and
# override the methods to drive a real MPPS cable via its AM_* exports.
# ===========================================================================
class ECU_DLL_IO:
    """Device/transport the ECU DLL talks to, with one method per cable callback
    named exactly as the HostCallbacks adapter calls it (so the adapter is a 1:1
    passthrough). Base returns canned values for headless runs; subclass and
    override to drive a real MPPS cable."""
    def WriteData(self, length: int, buf: int) -> int:             return 1
    def ReadPort(self, timeout_ms: int, err_out: int) -> int:      return 0x55
    def ReadKwp(self, buf: int, timeout_ms: int, length: int, flag: int) -> int: return 1
    def OpenCan(self, rx_id: int, tx_id: int, bitrate: int, id_mode: int,
                cfg_b22: int, mode: int, reserved: int) -> int:    return 1       # CAN only
    def SendData(self, buf: int, length: int, flag: int) -> int:   return 1       # K-line only
    def SetBaud(self, baud: int) -> int:                           return 0       # K-line only
    def WriteByte(self, b: int) -> int:                            return 1
    def SendSingle(self, b: int) -> int:                           return 1
    def SetDataBits(self, a: int, b: int, c: int) -> int:          return 1
    def GetVolts(self) -> int:                                     return 0x0c00
    def GetFwVer(self) -> int:                                     return 0x071d
    def DevActive(self) -> int:                                    return 1
    def CleanBusy(self) -> int:                                    return 1
    def SetDelay(self, ms: int) -> int:                            return 1
    def SetSerialDelay(self, value: int) -> int:                   return 1
    def GetSerialDelay(self) -> int:                               return 0
    def SetKw71(self, b: int) -> int:                              return 1
    def SetLatency(self, ms: int) -> int:                          return 1
    def GetLatency(self) -> int:                                   return 0xFF
    def CheckVolts(self) -> int:                                   return 1
    def GetUserData(self) -> int:                                  return 0


def _stdcall(*argtypes: Any, fmt: Optional[Callable[..., str]] = None) -> Callable[[Callable], Callable]:
    """Mark a method as a host callback: attach an explicit stdcall WINFUNCTYPE
    (uint return) and, when a tracer is wired in, log '[call] Name(args)' via
    self.tracer.string. `fmt(*args) -> str` optionally appends detail (e.g. a
    decoded buffer)."""
    def deco(fn: Callable) -> Callable:
        name = fn.__name__

        def wrapper(self: "HostCallbacks", *args: int) -> int:
            # Check the level first: building the line (and hex-dumping buffers)
            # for every callback is costly during a flash read.
            if self.tracer is not None and getattr(self.tracer, "enabled",
                                                   lambda _l: True)(TraceLevel.DEBUG):
                shown = ", ".join(f"0x{a:x}" for a in args)
                extra = ""
                if fmt is not None:
                    try:
                        extra = fmt(*args)
                    except Exception:
                        pass
                self.tracer.string(f"[call] {name}({shown}){extra}", TraceLevel.DEBUG)
            return fn(self, *args)

        wrapper.__name__ = name
        wrapper._proto = ctypes.WINFUNCTYPE(ctypes.c_uint32, *argtypes)
        return wrapper
    return deco


def _decode_buf(length: int, buf: int) -> str:
    return " = " + bytes(ctypes.string_at(buf, length)).hex(" ")


def _decode_str(ptr: int, *rest: int) -> str:
    return " " + repr(ctypes.string_at(ptr).decode("latin1", "replace")) if ptr else ""


def _cstr(ptr: int) -> str:
    """Decode a NUL-terminated C string at an address into str ('' if null)."""
    return ctypes.string_at(ptr).decode("latin1", "replace") if ptr else ""


class HostCallbacks:
    """Every host function Mpps.exe exports for its ECU DLLs to resolve via
    GetProcAddress (45 - the full export list, so no driver can resolve a name we
    lack and call NULL), as explicit named methods with their reverse-engineered
    prototypes. Each logs and dispatches: device/transport to the ECU_DLL_IO,
    UI/file/timing straight to the `ui` object (any object with the matching
    methods, e.g. HostUI). When `ui` is None those callbacks return canned no-op
    values, so a DLL runs headless.

    All callbacks are __stdcall (callee-cleans), so the arg count MUST be exact -
    a mismatch leaks/overwrites the stack (masked per-function by the EBP-frame
    epilogue, but fatal across a loop). Counts were read from the actual
    call-site pushes in F011.dll (CAN) and F010.dll (K-line); the Ghidra
    decompiler renders every callback as '()', so its arg lists are not
    trustworthy here.
    """

    def __init__(self, cable: ECU_DLL_IO, ui: Any = None, tracer: Tracer = None) -> None:
        self.cable: ECU_DLL_IO = cable
        self.ui: Any = ui
        self.tracer: Tracer = tracer          # any object with .string(msg); None = no call tracing
        self._thunks: dict[str, Any] = {}
        self.addr: dict[str, int] = {}
        for name in dir(self):
            proto = getattr(getattr(self, name), "_proto", None)
            if proto is None:
                continue
            thunk = proto(getattr(self, name))
            self._thunks[name] = thunk
            self.addr[name] = ctypes.cast(thunk, ctypes.c_void_p).value

    # ===================== cable: device / transport =====================
    # What each one does was read from the host's own exports in Mpps.exe. They
    # all talk to the cable through its AM_* primitives (AM_Write / AM_GetQueue+
    # AM_Read / AM_SetBaud / AM_SetChars / AM_OpenCan / ...).
    @_stdcall(DWORD, PTR, fmt=_decode_buf)      # WriteData(length, buf) -> bool
    def WriteData(self, length: int, buf: int) -> int:
        """Raw TX: send `length` bytes (<= 0x800) from buf to the ECU over the
        cable, after CleanBusy. 1 on success."""
        return self.cable.WriteData(length, buf)

    @_stdcall(DWORD, PTR)                       # ReadPort(timeoutMs, errOut) -> byte
    def ReadPort(self, timeout_ms: int, err_out: int) -> int:
        """Read ONE byte: poll the cable RX queue (AM_GetQueue/AM_Read) until a
        byte arrives or the timeout elapses. Returns the byte by value; on
        timeout returns 0xFF and sets *errOut=1. Used for single-byte reads and
        'U'-style handshakes (e.g. by WriteByte/SendSingle/SendData)."""
        return self.cable.ReadPort(timeout_ms, err_out)

    @_stdcall(PTR, DWORD, DWORD, DWORD)         # ReadKwp(buf, timeoutMs, len, offset) -> bool
    def ReadKwp(self, buf: int, timeout_ms: int, length: int, offset: int) -> int:
        """Read a WHOLE response: wait (up to timeoutMs) until the RX queue holds
        `len` bytes, then read them into buf+offset. 1 on success, 0 on timeout
        (drops a 0xFF sentinel at buf[1]). Same AM queue as ReadPort, but N bytes
        into a caller buffer instead of one byte by value - the normal KWP/K-line
        frame read. NB the host's 4th arg is NOT a flag: it is a byte OFFSET into
        buf (verified in Mpps.exe ReadKwp 0x4175e0: AM_Read(buf+offset, len, ..)),
        letting the DLL read a frame in after a header it already put in buf."""
        return self.cable.ReadKwp(buf, timeout_ms, length, offset)

    @_stdcall(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD)   # OpenCan(rxId, txId, bitrateIndex, idMode, cfgB22, mode, reserved)
    def OpenCan(self, rx_id: int, tx_id: int, bitrate_index: int,
                id_mode: int, cfg_b22: int, mode: int, reserved: int) -> int:
        """Open/configure the CAN channel on the cable. The 7 args the ECU DLL
        supplies are rx_id, tx_id, bitrate_index, id_mode, cfg_b22, mode, reserved.
        arg2 is the TX arbitration id, NOT an acceptance mask - confirmed from
        F011 Can_Open_Ids (0x40644c, supplies both ids), the EXE's OpenCan
        (0x41f074, positional passthrough that inserts customBtr=0), and Ap02
        AM_OpenCan (0x401ed0, which writes tx_id into the 0x3010 config bytes 13-16
        and rx_id into the acceptance code + bytes 17-20). id_mode picks 11-bit (0)
        vs 29-bit (1/2); the firmware transport mode rides in config byte 23 (our
        `mode`), byte 22 (`cfg_b22`) = 0. CAN only."""
        return self.cable.OpenCan(rx_id, tx_id, bitrate_index,
                                  id_mode, cfg_b22, mode, reserved)

    @_stdcall(PTR, DWORD, DWORD)                # SendData(buf, len, flag) -> bool  [K-line, verified in F010]
    def SendData(self, buf: int, length: int, flag: int) -> int:
        """Framed TX: wrap `len` bytes as a cable packet (25 05 lenHi lenLo flag
        <data>) and transmit via WriteData, then expect a 'U' ack via ReadPort.
        1 if acked. Higher-level than WriteData's raw send; K-line."""
        return self.cable.SendData(buf, length, flag)

    @_stdcall(DWORD)                            # SetBaud(baud) -> void  [K-line, verified in F010: 10400 / 62500]
    def SetBaud(self, baud: int) -> int:
        """Set the cable UART baud rate (AM_SetBaud), e.g. 10400 or 62500. K-line."""
        return self.cable.SetBaud(baud)

    # Not called by F011/F010; prototypes read from the host's own exports in
    # Mpps.exe (WriteByte 0x41746c/16, SendSingle 0x41773c/21, SetDataBits
    # 0x417c20/26) - arg counts from each `ret N`. A byte occupies one stack slot
    # so it is typed DWORD.
    @_stdcall(DWORD)                            # WriteByte(byte) -> bool
    def WriteByte(self, b: int) -> int:
        """Send a single raw byte over the cable (CleanBusy first). 1 on success."""
        return self.cable.WriteByte(b)

    @_stdcall(DWORD)                            # SendSingle(byte) -> bool  (sends 25 04 bb, expects 'U')
    def SendSingle(self, b: int) -> int:
        """Single-byte framed command: send (25 04 <byte>) and expect a 'U' ack
        via ReadPort. 1 if acked."""
        return self.cable.SendSingle(b)

    @_stdcall(DWORD, DWORD, DWORD)              # SetDataBits(b, b, b) -> bool  (-> AM_SetChars)
    def SetDataBits(self, a: int, b: int, c: int) -> int:
        """Set the UART framing (data bits / parity / stop bits) via AM_SetChars."""
        return self.cable.SetDataBits(a, b, c)

    @_stdcall()                                 # GetVolts() -> centivolts
    def GetVolts(self) -> int:
        """Read battery/ignition voltage from the cable (scaled per cable type) and
        push it to the UI's voltage readout. Like the host, the ECU DLL ignores the
        return (host GetVolts is void) - the value is shown, not handed back."""
        cv = self.cable.GetVolts()              # centivolts
        if self.ui is not None:
            self.ui.set_voltage(cv / 100.0)     # -> volts for the display
        return cv

    @_stdcall()                                 # GetFwVer() -> fw word (LoadDrvData needs >= 0x71c)
    def GetFwVer(self) -> int:
        """Return the cable firmware-version word. LoadDrvData rejects < 0x71c."""
        return self.cable.GetFwVer()

    @_stdcall()                                 # DevActive() -> bool
    def DevActive(self) -> int:
        """Whether a cable device is connected/powered (nonzero => present)."""
        return self.cable.DevActive()

    @_stdcall()                                 # CleanBusy() -> bool
    def CleanBusy(self) -> int:
        """Flush the cable RX FIFO: drain any queued bytes (AM_GetQueue/AM_Read,
        up to 0x1000 at a time) so a stale reply can't be mistaken for the next
        response. 1 when empty. ECU DLLs call it before/between requests."""
        return self.cable.CleanBusy()

    # Cable settings - each is an in-band cable command in Mpps.exe, NOT a UI hook
    # (byte args occupy one stack slot, so they are typed DWORD).
    @_stdcall(DWORD)                            # SetDelay(byte) -> bool
    def SetDelay(self, ms: int) -> int:
        """Mpps.exe 0x4177a0: CleanBusy, send 24 <byte>, 'U' within 500 ms. The
        firmware's timer for the 30 03 / 30 0E / 30 11 sends (XDATA 0x0D93). 1 if acked
        - Can_Open_Ids bails if this returns 0."""
        return self.cable.SetDelay(ms)

    @_stdcall(DWORD)                            # SetSerialDelay(word) -> bool
    def SetSerialDelay(self, value: int) -> int:
        """Mpps.exe 0x41ef04: send 29 <hi> <lo>, 'U' within 1000 ms."""
        return self.cable.SetSerialDelay(value)

    @_stdcall()                                 # GetSerialDelay() -> word
    def GetSerialDelay(self) -> int:
        """Mpps.exe 0x41ef80: WriteByte(2C), read hi then lo; 0 on a read error."""
        return self.cable.GetSerialDelay()

    @_stdcall(DWORD)                            # SetKw71(byte) -> bool
    def SetKw71(self, b: int) -> int:
        """Mpps.exe 0x41efd4: send 23 <byte>, 'U' within 1000 ms - the delay the
        firmware applies before each 25 04 single-byte K-line send (KW71 timing)."""
        return self.cable.SetKw71(b)

    @_stdcall(DWORD)                            # SetLatency(byte) -> bool
    def SetLatency(self, ms: int) -> int:
        """Mpps.exe 0x41eed0: AM_SetLatencyTimer(ms)."""
        return self.cable.SetLatency(ms)

    @_stdcall()                                 # GetLatency() -> 0xFF
    def GetLatency(self) -> int:
        """Mpps.exe 0x41eeec: calls AM_GetLatencyTimer but always returns 0xFF."""
        return self.cable.GetLatency()

    @_stdcall()                                 # CheckVolts() -> void
    def CheckVolts(self) -> int:
        """Mpps.exe 0x417aec: AM_GetVolts as a liveness check (the host handles a
        failed read as a lost cable). Refreshes the voltage readout here too."""
        ok = self.cable.CheckVolts()
        if self.ui is not None:
            self.ui.check_volts(ok)
        return 0

    @_stdcall()                                 # GetUserData() -> dword
    def GetUserData(self) -> int:
        """Mpps.exe 0x41bb70: the dword at +0x08 of the cable's AM_GetDevice
        struct (the 4-character id field, e.g. '016A')."""
        return self.cable.GetUserData()

    # ===================== ui: timing ====================================
    @_stdcall()                                 # StartTimer()
    def StartTimer(self) -> int:
        return self.ui.start_timer() if self.ui else 0

    @_stdcall()                                 # StopTimer()
    def StopTimer(self) -> int:
        return self.ui.stop_timer() if self.ui else 0

    @_stdcall(DWORD)                            # fSleep(ms)
    def fSleep(self, ms: int) -> int:
        """Mpps.exe 0x41f03c: wait `ms` while keeping the GUI responsive."""
        time.sleep(ms / 1000.0)
        return 0

    @_stdcall()                                 # UpdateMe()
    def UpdateMe(self) -> int:
        """Mpps.exe 0x417f8c: Application.ProcessMessages. Our GUI runs on its own
        thread, so there is nothing to pump."""
        return 0

    @_stdcall()                                 # UpdateMem()
    def UpdateMem(self) -> int:
        """Mpps.exe 0x417f84: an empty function."""
        return 0

    # ===================== ui: status ====================================
    @_stdcall(DWORD, DWORD)                     # ShowErrors(flag, code)
    def ShowErrors(self, flag: int, code: int) -> int:
        """Mpps.exe 0x417c44: show a message on the info line from the language
        file - flag 0: [Errors] keyed by the code in hex (2 digits below 0x100,
        else 3: '33' = 'Security access denied', '300' = 'Transmit time out');
        flag 1: [Message] keyed by the code in decimal."""
        return self.ui.show_errors(flag, code) if self.ui else 0

    @_stdcall(DWORD)                            # UpdateCount(n)
    def UpdateCount(self, n: int) -> int:
        """Mpps.exe 0x417fa0: stores a count in a host global."""
        return self.ui.update_count(n) if self.ui else 0

    @_stdcall(DWORD)                            # UpdateProgress(count)
    def UpdateProgress(self, count: int) -> int:
        return self.ui.update_progress(count) if self.ui else 0

    @_stdcall(DWORD)                            # ShowProgress(total)
    def ShowProgress(self, total: int) -> int:
        return self.ui.show_progress(total) if self.ui else 0

    @_stdcall(PTR, fmt=_decode_str)             # WriteLine(text)
    def WriteLine(self, text: int) -> int:
        return self.ui.write_line(_cstr(text)) if self.ui else 0

    @_stdcall(PTR, fmt=_decode_str)             # WriteInfo(text)
    def WriteInfo(self, text: int) -> int:
        return self.ui.write_info(_cstr(text)) if self.ui else 0

    @_stdcall(PTR, DWORD, fmt=_decode_str)      # MyMessageBox(text, buttons) -> modal result
    def MyMessageBox(self, text: int, buttons: int) -> int:
        """Mpps.exe 0x41f098: MessageDlg(text, mtInformation, buttons, 0). The 2nd
        arg's low 16 bits are a Delphi TMsgDlgButtons set (bit 0 Yes, 1 No, 2 OK,
        3 Cancel, 4 Abort, 5 Retry, 6 Ignore); returns the pressed button's
        ModalResult (mrOk 1, mrCancel 2, mrAbort 3, mrRetry 4, mrIgnore 5, mrYes 6,
        mrNo 7)."""
        return self.ui.message_box(_cstr(text), buttons) if self.ui else 1

    @_stdcall(PTR, DWORD)                       # GetBox(buf, len) -> security flag
    def GetBox(self, buf: int, length: int) -> int:
        """Mpps.exe 0x418c18: load `len` bytes of text into the result form and
        show it modally; returns the host's security flag (as last read by
        GetSecurity)."""
        return self.ui.get_box(buf, length) if self.ui else 0

    # The four user options on Mpps.exe's main form; each returns the control's
    # current value (field offsets confirmed from the TFrmMain field table).
    @_stdcall()                                 # AskReadLen() -> Data Options index
    def AskReadLen(self) -> int:
        """Mpps.exe 0x418cc8: RdData.ItemIndex - NOT a length: 0 = Full (where
        possible), 1 = Data only (default)."""
        return self.ui.ask_read_len() if self.ui else 1

    @_stdcall()                                 # GetSpeed() -> Speed Options index
    def GetSpeed(self) -> int:
        """Mpps.exe 0x418ce0: RdSpeed.ItemIndex - 0 Fast (bench), 1 Medium
        (default), 2 Slow (recovery)."""
        return self.ui.get_speed() if self.ui else 1

    @_stdcall()                                 # GetComms() -> Comms Options index
    def GetComms(self) -> int:
        """Mpps.exe 0x418cf8: RdComms.ItemIndex - 0 Auto (default), 1 Force K-line,
        2 Force CAN."""
        return self.ui.get_comms() if self.ui else 0

    @_stdcall()                                 # GetSecurity() -> bool
    def GetSecurity(self) -> int:
        """Mpps.exe 0x418d10: the 'Bypass Security (Vag Edc15 Only)' menu check
        (checked by default)."""
        return self.ui.get_security() if self.ui else 1

    # ===================== ui: files =====================================
    @_stdcall()                                 # GetWriteFileLen() -> len of image to flash
    def GetWriteFileLen(self) -> int:
        """Mpps.exe 0x41a68c: the host opens the file dialog HERE (in the last-used
        directory), remembers the directory, loads the file and returns its size;
        0 if the user cancels."""
        return self.ui.get_write_file_len() if self.ui else 0

    @_stdcall(PTR)                              # OpenWriteFile(buf) -> bytes copied into buf
    def OpenWriteFile(self, buf: int) -> int:
        """Mpps.exe 0x41bad8: copy the file loaded by GetWriteFileLen into buf."""
        return self.ui.open_write_file(buf) if self.ui else 0

    @_stdcall(PTR, PTR, DWORD)                  # SaveReadFile(name, buf, len)  <- the read dump
    def SaveReadFile(self, name: int, buf: int, length: int) -> int:
        """Mpps.exe 0x4190a4: Save dialog (last-used directory, suggested `name`),
        write the dump, remember the directory. Returns 0 when saved, 1 when the
        user cancels."""
        return self.ui.save_read_file(_cstr(name), buf, length) if self.ui else 1

    # ===================== ui: last-dir / ini-name persistence ===========
    # Prototypes from the host's own exports in Mpps.exe (SaveLastDir 0x41834c/35,
    # GetLastDir 0x41868c/36, SaveIniName 0x418d40/42, GetIniName 0x418ef4/43) - one
    # char* arg each, from `ret 4` plus the [ebp+8] string usage.
    @_stdcall(PTR, fmt=_decode_str)             # SaveLastDir(char* dir)
    def SaveLastDir(self, dir_ptr: int) -> int:
        return self.ui.save_last_dir(_cstr(dir_ptr)) if self.ui else 0

    @_stdcall(PTR)                              # GetLastDir(char* buf)
    def GetLastDir(self, buf: int) -> int:
        """Copy the remembered directory into the caller's MAX_PATH buffer."""
        return self.ui.get_last_dir(buf) if self.ui else 0

    @_stdcall(PTR, fmt=_decode_str)             # SaveIniName(char* name) -> bool
    def SaveIniName(self, name_ptr: int) -> int:
        """Save dialog starting at <last dir>\\<name>; the chosen path is copied
        back into the caller's MAX_PATH `name` buffer. 1 if chosen, 0 if cancelled."""
        return self.ui.save_ini_name(name_ptr) if self.ui else 0

    @_stdcall(PTR, fmt=_decode_str)             # GetIniName(char* name) -> bool
    def GetIniName(self, name_ptr: int) -> int:
        """As SaveIniName but an Open dialog."""
        return self.ui.get_ini_name(name_ptr) if self.ui else 0


def _find_getprocaddress_iat_rva(path: str) -> Optional[int]:
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3c)[0]
    opt = pe + 24
    dd = opt + (96 if struct.unpack_from("<H", d, opt)[0] == 0x10b else 112)
    imp = struct.unpack_from("<I", d, dd + 8)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    secs = opt + struct.unpack_from("<H", d, pe + 20)[0]

    def off(rva: int) -> Optional[int]:
        for i in range(nsec):
            s = secs + i * 40
            va = struct.unpack_from("<I", d, s + 12)[0]
            size = max(struct.unpack_from("<I", d, s + 8)[0], struct.unpack_from("<I", d, s + 16)[0])
            if va <= rva < va + size:
                return struct.unpack_from("<I", d, s + 20)[0] + (rva - va)
        return None

    def cstr(o: int) -> str:
        return d[o:d.index(b"\0", o)].decode("latin1")

    i = 0
    while True:
        desc = off(imp) + i * 20
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", d, desc)
        if name_rva == 0 and ft == 0:
            return None
        if cstr(off(name_rva)).upper() == "KERNEL32.DLL":
            lo, j = off(oft or ft), 0
            while True:
                th = struct.unpack_from("<I", d, lo + j * 4)[0]
                if th == 0:
                    break
                if not (th & 0x80000000) and cstr(off(th) + 2) == "GetProcAddress":
                    return ft + j * 4
                j += 1
        i += 1


def load_ecu_dll(
    path: str,
    cable: ECU_DLL_IO,
    ui: Any = None,
    call_loaddrvdata: bool = True,
    tracer: Tracer = None
) -> LoadedDll:
    """Load an ECU DLL and wire its host callbacks to `cable` (device) and `ui`
    (UI/file/timing - any object with those methods, or None for headless) by
    IAT-hooking GetProcAddress, so the DLL's own LoadDrvData/ResolveHostCallbacks
    resolves to HostCallbacks. Pass `tracer` (any object with .string(msg)) to log
    callback traffic; omit it for silent operation. Returns a LoadedDll; call
    .proc('EcuData'/...)."""
    ensure_dtc_codes()                      # before the load: DllMain fixes the path
    dll = LoadedDll(path)
    table = HostCallbacks(cable, ui, tracer=tracer)
    dll.callbacks = table                   # keep callbacks alive

    slot_rva = _find_getprocaddress_iat_rva(dll.path)
    if slot_rva is None:
        raise RuntimeError("GetProcAddress not found in import table")
    slot = dll.base + slot_rva

    HOOK = ctypes.WINFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)

    def gpa_hook(hmod: int, name_ptr: int) -> int:
        if name_ptr and name_ptr > 0x10000:
            nm = ctypes.string_at(name_ptr).decode("latin1")
            if nm in table.addr:
                if tracer is not None:
                    tracer.string(f"[resolve] {nm}", TraceLevel.DEBUG)
                return table.addr[nm]
        return _k32.GetProcAddress(hmod, name_ptr)

    dll._gpa_hook = HOOK(gpa_hook)          # keep alive
    old = wintypes.DWORD(0)
    _k32.VirtualProtect(ctypes.c_void_p(slot), 4, 0x40, ctypes.byref(old))
    ctypes.c_uint32.from_address(slot).value = ctypes.cast(dll._gpa_hook, ctypes.c_void_p).value
    _k32.VirtualProtect(ctypes.c_void_p(slot), 4, old.value, ctypes.byref(old))

    if call_loaddrvdata and "LoadDrvData" in dll.exports:
        rc = dll.proc("LoadDrvData", ctypes.c_int)()
        if tracer is not None:
            tracer.string(f"LoadDrvData -> {rc} (0=ok)", TraceLevel.DEBUG)
    return dll


if __name__ == "__main__":
    ensure_mpps_host()
    F011 = r"C:\Users\User\Documents\MPPS V18\RE MPPS V18\decrypted\F011.dll"
    print(f"=== loading {os.path.basename(F011)} with canned ECU_DLL_IO, no UI ===")
    render_cb = lambda rows, level: print(rows[0])   # print everything (verbose demo)
    from ..diagnostics.decode import CanDecoder         # canned IO never decodes CAN, but required
    tracer = Tracer(render_cb, CanDecoder)
    ecu = load_ecu_dll(F011, ECU_DLL_IO(), tracer=tracer)
    print(f"  exports: {', '.join(sorted(ecu.exports))}")
    print("=== EcuData() ===")
    print("  EcuData ->", ecu.proc("EcuData", ctypes.c_int)())
