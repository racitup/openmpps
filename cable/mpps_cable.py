"""
Load one of the MPPS interface driver DLLs (Ap01/Ap02/Ap03) and
expose its AM_* exports through ctypes.

Ony supports 32-bit python running on Windows due to the dll binaries, sorry!

This only loads the vendor DLL and declares the exported function signatures,
exactly as MPPS itself calls them. The DLL handles device discovery, the USB
authentication handshake and the on-wire byte scrambling internally.

The three DLLs share export NAMES but a few differ in ABI:
  - Ap01 / Ap02  : hardware VID_1C43&PID_0500  (AmtFlash.sys driver)
  Ap02 is a firmware upgrade on the same hardware - introduces voltage read and extra device bitrates
  - Ap03         : hardware VID_1C43&PID_0570 / FTDI VID_0403&PID_6015
AM_Read / AM_Write / AM_OpenCan take a DIFFERENT number of arguments on Ap03
than on Ap01/Ap02 - see the notes on each prototype below. This stub targets
Ap01/Ap02.

All exports are __stdcall, so they are loaded via ctypes.WinDLL (32-bit Python
is required - these are x86 DLLs).
"""
import os
import time
import ctypes
from ctypes import wintypes
from ..utils.mpps_loader import LoadedDll, is_mpps_host
from .cable import Cable, CANTransport, CANAddressing, CANTransportMode
from ..utils.tracer import TraceLevel
from ..utils.mpps_loader import ECU_DLL_IO
from ..diagnostics.mpps_decode import MppsCanDecoder
from ..protocol import mpps_opcodes as opcodes

cwd = os.path.dirname(__file__)

# MPPS firmware transport mode (AM_OpenCan config byte 23) -> generic
# CANTransportMode. Verified in AmtFlash 1.08.21 (per-mode TX routines @0x69E0,
# RX handlers @0x44A2; see the mode comment block below). Used both ways: the
# tracer/decoder gets the profile of whatever mode an ECU driver opens, and
# open_can() picks the mode for a requested profile (_mpps_mode).
_MPPS_MODES: dict[int, CANTransportMode] = {
    0: CANTransportMode(CANTransport.RAW, padded=False),    # frames forwarded raw
    1: CANTransportMode(CANTransport.VWTP20),
    2: CANTransportMode(),                                  # ISO-TP normal, padded
    3: CANTransportMode(padded=False),                      # ISO-TP normal, exact DLC
    4: CANTransportMode(addressing=CANAddressing.EXTENDED),
    5: CANTransportMode(CANTransport.PROPRIETARY),
    6: CANTransportMode(CANTransport.RAW, padded=False),
    7: CANTransportMode(),                                  # as 2, 8-bit FF length on TX too
    8: CANTransportMode(fc_block_size=16),
    9: CANTransportMode(long_length=True),
}


def _mpps_mode(tp: CANTransportMode) -> int:
    """Pick the AmtFlash transport mode for a generic profile. Raises ValueError for
    a combination the firmware has no mode for, rather than silently substituting."""
    if tp.transport is CANTransport.RAW:
        return 6
    if tp.transport is CANTransport.VWTP20:
        return 1
    if tp.transport is CANTransport.ISOTP:
        if tp.addressing is CANAddressing.NORMAL:
            if tp.long_length and tp.padded and not tp.fc_block_size:
                return 9
            if not tp.long_length and tp.fc_block_size == 16 and tp.padded:
                return 8
            if not tp.long_length and not tp.fc_block_size:
                return 2 if tp.padded else 3
        elif tp.addressing is CANAddressing.EXTENDED:
            if tp.padded and not tp.long_length and not tp.fc_block_size:
                return 4
    raise ValueError(f"no AmtFlash transport mode for {tp.name}")

# AES-128 key MPPS writes to AmtDevice+0x20 before every AM_GetDevice call. The
# driver uses it to deobfuscate the embedded RSA licence modulus (FUN_004037a0);
# without it the modulus decrypts to garbage and the licence RSA-verify fails, so
# AM_GetDevice returns FALSE ("no cable"). It is a fixed build constant (derived
# from an Obsidium-hidden seed), recovered by reading MPPS's own struct live with
# the key-wipe NOP'd. 14 meaningful bytes + 2 null pad; raw bytes, not ASCII hex.
AES_KEY = bytes.fromhex("409f0616fbc3c213d7eb5ded97290000")

# K-line framed sends (SendData / SendSingle) are acked only after the frame has
# gone out on the wire, so their ack wait scales with the frame length.
KLINE_ACK_BASE_MS = 5000     # the driver's own default read timeout
KLINE_ACK_PER_BYTE_MS = 50   # ~1 ms/byte at 10400 baud + generous SetKw71 delay

# A 0 timeout from an ECU driver means "the default", not "don't wait".
DEFAULT_READ_TIMEOUT_MS = 5000

# WinDLL => stdcall calling convention.
class AmtDevice(ctypes.Structure):
    # AM_GetDevice fills this 0x38-byte buffer. Front half (+0x00..+0x14) is
    # copied verbatim from the decrypted "1PCL" licence record; back half is
    # written from live device queries. Field meanings for the ASCII id fields
    # are inferred from the static placeholder "1PCL016A016AID" + the validator.
    _pack_ = 1
    _fields_ = [
        # +0x00  magic tag; always "1PCL"; gated against a build constant
        ("magic", ctypes.c_char * 4),
        # +0x04  4-char ASCII hardware/model code (e.g. "016A"); must be non-zero
        ("hw_code", ctypes.c_char * 4),
        # +0x08  ASCII digit, validated '0'-'9'
        ("ser_digit0", ctypes.c_char),
        # +0x09  ASCII digit, validated '0'-'9'
        ("ser_digit1", ctypes.c_char),
        # +0x0A  ASCII revision digit, validated '0'-'9' (range varies by variant)
        ("revision", ctypes.c_char),
        # +0x0B  variant letter: 'A'=Ap01, 'A'/'B'=Ap02, 'C'=Ap03, plus 'M'/'S'
        ("variant", ctypes.c_char),
        # +0x0C  remainder of the ASCII id string ("ID"...) padding out the 0x15-byte record copy
        ("id_tail", ctypes.c_char * 9),
        # +0x15  device type: 0x33/0xCC Ap01, 0x55/0xAA Ap02, 0x5A/0xA5 Ap03
        ("dev_type", ctypes.c_uint8),
        # +0x16  firmware version (device cmd 0x31); MPPS requires >= 0x071C
        ("fw_ver", ctypes.c_uint16),
        # +0x18  8-byte serial; de-scrambled when dev_type is a primary code
        ("serial", ctypes.c_uint8 * 8),
        # +0x20  AES Key used to authenticate the cable, passed by MPPS
        ("aes_key", ctypes.c_uint8 * 16),
        # +0x30  obfuscation token: (dword at +0x08) XOR 0xA5F0F7D1
        ("token0", ctypes.c_uint32),
        # +0x34  obfuscation token: build_constant XOR (dword at +0x08)
        ("token1", ctypes.c_uint32),
    ]

assert ctypes.sizeof(AmtDevice) == 0x38

# ---------------------------------------------------------------------------
# AM_OpenCan transport `mode` - the CAN "transport profile"
# ---------------------------------------------------------------------------
# The transport mode is config byte 23 (the 7th AM_OpenCan arg, `mode`; F011's
# g_CanMode), NOT byte 22 / the 6th arg. It is an ENUMERATED profile id (not a
# bitfield), also settable with in-band 30 18. The ids are set separately in the
# 30 10 config, so the CAN-id WIDTH is not part of the mode.
#
# Which ECU drivers use which mode (host OpenCan callback -> AM_OpenCan):
#
#   DLL   ECU / role                       RX id      TX id      mode  TX opcode
#   ----  -------------------------------  ---------  ---------  ----  ---------
#   F011  standard diagnostics             18DAF110   18DA10F1    3    0x3011
#   F011  bootloader handshake (raw)       1E3D4001   1E394001    6    0x3011
#   F011  bootloader bulk flash transfer   1E3D4001   1E394001    2    0x3011
#   F017  EDC16 (UDS)                      18DAF110   18DA10F1    2    0x3011
#   A012  EDC17, "CAN" variant (TP 2.0)    0x201      0x200       1    (3-arg)
#   A025  EDC17C46, UDS (newest supported) 0x7E8      0x7E0       9    0x3011 *
#
#   * A025 also contains a 25 02 sender (+ a reader that adds 1 for a separately
#     read SID), but CanOpen_Mode9 @0x405884 sets g_UseAltFraming on every
#     successful open, so in practice it sends 30 11 [len][uds] and reads a 16-bit
#     length that includes the SID (FUN_00404b08). On AmtFlash 1.08.21, 25 02 is a
#     K-line send that would close the CAN channel. A025 also sends 30 12 (CF
#     separation) while opening.
#
# What each mode does - VERIFIED in the cable firmware AmtFlash 1.08.21:
#
#   mode  framing                                   padding  length         used by
#   ----  ----------------------------------------  -------  -------------  ---------------
#    0    none: received frames forwarded raw       -        -              -
#    1    VW TP 2.0 (op/seq nibble, ACK per block)  -        16-bit         A012
#    2    ISO-TP, normal addressing                 8 bytes  RX 8-bit (*)   F017, F011 bulk
#    3    ISO-TP, normal addressing                 exact    RX 8-bit (*)   F011 diag
#    4    ISO-TP, extended addressing (30 14 byte)  8 bytes  8-bit          -
#    5    proprietary (0x40|count countdown, 0xA1)  8 bytes  -              -
#    6    raw: host data split into <=8-byte frames exact    -              F011 boot
#    7    ISO-TP, normal addressing                 8 bytes  8-bit both     -
#    8    as 7 + RX flow control every 16 CFs       8 bytes  8-bit both     -
#    9    ISO-TP, normal addressing                 8 bytes  12-bit, 16-bit A025
#                                                            header to host
#
#   (*) modes 2/3/7/8 forward only the first frame's low length byte, so
#       responses over 255 bytes are truncated; only mode 9 handles them.
#   Modes 2 and 3 differ ONLY in padding (incl. their flow-control frame, 8 vs 3
#   bytes) - not in flow-control strictness. In every ISO-TP mode the cable waits
#   for one flow control after its first frame and ignores the ECU's BS/STmin,
#   pacing consecutive frames with 30 12; its own flow control is the template set
#   by 30 16 (30 17 for mode 4). No mode inserts an addressing byte except 4.
# ---------------------------------------------------------------------------

def load_dll(dll_name):
    """Load a cable driver (LoadLibrary, as Mpps.exe's own mapper does - its DllMain
    runs) and declare its exports. The drivers' DllMain only succeeds in a process
    whose EXE name starts with 'Mpps', so programs must call
    utils.mpps_loader.ensure_mpps_host() first."""
    if not is_mpps_host():
        raise RuntimeError(
            "The MPPS cable drivers only initialise in a process whose EXE name starts "
            "with 'Mpps'. Call openmpps.utils.mpps_loader.ensure_mpps_host() at "
            "program start (it re-runs the program under an Mpps.exe copy of Python).")
    dll = LoadedDll(os.path.join(cwd, "dll", dll_name))

    # --- device lifecycle -------------------------------------------------
    # BOOL AM_GetDevice(AmtDevice *out)   finds + opens + authenticates the cable
    dll.AM_GetDevice.argtypes = [ctypes.POINTER(AmtDevice)]
    dll.AM_GetDevice.restype = ctypes.c_bool

    # BOOL AM_CloseDev(void)
    dll.AM_CloseDev.argtypes = []
    dll.AM_CloseDev.restype = ctypes.c_bool

    # BOOL AM_Reset(void)   (Ap02: no args; Ap03 takes 3 - verify)
    dll.AM_Reset.argtypes = []
    dll.AM_Reset.restype = ctypes.c_bool

    # --- serial / K-line config ------------------------------------------
    # void AM_SetTimeOuts(DWORD readMs, DWORD writeMs)
    dll.AM_SetTimeOuts.argtypes = [wintypes.DWORD, wintypes.DWORD]
    dll.AM_SetTimeOuts.restype = None

    # void AM_SetBaud(DWORD baud)   (the DLL reads one DWORD arg off the stack)
    dll.AM_SetBaud.argtypes = [wintypes.DWORD]
    dll.AM_SetBaud.restype = None

    # void AM_SetChars(BYTE dataBits, BYTE parity, BYTE stopBits)
    dll.AM_SetChars.argtypes = [ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8]
    dll.AM_SetChars.restype = ctypes.c_bool

    # BOOL AM_SetKeys(WORD keys)   sends a 4-byte control message on the 0x222084
    # channel = [g_SetKeysPrefix (const 0x0000)][keys big-endian]. The "keys" are
    # the C8051 flash lock/key bytes (0xA5F1): the firmware stores them where its
    # flash erase/write routines read FLKEY from (see AM_SetKeys). Same control
    # channel as SetMode(n+0x5000)/Reset(0x8000).
    dll.AM_SetKeys.argtypes = [ctypes.c_uint16]
    dll.AM_SetKeys.restype = ctypes.c_bool

    # void AM_SetLatencyTimer(BYTE ms) / void AM_GetLatencyTimer(BYTE *out)
    dll.AM_SetLatencyTimer.argtypes = [ctypes.c_uint8]
    dll.AM_SetLatencyTimer.restype = None
    dll.AM_GetLatencyTimer.argtypes = [ctypes.POINTER(ctypes.c_uint8)]
    dll.AM_GetLatencyTimer.restype = None

    # --- data transfer (Ap01/Ap02 ABI) -----------------------------------
    # BOOL AM_Write(void *buf, DWORD len, DWORD *written)
    # BOOL AM_Read (void *buf, DWORD len, DWORD *read)
    # NOTE: Ap03 adds three leading args before buf/len/retcount - do not reuse
    # these argtypes for Ap03 unchanged.
    #
    # IN-BAND CABLE COMMAND PROTOCOL (what AM_Write/AM_Read actually carry)
    # --------------------------------------------------------------------
    # AM_Write does NOT put bytes on the vehicle bus. It sends a framed COMMAND
    # to the AMT cable's microcontroller over USB (scrambled on the wire via the
    # subst-table + XOR); the cable parses it and performs the bus action, and
    # the reply is read back with AM_Read. Simple commands ack with 'U' (0x55).
    # The ECU driver DLLs never touch the bus directly - they reach this through
    # the host "WriteData" (=AM_Write) and "ReadPort"/"ReadKwp" (=AM_Read)
    # callbacks. The command is the first bytes of the AM_Write payload:
    #
    #   opcode         meaning                        bytes after the header
    #   -------------  -----------------------------  ---------------------------
    #   30 10 ..       open/config CAN channel        0x18-byte SJA1000 config
    #                  (sent from inside AM_OpenCan)   (bitrate/filter/cfgByte9/10)
    #   30 11 Lh Ll    send CAN data, framed per the   [isotp-len][uds payload]
    #                  channel's transport mode
    #   30 12 tt       consecutive-frame separation    one byte tt
    #   30 18 mm       set transport mode              one mode byte mm
    #   30 09 / 30 0A  activate / finish the channel   (inside AM_OpenCan / teardown)
    #   25 01 n t      K-line fast init                n KWP bytes; t = 25 ms pulse
    #   25 02 Lh Ll d  K-line send, checksum appended  [kwp message]
    #   25 05 Lh Ll d  K-line send, no checksum        [bytes]
    #
    #   Lh:Ll = 16-bit message length; d = inter-byte delay. All 25 xx commands are
    #   K-line only (they close an open CAN channel). The firmware appends the KWP
    #   checksum (sum8) on 25 01 / 25 02. For CAN the message is the UDS service
    #   bytes and the cable firmware does the transport framing. Full command map
    #   (verified in the firmware): protocol/mpps_opcodes.py.
    #
    # ACKs vs responses (what actually comes back on AM_Read):
    #   - CONTROL/setup commands (30 10 open, 30 12 / 30 18, the 2-byte activate,
    #     and a raw-mode 30 11 send) are acked by the cable with a single 'U'
    #     (0x55) byte - one AM_Read/ReadPort. That 'U' means "cable accepted /
    #     TXed it", it is NOT bus data.
    #   - DATA requests (30 11 in TP mode, 25 02, 25 01) do NOT get a 'U'; the
    #     cable returns the ECU's reply as [length][payload], parsed by the DLL's
    #     ReadResponse (length field, then bytes; K-line also checks the KWP
    #     checksum -> err 0x77; both loop on 0x7F..0x78 "response pending").
    #   So AM_Read carries EITHER a 1-byte 'U' ack (control) OR a framed ECU
    #   response (data) - never "raw CAN only", and the cable has already
    #   stripped the CAN/ISO-TP (or K-line) transport framing.
    #
    # Seen in: F011, F017 (EDC16), A012 (EDC17 CAN), A025 (EDC17C46 UDS) - CAN;
    # and F010 (K-line / KWP2000). K-LINE IS NOT RAW: F010 wraps its KWP frames
    # in the SAME 25 01 / 25 02 cable commands - the DLL builds the KWP header
    # and verifies the ECU checksum; only the physical layer (UART vs CAN) and
    # who does the message framing (DLL for K-line, firmware for CAN TP) differ.
    dll.AM_Write.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    dll.AM_Write.restype = ctypes.c_bool
    dll.AM_Read.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    dll.AM_Read.restype = ctypes.c_bool

    # void AM_GetQueue(DWORD *countOut)   bytes waiting in the RX queue
    dll.AM_GetQueue.argtypes = [ctypes.POINTER(wintypes.DWORD)]
    dll.AM_GetQueue.restype = None

    # BOOL AM_GetVolts(BYTE out[2])   raw 2-byte reading; scale per dev_type
    dll.AM_GetVolts.argtypes = [ctypes.POINTER(ctypes.c_uint8)]
    dll.AM_GetVolts.restype = ctypes.c_bool

    # --- CAN ---------------------------------------------------------------
    # BOOL AM_OpenCan(u32 rx_id, u32 tx_id, u32 bitrateIndex, u32 customBtr,
    #                 u32 idMode, u8 cfg_b22, u8 mode, u32 reserved)
    # FULLY verified from the Ap02 disassembly (0x401ed0) by mapping every stack
    # offset into the 0x18-byte config, cross-checked against the EXE's OpenCan
    # (0x41f074, a positional passthrough that inserts customBtr=0) and F011's
    # Can_Open_Ids (0x40644c, which supplies BOTH ids). stdcall, RET 0x20 => 8
    # dword slots; args 1..7 are read, the 8th (reserved) is popped but unused.
    # Builds a 0x18-byte config from g_CanConfigTemplate (header 0x30 0x10 ...),
    # Dev_WriteBytes(0x18) it, expects 'U', then Dev_CanActivate_Ack (2-byte
    # start, also 'U'). So AM_OpenCan is simply the in-band 0x3010 command,
    # emitted internally rather than via AM_Write.
    #
    # bitrateIndex -> BTR0:BTR1 (SJA1000 @ fosc 16 MHz, SJW=1). 1..9 are the
    #   canonical CiA bit-timing ladder; 0 takes customBtr verbatim:
    #     0  = use customBtr  (raw BTR0<<8 | BTR1)
    #     1  = 10  kbit/s     2 = 20  kbit/s    3 = 50  kbit/s
    #     4  = 100 kbit/s     5 = 125 kbit/s    6 = 250 kbit/s
    #     7  = 500 kbit/s     8 = 800 kbit/s    9 = 1000 kbit/s
    #     10 = ~167 kbit/s    0xB = ~294 kbit/s 0xC = 400 kbit/s  (non-standard
    #          sample points - vendor-specific, confirm on a scope before use)
    #   Anything > 0xC is rejected (AM_OpenCan returns 0).
    #
    # rx_id / tx_id : the two arbitration ids - NOT an accept-code/mask pair.
    #   Both are written into the 0x3010 config (29-bit path, idMode=1):
    #     config[5..12]  = rx_id, packed as the SJA1000 acceptance code/mask
    #     config[13..16] = tx_id, full 32-bit big-endian  (stamped on TX frames)
    #     config[17..20] = rx_id, full 32-bit big-endian
    #   There is no separate acceptance-MASK arg; the hardware RX filter is
    #   derived from rx_id alone. (This corrects the earlier "acceptId/acceptMask"
    #   and "no TX-id arg / TX id lives in the AM_Write stream" notes - both wrong.
    #   The 30 11 send carries only [len][payload]; the firmware adds tx_id.)
    #
    # idMode : selects the acceptance-register / id packing. 0 = 11-bit,
    #   1/2 = 29-bit. F011 passes 1 (29-bit); an 11-bit ECU driver passes 0.
    #
    # cfg_b22 / mode : copied into config bytes 22 and 23. The firmware transport
    #   mode rides in byte 23 (our `mode`, the 7th arg); F011 passes 2/3/6/9 here
    #   and cfg_b22 (byte 22, 6th arg) = 0. See the transport-mode table above.
    dll.AM_OpenCan.argtypes = ([ctypes.c_uint32] * 5
                               + [ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint32])
    dll.AM_OpenCan.restype = ctypes.c_bool

    return dll

def unload_dll(dll):
    """Tear down a LoadedDll from load_dll(): release the device's exclusive
    USB handle (AM_CloseDev), then FreeLibrary the driver. Order matters -
    AM_CloseDev must run while the driver is still loaded. Safe to call on None
    or on an already-freed driver."""
    if dll is None or dll.base is None:
        return
    try:
        dll.AM_CloseDev()        # idempotent; no-op if no handle was opened
    except Exception:
        pass
    dll.free()                   # FreeLibrary

# TODO: rename to MPPSOpFrame
class TXCANFrame:
    """Builder for AMT cable IN-BAND command frames - the byte arrays handed to
    MPPSCable.AM_Write. Each method returns the raw command bytes
    (opcode + 16-bit big-endian length + control byte(s) + message); the cable
    firmware parses the opcode and performs the CAN / K-line action. These are
    host->cable commands, NOT vehicle-bus frames. See the in-band protocol table
    in load_dll() for the opcode map and the ack/response semantics.

    Named TXCANFrame to match the project convention, but it also covers K-line
    and the control opcodes - it is really the AMT cable TX command builder.
    Length fields count the MESSAGE bytes only (not the opcode header or the
    control byte). AM_Write enforces the cable's buffer limit, not this class.
    """

    @staticmethod
    def _u16be(n):
        "16-bit big-endian length (Lh, Ll) as used in every cable command header."
        if not 0 <= n <= 0xFFFF:
            raise ValueError(f"message length {n} out of range for u16")
        return bytes((n >> 8 & 0xFF, n & 0xFF))

    # --- data sends (reply = framed ECU response, NOT a 'U' ack) ----------
    @classmethod
    def send_can_3011(cls, message):
        """Older CAN send (F011/F017). `message` = [isotp_len][uds...]; the cable
        TXes it per the channel transport mode (cfgByte9). In TP mode the reply
        is a framed ECU response; in raw CAN mode the cable first acks 'U' and
        the ECU reply is a separate read."""
        message = bytes(message)
        return b"\x30\x11" + cls._u16be(len(message)) + message

    @classmethod
    def send_2502(cls, message, ctrl=2):
        """Unified/newest send: ALL K-line requests and the newest CAN UDS
        (A025 EDC17C46, mode 9). `ctrl` = per-channel control/address byte.
        CAN: `message` = UDS service bytes (firmware does ISO-TP).
        K-line: `message` = a full KWP frame (see kwp_message())."""
        message = bytes(message)
        return b"\x25\x02" + cls._u16be(len(message)) + bytes((ctrl & 0xFF,)) + message

    @classmethod
    def kwp_init_2501(cls, message, ctrl=2, init_const=0x19):
        """K-line KWP init / FastInit address (F010 Kwp_SendInit_2501). Opcode
        25 01 then a ONE-byte KWP-byte count (n), control byte, init constant
        (0x19 = fast-init 25ms low pulse), then the message. NB: unlike 25 02
        (send_2502), the 25 01 length is a single byte - F010 emits
        `25 01 04 02 19 81 10 F1 81` for StartComm (n=4, not 00 04)."""
        message = bytes(message)
        return (b"\x25\x01" + bytes((len(message) & 0xFF,
                ctrl & 0xFF, init_const & 0xFF)) + message)

    # --- control / setup (reply = single 'U' = 0x55 ack) ------------------
    @classmethod
    def open_can_3010(cls, config_body):
        """CAN open/config - normally emitted inside the cable's own AM_OpenCan,
        exposed here for completeness. `config_body` = the 0x16 bytes after the
        30 10 header (SJA1000 bitrate/filter + cfgByte9/cfgByte10). Acked 'U'."""
        return b"\x30\x10" + bytes(config_body)

    @staticmethod
    def set_cf_separation_3012(value):
        "Consecutive-frame separation time (firmware XDATA 0x0D94). Acked 'U'."
        return bytes((0x30, 0x12, value & 0xFF))

    @staticmethod
    def set_fc_template_3016(stmin=0, block_size=0, flow_status=0, pad=0x00):
        """Flow-control template the cable sends to the ECU after an ECU First Frame
        (30 16 + 8 bytes; modes 2/3/7/8/9 send 3 or 8 of them). The template is an ISO-TP
        FC frame `[0x30|FS][BS][STmin]` padded to 8. THE ECU PACES ITS RESPONSE CONSECUTIVE
        FRAMES BY THIS STmin - the firmware default is slow (~5ms/CF, i.e. ~5.5ms * every 7
        bytes), so STmin=0 + BS=0 (send all, no inter-frame gap) turns a ~28-minute 2MB dump
        into the ~80s CAN-bandwidth floor. FS=0 = ClearToSend. Acked 'U'."""
        fc = bytes(((0x30 | (flow_status & 0x0F)) & 0xFF, block_size & 0xFF, stmin & 0xFF))
        return b"\x30\x16" + fc + bytes((pad & 0xFF,)) * (8 - len(fc))

    @staticmethod
    def set_transport_mode_3018(mode):
        "Set the transport mode (as config byte 23 of 30 10). Acked 'U'."
        return bytes((0x30, 0x18, mode & 0xFF))

    @staticmethod
    def close_3009():
        "Close the channel (If_Close). Acked 'U'."
        return bytes((0x30, 0x09))

    @staticmethod
    def finish_300A():
        "Finish / tear down (If_Finish). Acked 'U'."
        return bytes((0x30, 0x0A))

    # --- K-line message helper (the payload for send_2502 / kwp_init_2501) -
    @staticmethod
    def kwp_message(service, target, source, fmt=None):
        """Assemble the KWP2000 message that goes INSIDE send_2502 / kwp_init_2501
        on a K-line channel: [fmt][target][source][service...]. `fmt` defaults to
        0x80 | len (length-in-format-byte, KWP2000 'with address' header). The
        trailing KWP checksum is added by the cable/ECU on the wire - the DLL
        only verifies it on read - so it is NOT included here."""
        service = bytes(service)
        if fmt is None:
            fmt = 0x80 | (len(service) & 0x3F)
        return bytes((fmt & 0xFF, target & 0xFF, source & 0xFF)) + service

class MPPSCable(ECU_DLL_IO, Cable):
    decoder_cls = MppsCanDecoder        # trace decoder for the AMT in-band protocol

    def __init__(self, render_cb):
        Cable.__init__(self, render_cb)  # builds self.tracer (with our decoder) first,
                                         # so _load() can route its messages
        self.dev = AmtDevice()
        self.dll = None
        self.dll_name = None
        self.opened = False
        # True once an in-band command goes unacked: the firmware is hung in its CAN
        # send wait (see _read_ack) and only a replug recovers it.
        self.unresponsive = False
        self.last_channel = None     # "CAN" / "KLine": the last channel a driver opened
        # The transport of the currently open CAN channel (set by open_can). read()/
        # write() frame per this: the firmware does the segmentation, so we only add
        # the 30 11 opcode and, for ISO-TP, the leading length byte.
        self._transport: CANTransportMode | None = None
        self._load()


    ### Public Generic Cable API (Class Cable) ###
    ##############################################

    def open_can(self,
        baud: int,          # bps
        tpMode: CANTransportMode,
        rx_id: int,         # RX arbitration id (id we receive on, 11/29 bit)
        tx_id: int,         # TX arbitration id (id we send on, 11/29 bit)
        delay: int = 0x0A,          # post-open SetDelay (24 xx) - firmware send timer
        cf_separation: int = 0x02,  # consecutive-frame separation (30 12 xx) - OUR tx pacing only
        fc_stmin: int | None = None,  # None = keep firmware default FC template; int = send 30 16 with
                                      # this STmin (0 = ECU bursts its response CFs - big bulk-read speedup)
    ) -> None:
        mode = _mpps_mode(tpMode)      # ValueError if the firmware has no such mode

        customBtr = 0
        match baud:
            case 10000:
                bitrateIndex = 1
            case 20000:
                bitrateIndex = 2
            case 50000:
                bitrateIndex = 3
            case 100000:
                bitrateIndex = 4
            case 125000:
                bitrateIndex = 5
            case 250000:
                bitrateIndex = 6
            case 500000:
                bitrateIndex = 7
            case 800000:
                bitrateIndex = 8
            case 1000000:
                bitrateIndex = 9
            case _:
                if self.dll_name.startswith("Ap01") or self.dll_name.startswith("Ap02"):
                    customBtr = (((500000 // baud) - 1) << 8) | 0x1C
                elif self.dll_name.startswith("Ap03"):
                    customBtr = (0x1C << 8) | ((1_500_000 // baud) - 1)
                else:
                    customBtr = 0

        # idMode: 29-bit ids need 1, 11-bit need 0 (matches what the ECU drivers
        # pass). The transport mode goes in byte 23 (`mode`); cfg_b22 stays 0.
        id_mode = 1 if (rx_id > 0x7FF or tx_id > 0x7FF) else 0
        if not self.AM_OpenCan(
            rx_id = rx_id,
            tx_id = tx_id,
            bitrateIndex = bitrateIndex,
            customBtr = customBtr,
            idMode = id_mode,
            cfg_b22 = 0,
            mode = mode,
        ):
            raise RuntimeError(
                f"open CAN failed (rx={rx_id:#x} tx={tx_id:#x} {tpMode}, {baud} bps)")
        self._transport = tpMode         # read()/write() frame per this
        # Can_Open_Ids follows the open with SetDelay (24 xx) then the consecutive-
        # frame separation (30 12 xx); replicate so each open matches the MPPS trace.
        self.SetDelay(delay)
        self._command_acked(TXCANFrame.set_cf_separation_3012(cf_separation))
        # Override the firmware's default flow-control template so the ECU doesn't pace its
        # response consecutive frames (the ~5ms/CF default = a ~28-min 2MB read). Opt-in: only
        # when a driver asks (e.g. the 8DS bulk RAM read), so other drivers keep stock behaviour.
        if fc_stmin is not None:
            self._command_acked(TXCANFrame.set_fc_template_3016(stmin=fc_stmin))
    def close_can(self) -> None:
        """Tear the CAN channel down, symmetric to AM_OpenCan (which opens with the
        30 10 config + 30 09 activate): send StopCan (30 01) then Finish (30 0a), each
        acked 'U' - exactly the sequence F011 emits at end-of-op. Best-effort: a
        missing ack (no ECU / already torn down) is ignored. NOT AM_Reset, whose
        0x8000 erases the application header and leaves the cable in its
        bootloader (see AM_Reset)."""
        for op in (opcodes.STOP_CAN, opcodes.FINISH):
            try:
                self.CleanBusy()
                self.AM_Write(op)
                self._read_ack()         # consume the 'U' ack (or nothing)
            except Exception as e:       # noqa: BLE001 - teardown must never raise
                self.tracer.string(f"CAN teardown {op.hex()} failed: {e!r}", TraceLevel.DEBUG)
        self.opened = False

    def open_kline(self,
        baud: int,          # bps
        dataBits: int,
        parity: int,
        stopBits: int,
        target: int = 0x00,
        source: int = 0x00,
        *,
        init_const: int = 0x19,
        read_first_timeout: float = 0.6,
        read_idle_gap: float = 0.04,
        read_max_total: float = 1.5,
    ) -> bool:
        # No AM_SetKeys here: it stores the C8051 flash keys and has no K-line effect.
        # ECU drivers (F010) have no SetKeys host callback, and genuine MPPS sends it
        # only for the bootloader re-flash - so K-line never arms flash erase/write.
        result = self.AM_SetChars(dataBits, parity, stopBits) # not necessary (F010)
        self.AM_SetBaud(baud) # normally called by the ECU DLL direct
        self.opened = "KLine"        # label tracing + route teardown (was missing)
        self.last_channel = "KLine"
        self._transport = None       # K-line is not an ISO-TP/CAN transport
        # K-line addressing + reply timing + fast-init pulse, used by write()/read()/
        # kline_start_comm so the protocol layer above moves plain service bytes.
        self._kl_target = target & 0xFF
        self._kl_source = source & 0xFF
        self._kl_init_const = init_const & 0xFF
        self._kl_read = (read_first_timeout, read_idle_gap, read_max_total)
        return result

    def _kline_frame(self, service: bytes) -> bytes:
        """Build the KWP2000 'with address' message for a K-line send: [0x80|len][target]
        [source] <service...>. The cable firmware appends the checksum on the wire, so it is
        not added here (mirrors kwp_message); target/source come from open_kline."""
        service = bytes(service)
        fmt = 0x80 | (len(service) & 0x3F)
        return bytes((fmt, self._kl_target, self._kl_source)) + service

    @staticmethod
    def _kline_strip(raw: bytes | None) -> bytes | None:
        """Strip the ISO 14230 header + trailing checksum off a K-line reply, returning the
        service bytes (what read() hands up, mirroring the ISO-TP payload on CAN). Drops any
        leading fast-init wake nulls. Returns None on no reply, b"" on an empty frame."""
        if not raw:
            return None
        raw = raw.lstrip(b"\x00")        # fast-init wake-pulse framing nulls
        if len(raw) < 4:
            return b"" if not raw else bytes(raw)
        fmt = raw[0]
        hdr = 3 if (fmt & 0xC0) else 1   # address present (0x80/0xC0) -> Fmt + Tgt + Src
        n = fmt & 0x3F
        if n == 0:                       # length in a separate byte after the header
            n = raw[hdr]
            hdr += 1
        return bytes(raw[hdr:hdr + n])
    def close_kline(self) -> None:
        # K-line has NO bus teardown command: F010 ReadEcu/WriteEcu send no stop or
        # finish opcode (its init-failure cleanup FUN_00405f0c just frees a buffer,
        # not a bus command). The cable's K-line config (baud / chars) is
        # re-applied on the next open, so simply mark the channel closed. The 30-class
        # opcodes are CAN-only and must not be sent here. NOT AM_Reset (bootloader).
        self.opened = False

    def write(self, message: bytes) -> int:
        """Send one application message on the open CAN channel, framed per the
        transport open_can set. The firmware does the ISO-TP/VW-TP segmentation; we
        add only the 30 11 opcode and, for ISO-TP, the leading length byte that tells
        the firmware the payload size (Uds_Request in the stock F011.dll). Flushes any
        stale RX first, exactly as the DLL's CleanBusy does before every send.

        ISO-TP / VW-TP : `message` is a whole payload (e.g. a UDS service).
        RAW            : `message` is one CAN frame's data; the cable acks it 'U'
                         and the ECU's reply (if any) is a separate read()."""
        message = bytes(message)
        if self.opened == "KLine":
            # K-line: `message` is plain service bytes; wrap in the KWP header (addressing
            # from open_kline) + 25 02 (firmware appends the checksum). No 'U' ack - the
            # reply is the ECU's framed response, read via read().
            self.CleanBusy()
            self.AM_Write(TXCANFrame.send_2502(self._kline_frame(message)))
            return len(message)
        tp = self._transport
        self.CleanBusy()
        if tp is not None and tp.transport is CANTransport.RAW:
            self.AM_Write(TXCANFrame.send_can_3011(message))
            ack = self._read_ack()                      # cable 'U'; marks hung on miss
            return len(message) if ack and ack[0] == opcodes.ACK_U else 0
        # ISO-TP (and anything else the firmware segments): prepend the length byte.
        if len(message) > 0xFF:
            raise ValueError("message too long for the 8-bit ISO-TP length byte")
        self.AM_Write(TXCANFrame.send_can_3011(bytes((len(message),)) + message))
        return len(message)

    RAW_FRAME_LEN = 8    # the ECU's boot-mode reply is one fixed 8-byte CAN frame

    def read(self, timeout: float | None = None) -> bytes | None:
        """Return the next response, or None if nothing arrives in time. In ISO-TP the
        cable replies as [length][payload] and a 0x7F..0x78 "response pending" is
        waited out (Uds_ReadResponse); in RAW (boot) mode the reply is one fixed 8-byte
        frame (ff/01 <status> <data...>), NOT length-prefixed. A total silence (an
        unplugged / unacked ECU, which hangs the firmware) returns None and sets
        self.unresponsive - the uniform "no response" every caller handles the same."""
        if self.opened == "KLine":
            # K-line: no cable length-framing - accumulate until the bus goes idle, then
            # strip the KWP header/checksum so the caller gets plain service bytes (like the
            # ISO-TP payload on CAN). A 7F..78 "response pending" is waited out, as on CAN.
            first = timeout if timeout else self._kl_read[0]
            while True:
                stripped = self._kline_strip(self.read_kline(first, *self._kl_read[1:]))
                if stripped is not None and len(stripped) >= 3 \
                        and stripped[0] == 0x7F and stripped[2] == 0x78:
                    continue                     # negative "response pending": keep waiting
                return stripped
        timeout_ms = int(timeout * 1000) if timeout else DEFAULT_READ_TIMEOUT_MS
        deadline = time.monotonic() + timeout_ms / 1000.0
        if self._transport is not None and self._transport.transport is CANTransport.RAW:
            return self._await_read(self.RAW_FRAME_LEN, deadline, mark_hung=True)
        while True:
            head = self._await_read(1, deadline, mark_hung=True)   # length byte
            if head is None:
                return None
            length = head[0]
            if length in (0x00, 0x80):          # leading sentinel: real length follows
                head = self._await_read(1, deadline, mark_hung=True)
                if head is None:
                    return None
                length = head[0]
            if length == 0:
                return b""
            payload = self._await_read(length, deadline, mark_hung=False)
            if payload is None:
                return None
            if len(payload) >= 3 and payload[0] == 0x7F and payload[2] == 0x78:
                continue                        # negative "response pending": keep waiting
            return payload

    def _await_read(self, n: int, deadline: float, mark_hung: bool) -> bytes | None:
        """Wait until the RX queue holds >= n bytes (or `deadline`), then read them;
        None on timeout. Polls the queue rather than a bare AM_Read, which would block
        for the driver's ~5 s timeout; a timeout with mark_hung flags the firmware
        unresponsive (the CAN no-ack hang - replug only)."""
        while self.AM_GetQueue() < n:
            if time.monotonic() >= deadline:
                self.tracer.string(f"read: no reply ({n} bytes) before timeout",
                                   TraceLevel.DEBUG)
                if mark_hung:
                    self.unresponsive = True
                return None
            time.sleep(0.001)
        return self.AM_Read(n)

    def read_kline(self,
        first_timeout: float = 0.6,   # s to wait for the FIRST byte (covers fast-init wake ~50ms
                                      #   + ECU P2 response time; generous for a slow init too)
        idle_gap: float = 0.04,       # s of RX silence that marks the frame complete (10400 baud ->
                                      #   ~1ms/byte, so 40ms with no new byte = end of message)
        max_total: float = 1.5,       # s hard cap on the whole accumulate
    ) -> bytes:
        """Read one K-line response by ACCUMULATING bytes until the bus goes idle.

        Unlike CAN (ISO-TP, length-prefixed by the cable), a K-line KWP frame arrives as raw
        bytes with no length framing from the cable, at ~1ms/byte, and only AFTER the cable has
        done the half-duplex init/send. A bare AM_Read() reads the USB queue immediately and
        returns nothing. So: wait up to `first_timeout` for the first byte, then drain the queue
        until `idle_gap` of silence (or `max_total`). Returns all bytes received (b"" if none).
        The caller strips the KWP header/checksum (see the 8DS driver's _kwp_strip)."""
        start = time.monotonic()
        while self.AM_GetQueue() == 0:                       # wait for the first byte to land
            if time.monotonic() - start > first_timeout:
                return b""
            time.sleep(0.002)
        buf = bytearray()
        last = time.monotonic()
        while True:
            n = self.AM_GetQueue()
            if n:
                buf += self.AM_Read(n)
                last = time.monotonic()
            elif (time.monotonic() - last > idle_gap        # frame complete (RX idle)
                  or time.monotonic() - start > max_total): # or safety cap
                break
            else:
                time.sleep(0.002)
        return bytes(buf)

    def kline_fast_init(self, message: bytes,
                        init_const: int | None = None) -> bytes | None:
        "K-line fast-init wake pulse + send `message` (25 01). See Cable.kline_fast_init."
        ic = self._kl_init_const if init_const is None else (init_const & 0xFF)
        self.CleanBusy()
        self.AM_Write(TXCANFrame.kwp_init_2501(self._kline_frame(bytes(message)), init_const=ic))
        raw = self.read_kline(*self._kl_read)
        self.tracer.string(f"kline_fast_init raw rx: {raw.hex(' ') if raw else '(none)'}",
                           TraceLevel.INFO)
        return self._kline_strip(raw)

    def read_queue_len(self) -> int:
        return self.AM_GetQueue()

    def empty_read_queue(self) -> bool:
        "Byte-level RX flush (not a message read): the cable's CleanBusy."
        return bool(self.CleanBusy())

    def get_volts(self) -> float:
        return self.AM_GetVolts()
    def unload(self) -> None:
        # Close any open channel cleanly (in-band), THEN release the USB handle.
        # The release always runs: after a reset or unplug the in-band steps fail
        # on the stale handle, and the driver must still be closed and freed.
        try:
            if self.unresponsive:
                pass                     # hung firmware: send nothing, just release
            elif self.opened == "CAN":
                self.close_can()
            elif self.opened == "KLine":
                self.close_kline()
            if self._loaded and not self.unresponsive:
                self.empty_read_queue()  # parent method
        except Exception as e:           # noqa: BLE001
            self.tracer.string(f"unload: {e!r}", TraceLevel.DEBUG)
        finally:
            self.opened = False
            self._unload()


    ### Public MPPS Cable API (Class ECU_DLL_IO) ###
    ################################################

    def WriteData(self, length: int, buf: int) -> int:
        try:
            data = ctypes.string_at(buf, length)
            write_len = self.AM_Write(data)
            return 1 if write_len == length else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def ReadPort(self, timeout_ms: int, err_out: int) -> int:
        # Read ONE byte; return it. On timeout/failure write 1 to *err_out (a
        # DWORD) and return 0xFF (0x00 is a legal byte, so 0 can't mean error).
        # Honour the DLL's timeout by polling the RX queue first: a bare AM_Read
        # blocks for the driver's own (~5 s) read timeout instead, which made every
        # unanswered request 10x slower than the ECU driver intended.
        try:
            if err_out:
                ctypes.c_uint32.from_address(err_out).value = 0
            timeout_ms = timeout_ms or DEFAULT_READ_TIMEOUT_MS
            deadline = time.monotonic() + timeout_ms / 1000.0
            while self.AM_GetQueue() == 0:
                if time.monotonic() >= deadline:
                    self.tracer.string(f"ReadPort: no reply in {timeout_ms} ms",
                                       TraceLevel.DEBUG)
                    if err_out:
                        ctypes.c_uint32.from_address(err_out).value = 1
                    return 0xFF
                time.sleep(0.001)
            data = self.AM_Read(1)
            if data:
                return data[0]
            if err_out:
                ctypes.c_uint32.from_address(err_out).value = 1
            return 0xFF
        except Exception as e:
            self.tracer.string(str(e))
            if err_out:
                ctypes.c_uint32.from_address(err_out).value = 1
            return 0xFF

    def ReadKwp(self, buf: int, timeout_ms: int, length: int, offset: int) -> int:
        # Read a whole `length`-byte reply. The 4th arg (the host calls it a
        # "flag") is really a byte OFFSET into buf: the host does
        #   AM_Read(buf + offset, length, &got)
        # i.e. it writes the bytes at buf+offset (leaving any header the DLL put
        # in buf[0:offset] intact). It waits until the RX queue holds >= length
        # bytes or `timeout_ms` elapses. 1 on success; on timeout/failure it
        # drops a 0xFF sentinel at buf[1] and returns 0.
        try:
            timeout_ms = timeout_ms or DEFAULT_READ_TIMEOUT_MS
            deadline = time.monotonic() + timeout_ms / 1000.0
            while self.AM_GetQueue() < length:
                if time.monotonic() >= deadline:
                    ctypes.c_uint8.from_address(buf + 1).value = 0xFF
                    return 0
                time.sleep(0.001)      # host pumps the GUI here instead
            data = self.AM_Read(length)
            if len(data) < length:
                ctypes.c_uint8.from_address(buf + 1).value = 0xFF
                return 0
            ctypes.memmove(buf + offset, data, length)
            return 1
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def OpenCan(self, rx_id: int, tx_id: int, bitrate_index: int,
                id_mode: int, cfg_b22: int, mode: int, reserved: int) -> int:  # CAN only
        # The 7 args the ECU DLL supplies: rx_id, tx_id, bitrate_index, id_mode,
        # cfg_b22, mode, reserved. arg2 is the TX arbitration id (NOT an acceptance
        # mask) - confirmed from Ap02 AM_OpenCan (0x401ed0), which writes tx_id into
        # the 0x3010 config at bytes 13-16 and rx_id into the acceptance code +
        # bytes 17-20. id_mode picks 11-bit (0) vs 29-bit (1/2); the transport mode
        # is config byte 23 (`mode`), cfg_b22 (byte 22) = 0 for F011.
        # The host OpenCan (Mpps.exe 0x41f074) forwards these 7 to AM_OpenCan
        # inserting customBtr=0 (arg4) - so we pass 0 for it below. reserved is the
        # DLL's 8th stack slot (popped, unused); AM_OpenCan supplies its own.
        # The ids are NOT in the AM_Write/AM_Read bytes; AM_OpenCan hands them to
        # the decoder (bottom AM_* level), so every open path is covered.
        try:
            return 1 if self.AM_OpenCan(rx_id, tx_id, bitrate_index,
                                        0, id_mode, cfg_b22, mode) else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SendData(self, buf: int, length: int, flag: int) -> int:   # K-line only
        # Framed send: (25 05 lenHi lenLo flag <data>), then expect a 'U' ack.
        try:
            data = ctypes.string_at(buf, length)
            frame = bytes((0x25, 0x05, (length >> 8) & 0xFF, length & 0xFF, flag & 0xFF)) + data
            self.CleanBusy()
            self.AM_Write(frame)
            # The cable acks only after clocking the whole frame out on the K-line
            # (~1 ms/byte at 10400 baud plus the SetKw71 inter-byte delay), so a
            # long block can legitimately take seconds. Allow the driver's old 5 s
            # default plus time per byte, and don't treat a miss as the CAN hang.
            ack = self._read_ack(KLINE_ACK_BASE_MS + length * KLINE_ACK_PER_BYTE_MS,
                                 mark_hung=False)
            return 1 if ack and ack[0] == 0x55 else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SetBaud(self, baud: int) -> int:                           # K-line only
        try:
            self.AM_SetBaud(baud)
            return 1
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def WriteByte(self, b: int) -> int:
        # Send a single raw byte (flush RX first, as the host does).
        try:
            self.CleanBusy()
            return 1 if self.AM_Write(bytes((b & 0xFF,))) == 1 else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SendSingle(self, b: int) -> int:
        # Single-byte framed command (25 04 bb), expect a 'U' ack.
        try:
            self.CleanBusy()
            self.AM_Write(bytes((0x25, 0x04, b & 0xFF)))
            ack = self._read_ack(KLINE_ACK_BASE_MS, mark_hung=False)
            return 1 if ack and ack[0] == 0x55 else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SetDataBits(self, a: int, b: int, c: int) -> int:
        # dataBits, parity, stopBits -> AM_SetChars.
        try:
            return 1 if self.AM_SetChars(a, b, c) else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def GetVolts(self) -> int:
        # Battery voltage. AM_GetVolts returns scaled volts; the host callback
        # hands the DLL an integer - centivolts here (exact units the DLL wants
        # are unconfirmed). 0 on error.
        try:
            return int(round(self.AM_GetVolts() * 100))
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def GetFwVer(self) -> int:
        # Cable firmware-version word, filled into dev by AM_GetDevice at load.
        # LoadDrvData rejects < 0x71c, so 0 (no cable) correctly fails the gate.
        try:
            return self.dev.fw_ver
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def DevActive(self) -> int:
        # Whether a cable is loaded/open.
        return 1 if self._loaded else 0

    def CleanBusy(self) -> int:
        # Flush the RX FIFO: drain queued bytes (<=0x1000 at a time) until empty.
        try:
            for _ in range(1000):
                n = self.AM_GetQueue()
                if n == 0:
                    return 1
                self.AM_Read(min(n, 0x1000))
            return 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    ACK_TIMEOUT_MS = 1000    # in-band command acks arrive in a few ms when healthy

    def _read_ack(self, timeout_ms: int = ACK_TIMEOUT_MS, mark_hung: bool = True) -> bytes:
        """Wait up to timeout_ms for the 1-byte reply to an in-band command; b'' if
        none. Polls the queue rather than a bare AM_Read, which would block for the
        driver's own ~5 s read timeout when the firmware has stopped answering.

        A healthy cable acks within a few ms, so a timeout marks it unresponsive.
        AmtFlash 1.08.21 hangs for good in CanTx_WaitIdle (@0x7000) when a CAN
        frame is never acked on the bus: its timeout compares an 8-bit counter
        against 2000, so it never fires, and the main loop stops serving USB."""
        deadline = time.monotonic() + timeout_ms / 1000.0
        while self.AM_GetQueue() == 0:
            if time.monotonic() >= deadline:
                self.tracer.string(f"no ack in {timeout_ms} ms", TraceLevel.DEBUG)
                if mark_hung:
                    self.unresponsive = True
                return b""
            time.sleep(0.001)
        return self.AM_Read(1)

    # Cable settings: each is an in-band command in Mpps.exe, acked 'U'.
    def _command_acked(self, cmd: bytes, flush: bool = False) -> int:
        "Send one in-band command and return 1 if the cable acks it with 'U'."
        try:
            if flush:
                self.CleanBusy()
            self.AM_Write(cmd)
            ack = self._read_ack()
            return 1 if ack and ack[0] == opcodes.ACK_U else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SetDelay(self, ms: int) -> int:
        # Mpps.exe 0x4177a0: CleanBusy, then 24 <byte> (firmware send timer 0x0D93).
        return self._command_acked(bytes((0x24, ms & 0xFF)), flush=True)

    def SetSerialDelay(self, value: int) -> int:
        # Mpps.exe 0x41ef04: 29 <hi> <lo> (firmware word 0x0D85, read back by 2C).
        return self._command_acked(bytes((0x29, (value >> 8) & 0xFF, value & 0xFF)))

    def GetSerialDelay(self) -> int:
        # Mpps.exe 0x41ef80: WriteByte(2C), then hi and lo; 0 if either read fails.
        try:
            self.WriteByte(0x2C)
            data = self.AM_Read(2)
            return (data[0] << 8) | data[1] if len(data) == 2 else 0
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def SetKw71(self, b: int) -> int:
        # Mpps.exe 0x41efd4: 23 <byte> - delay before each 25 04 K-line byte (0x0D95).
        return self._command_acked(bytes((0x23, b & 0xFF)))

    def SetLatency(self, ms: int) -> int:
        # Mpps.exe 0x41eed0: AM_SetLatencyTimer(ms).
        try:
            self.AM_SetLatencyTimer(ms & 0xFF)
            return 1
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def GetLatency(self) -> int:
        # Mpps.exe 0x41eeec reads AM_GetLatencyTimer but always returns 0xFF.
        return 0xFF

    def CheckVolts(self) -> int:
        # Mpps.exe 0x417aec: AM_GetVolts as a liveness check. 1 if it answered.
        try:
            self.AM_GetVolts()
            return 1
        except Exception as e:
            self.tracer.string(str(e))
            return 0

    def GetUserData(self) -> int:
        # Mpps.exe 0x41bb70: the dword at +0x08 of the AM_GetDevice struct.
        return int.from_bytes(bytes(self.dev)[0x08:0x0C], "little")


    ### Private API ###
    @property
    def _loaded(self):
        return self.dll

    def _load(self):
        if self._loaded:
            self.tracer.string("Cable already loaded", TraceLevel.INFO)
            return True

        # Ap01 to Ap03
        for idx in range(1, 4):
            dll_name = f"Ap{idx:02}.dll"
            dll = load_dll(dll_name)
            # MPPS writes the AES key to the struct before every call; the driver
            # consumes it to deobfuscate the licence modulus, then zeroes it, so
            # it must be re-written before each attempt.
            self.dev.aes_key = (ctypes.c_uint8 * 16)(*AES_KEY)
            if dll.AM_GetDevice(ctypes.byref(self.dev)):
                self.tracer.string(
                    f"Loaded cable ({dll_name}): dev_type=0x{self.dev.dev_type:02X} "
                    f"fw=0x{self.dev.fw_ver:04X} serial={bytes(self.dev.serial).hex()}",
                    TraceLevel.INFO,
                )
                self.dll = dll
                self.dll_name = dll_name
                # 1ms, not the 10ms default: the FTDI latency timer is how long the chip waits
                # before flushing a partial USB packet. On a request/response bus read (one 0x23 per
                # block, ~10k blocks for a 2MB dump) the response tail (<62 bytes) waits out this timer
                # EVERY round-trip, so 10ms -> ~100s of pure latency. 1ms is the safe FTDI minimum and
                # roughly halves the dump time. (genuine MPPS uses 10ms; we read far more per session.)
                self.AM_SetLatencyTimer(1)
                # Ap02 application firmware gates its bus commands on the 0x26
                # checksum flag (see checksum_unlock). Not sent to the bootloader
                # (0xAA) or to Ap03 (0x5A), whose firmware is unanalysed.
                if self.dev.dev_type == 0x55 and not self.checksum_unlock():
                    self.tracer.string(
                        "WARNING: 0x26 checksum unlock was not acknowledged - "
                        "CAN/K-line commands may get no reply."
                    )
                # 0x55 = Ap02 application, 0x5A = Ap03 application. 0xAA means the
                # cable is running its BOOTLOADER, not the app firmware - CAN/K-line
                # are unavailable and every op will fail at AM_OpenCan. Surface it
                # loudly so it isn't mistaken for a code bug.
                if self.dev.dev_type == 0xAA:
                    self.tracer.string(
                        "WARNING: cable is in BOOTLOADER mode (dev_type=0xAA), not "
                        "running the application firmware. CAN/K-line are unavailable "
                        "and every op will fail at AM_OpenCan. Needs an application "
                        "firmware re-flash (utils/mpps_cable_unbrick.py); a plain "
                        "power-cycle will NOT fix it."
                    )
                return True
            else:
                err = ctypes.get_last_error()
                # per-DLL probe failures are DEBUG-level (hidden unless tracing verbose)
                self.tracer.string(
                    f"Cable not found ({dll_name}), lasterr={err} ({ctypes.FormatError(err)})",
                    TraceLevel.DEBUG,
                )
                unload_dll(dll)
        self.tracer.string("No cable found / handshake failed")
        self.dll = None
        return False

    def _unload(self):
        unload_dll(self.dll)
        self.dll = None
        self.dll_name = None
        
    # ---- thin AM_* wrappers over the vendor exports -------------------
    # Python won't reject an out-of-range value the way C's fixed-width args
    # would (and a too-big int silently truncates in ctypes), so every wrapper
    # range-checks its args first and raises on a bad value or a dead handle.
    @staticmethod
    def _u(name, val, bits):
        "Validate an unsigned integer arg of the given bit width; return it."
        if isinstance(val, bool) or not isinstance(val, int):
            raise TypeError(f"{name} must be a non-bool int, got {val!r}")
        if not 0 <= val < (1 << bits):
            raise ValueError(f"{name}=0x{val:X} out of range for u{bits}")
        return val

    def AM_OpenCan(self,
        rx_id: int,         # uint32  - RX arbitration id -> SJA1000 acceptance code + config 17..20
        tx_id: int,         # uint32  - TX arbitration id (stamped on sends) -> config 13..16
        bitrateIndex: int,  # uint32  - 1..9 = CiA ladder (7=500k); 0=use customBtr; 0..0xC
        customBtr: int,     # uint32  - raw BTR0<<8|BTR1, only used when bitrateIndex==0
        idMode: int,        # uint32  - id width/packing: 0=11-bit, 1/2=29-bit (F011 uses 1)
        cfg_b22: int,       # uint8   - config byte 22 (F011 passes 0)
        mode: int = 0,      # uint8   - config byte 23 = firmware transport mode (F011: 2/3/6/9)
    ) -> bool:
        "Open+activate a CAN channel. True if the firmware acked ('U')."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        if self.opened == "KLine":
            raise RuntimeError("OpenCan: K-line connection already open")
        if self.opened == "CAN":
            # Re-open while open is normal: F011's ReadEcu identifies over UDS
            # (18DA10F1, ISO-TP mode 3), then calls OpenCan again with the boot ids
            # (1E394001, raw mode 6) WITHOUT a StopCan in between. Mpps.exe passes
            # every OpenCan straight to AM_OpenCan, whose 30 10 config + 30 09
            # activate simply reconfigures the running channel - so do the same.
            self.tracer.string("OpenCan: reconfiguring the open CAN channel", TraceLevel.DEBUG)
        self.opened = self.last_channel = "CAN"
        for n, v in (("rx_id", rx_id), ("tx_id", tx_id),
                     ("bitrateIndex", bitrateIndex), ("customBtr", customBtr),
                     ("idMode", idMode)):
            self._u(n, v, 32)
        self._u("cfg_b22", cfg_b22, 8)
        self._u("mode", mode, 8)
        reserved = 0 # uint32  - 8th stack slot; popped (RET 0x20) but never read
        if not 0 <= bitrateIndex <= 0xC:
            raise ValueError(f"bitrateIndex {bitrateIndex} not in 0..0xC")
        if idMode not in (0, 1, 2):
            raise ValueError(f"idMode {idMode} not in {{0, 1, 2}}")
        # Tell the tracer/decoder the channel ids + transport mode before any traffic
        # flows. Done here at the bottom AM_* level (not in the OpenCan callback) so
        # every caller is covered - the ECU OpenCan callback and open_can. The tracer
        # takes a generic CANTransportMode, so map the MPPS mode number to one.
        self.tracer.OpenCAN(rx_id, tx_id, _MPPS_MODES.get(mode, _MPPS_MODES[2]))
        ok = bool(dll.AM_OpenCan(rx_id, tx_id, bitrateIndex, customBtr,
                                 idMode, cfg_b22, mode, reserved))
        if not ok:
            self.opened = False      # not acked: no channel to close, allow a retry
        # Diagnostic: did the cable ack the channel open ('U')? If this is False the
        # ECU driver (F011 Can_Open_Ids) treats the open as failed and tears the
        # channel straight back down (StopCan/Finish) without sending any UDS.
        self.tracer.string(f"AM_OpenCan(bitrate={bitrateIndex}, idMode={idMode}, "
                           f"mode={mode}) -> {ok}", TraceLevel.DEBUG)
        return ok

    def checksum_unlock(self) -> bool:
        """
        Send the 0x26 checksum frame that unlocks the cable's bus commands.

        AmtFlash 1.08.21 (Cmd26_ChecksumUnlock @0x6A53) reads [len16][data][sum8],
        discards the data and sets an internal flag iff sum8(data) == checksum.
        The command dispatcher silently drops K-line (0x25), 0x2D and CAN (0x30)
        commands - no reply at all - unless that flag is set, so AM_OpenCan's
        internal 30 10 would time out. The flag lives in MCU RAM and survives
        host sessions until the cable resets. Returns True on the 'U' ack.
        """
        self.AM_Write(opcodes.CHECKSUM_UNLOCK)
        return self._read_ack() == bytes((opcodes.ACK_U,))

    def soft_reset(self) -> bool:
        """
        Vendor control write 0x8100: plain MCU software reset, NO flash erase.

        The safe sibling of AM_Reset (0x8000). AmtFlash 1.08.21 (vendor-write
        handler @0x2C17) completes the control request and sets RSTSRC.SWRSF; the
        application header is untouched, so the bootloader relaunches the app and
        the cable re-enumerates still in application mode (0x55). Clears all
        firmware RAM state (handshake, 0x26 unlock, open channels).

        Not exported by Ap02, so it goes through Ap02's internal Usb_Ioctl
        (AP_SYMBOLS 'usb_ioctl') with the same DWORD AM_Reset uses. Only allowed
        for an Ap02 cable in application mode - the bootloader's handling of
        0x8100 is unknown. The device handle is invalid afterwards: unload() and
        reload once the cable has re-enumerated.
        """
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        if self.dll_name != "Ap02.dll" or self.dev.dev_type != 0x55:
            raise RuntimeError("soft_reset is only verified for an Ap02 cable in "
                               "application mode (dev_type 0x55)")
        ioctl = dll.internal(AP_SYMBOLS["Ap02.dll"]["usb_ioctl"], ctypes.c_bool,
                             [wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                              ctypes.c_void_p, wintypes.DWORD,
                              ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p],
                             cdecl=True)
        code = wintypes.DWORD(0x8100)          # wIndex 0x8100, wValue 0
        returned = wintypes.DWORD(0)
        self.opened = False
        return bool(ioctl(0x222084, ctypes.byref(code), 4, None, 0,
                          ctypes.byref(returned), None))

    def AM_Reset(self) -> bool:
        """
        Vendor control write 0x8000 (IOCTL 0x222084). DESTRUCTIVE in application mode.

        Verified in the AmtFlash 1.08.21 firmware (vendor-write handler @0x2BEF):
        it loads the flash keys A5/F1, ERASES flash page 0x1E00 (the application
        header the bootloader validates) and page 0x2000 (the application's
        interrupt vector table), then software-resets the MCU. The bootloader
        finds no valid application and stays resident: dev_type 0xAA, fw 0x0708.
        This is a flash erase, so it survives power-cycles; only a re-flash
        (utils/mpps_cable_unbrick.py, or genuine MPPS) brings back 0x55.

        In bootloader mode (0xAA) the same control code just reboots the MCU,
        which launches the application if its header is valid - that is how a
        re-flash finishes.

        The firmware's sibling code 0x8100 is a plain software reset with no
        flash erase; it is not reachable through an Ap02 export.
        """
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        self.opened = False
        return bool(dll.AM_Reset())

    def AM_SetKeys(self,
        keys: int,      # uint16  - flash lock/key bytes; 0xA5F1 arms flash erase/write
    ) -> bool:
        """
        Send the 16-bit 'keys' control value (IOCTL 0x222084, index 0x0000).

        These are the C8051 FLASH lock/key bytes, not K-line keys. In AmtFlash
        1.08.21 (vendor write 0x00xx @0x2BBB) the value is stored at XDATA
        0x0C54/0x0C55, which is exactly where the flash erase/write routines load
        FLKEY from. 0xA5F1 therefore ARMS flash erase/write; genuine MPPS sends it
        only in its bootloader re-flash. Returns the control-channel success flag.
        """
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        self._u("keys", keys, 16)
        return bool(dll.AM_SetKeys(keys))

    def AM_SetBaud(self,
        baud: int,          # uint32  - K-line/serial baud (e.g. 10400 for KWP2000)
    ) -> None:
        "Set the K-line/serial UART baud rate (IOCTL 0x222104)."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        if self.opened and self.opened != "KLine":
            raise RuntimeError("AM_SetBaud: Connection already open")
        self.opened = self.last_channel = "KLine"
        self._u("baud", baud, 32)
        if baud == 0:
            raise ValueError("baud must be non-zero")
        dll.AM_SetBaud(baud)

    def AM_SetChars(self,
        dataBits: int,      # uint8   - bits per char, typically 7 or 8
        parity: int,        # uint8   - 0=none, 1=odd, 2=even
        stopBits: int,      # uint8   - 1 or 2
    ) -> bool:
        "Set K-line/serial framing (IOCTL 0x22210c). Arg order: dataBits, parity, stopBits."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        if self.opened and self.opened != "KLine":
            raise RuntimeError("AM_SetChars: Connection already open")
        self.opened = self.last_channel = "KLine"
        self._u("dataBits", dataBits, 8)
        self._u("parity", parity, 8)
        self._u("stopBits", stopBits, 8)
        return bool(dll.AM_SetChars(dataBits, parity, stopBits))

    def AM_GetVolts(self) -> float:
        "Read battery voltage: raw 2-byte reading scaled per device type."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        data = (ctypes.c_uint8 * 2)()
        if not dll.AM_GetVolts(data):
            raise RuntimeError("AM_GetVolts failed")
        reading = data[0] << 8 | data[1]
        typ = self.dev.dev_type
        if typ == 0x55:     # Ap02
            return reading / 26.63
        if typ == 0x5A:     # Ap03
            return reading / 61.81
        return 0.0          # Ap01 / unknown: no documented scale

    def AM_SetTimeOuts(self,
        readMs: int,        # uint32  - per-read timeout, milliseconds
        writeMs: int,       # uint32  - per-write timeout, milliseconds
    ) -> None:
        "Set the USB read/write timeouts. Never called, defaults left untouched"
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        self._u("readMs", readMs, 32)
        self._u("writeMs", writeMs, 32)
        dll.AM_SetTimeOuts(readMs, writeMs)

    def AM_SetLatencyTimer(self,
        ms: int = 10,            # uint8   - USB latency timer, milliseconds (1..255)
    ) -> None:
        "Set the USB latency timer. Called once on driver load, default 10ms."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        self._u("ms", ms, 8)
        dll.AM_SetLatencyTimer(ms)

    def AM_GetLatencyTimer(self) -> int:
        "Read the current USB latency timer (milliseconds). Referenced but never called."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        out = ctypes.c_uint8()
        dll.AM_GetLatencyTimer(ctypes.byref(out))
        return out.value

    def AM_Read(self,
        length: int = 0x8000, # bytes to read; DLL de-scrambles internally. 1..0x8000
    ) -> bytes:
        """Read up to `length` bytes from the cable; returns the bytes actually read.

        ISO-TP READ-LENGTH LIMIT (cable firmware, not this DLL): for the ISO-TP transport
        modes 2/3/7/8 the firmware RX reassembler (CanRx_Dispatch_ByTransportMode) reads the
        First Frame length from the LOW byte only (the 12-bit length's top nibble is dropped),
        so a reassembled message is capped at 0xFF = 255 bytes; a longer response truncates.
        Mode 9 prefixes a full 16-bit length and is not capped this way; raw mode 6 is per-frame.
        AM_Read itself buffers up to 0x8000 - the 255-byte cap is the firmware's, for modes 2/3/7/8.
        Practical effect: a service 0x23 read (response = 1 SID + N data) stays safe while N <= 0xFB
        (the ECU's own max), since 0xFB -> 252 bytes < 255."""
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        if not 1 <= length <= 0x8000:
            raise ValueError("length must be 1..0x8000 (DLL RX buffer limit)")
        buf = (ctypes.c_uint8 * length)()
        got = wintypes.DWORD(0)
        if not dll.AM_Read(ctypes.byref(buf), length, ctypes.byref(got)):
            raise RuntimeError("AM_Read failed")
        data = bytes(buf[:got.value])
        if self.opened == "KLine":
            self.tracer.KLine(data, rx=True)
        elif self.opened == "CAN":
            self.tracer.CAN(data, rx=True)
        else:
            # No channel open: cable-level command reply (e.g. the 0x26 unlock ack).
            # The cable's decoder handles every in-band command, not just CAN data.
            self.tracer.CAN(data, rx=True)
        return data

    def AM_Write(self,
        data: bytes,        # payload to send; DLL scrambles internally. len 1..0x7FF
    ) -> int:
        "Write `data` to the cable; returns the number of bytes written."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        data = bytes(data)
        if not 1 <= len(data) <= 0x7FF:
            raise ValueError("data length must be 1..2047 (DLL TX buffer limit)")
        buf = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
        put = wintypes.DWORD(0)
        if not dll.AM_Write(ctypes.byref(buf), len(data), ctypes.byref(put)):
            raise RuntimeError("AM_Write failed")
        if self.opened == "KLine":
            self.tracer.KLine(data, rx=False)
        elif self.opened == "CAN":
            self.tracer.CAN(data, rx=False)
        else:
            # No channel open: cable-level command (e.g. the 0x26 checksum unlock).
            self.tracer.CAN(data, rx=False)
        # ECU drivers tear their own CAN channel down with raw StopCan / Finish
        # frames via WriteData (not close_can), so track that here; otherwise the
        # next AM_OpenCan sees a stale "open" channel and refuses.
        if self.opened == "CAN" and data in (opcodes.STOP_CAN, opcodes.FINISH):
            self.opened = False
        return put.value

    def AM_GetQueue(self) -> int:
        "Return the number of bytes currently waiting in the RX queue."
        dll = self._loaded
        if not dll:
            raise RuntimeError("no cable loaded")
        count = wintypes.DWORD(0)
        dll.AM_GetQueue(ctypes.byref(count))
        return count.value

    # --- Passive sniffing (MPPS) ------------------------------------------
    # Firmware hooks (AmtFlash 1.08.21): transport mode 0 forwards received CAN frames raw, and
    # command 30 0D 01 turns on per-frame "frame-info + id" in that forward (CanRx_Dispatch gate
    # _2_2). So a sniff = open mode 0 + 30 0D 01 + poll AM_Read. CAN and K-line are ONE channel at
    # a time (SJA1000 vs UART), so there is no simultaneous dual-bus sniff.
    _BITRATE_INDEX = {10_000: 1, 20_000: 2, 50_000: 3, 100_000: 4, 125_000: 5,
                      250_000: 6, 500_000: 7, 800_000: 8, 1_000_000: 9}

    def sniff_can(self, baud, can_id=0, mask=0, *, extended=True, idle_timeout=None):
        """Passive CAN sniff (see Cable.sniff_can). Opens raw RX-forward mode (firmware mode 0),
        enables per-frame id forwarding (30 0D 01), then yields (arb_id, data), filtering host-side
        by (id & mask) == (can_id & mask).

        *** FIRST CUT - three things to confirm on the bench, all isolated below:
          (1) AM_OpenCan sets the SJA1000 acceptance filter to EXACT-MATCH on can_id, so a mask wider
              than one id captures ONLY can_id until a promiscuous 30 10 config (AMR = don't-care) is
              hand-crafted - FUN_CODE_24ff's mask packing isn't fully reversed yet. For the two coding
              ids, that promiscuous config is the missing piece.
          (2) the mode-0 forward framing assumed by _parse_sniff_can ('U' | id[4 BE] | dlc | data).
          (3) whether mode 0 auto-forwards RX to the host queue, or needs an activate/poll. ***"""
        bitrate = self._BITRATE_INDEX.get(baud)
        if bitrate is None:
            raise ValueError(f"unsupported CAN baud {baud}; known: {sorted(self._BITRATE_INDEX)}")
        self.checksum_unlock()                                 # CAN commands are dropped until unlocked
        if not self.AM_OpenCan(can_id, 0, bitrate, 0, 1 if extended else 0, 0, mode=0):
            raise RuntimeError("sniff_can: AM_OpenCan (raw mode 0) was not acked")
        self.AM_Write(bytes((0x30, 0x0D, 0x01)))               # enable per-frame frame-info + id
        buf = bytearray()
        last = time.monotonic()
        try:
            while True:
                n = self.AM_GetQueue()
                if n:
                    buf += self.AM_Read(min(n, 0x200))
                    last = time.monotonic()
                    for arb, data in self._parse_sniff_can(buf):
                        if (arb & mask) == (can_id & mask):
                            yield arb, data
                elif idle_timeout is not None and time.monotonic() - last > idle_timeout:
                    return
                else:
                    time.sleep(0.002)                          # don't busy-spin the USB poll
        finally:
            try:
                self.close_can()
            except Exception:
                pass

    @staticmethod
    def _parse_sniff_can(buf):
        """Pull complete raw-mode frames out of `buf` (consumed in place), yielding (arb_id, data).
        ASSUMED framing - BENCH-VERIFY against a real capture: 0x55 'U' | id[4 big-endian] | dlc |
        data[dlc]. On a malformed marker it drops one byte and resyncs; a partial tail is kept."""
        while True:
            start = buf.find(0x55)
            if start < 0:
                buf.clear()
                return
            if start:
                del buf[:start]
            if len(buf) < 6:                                   # need 'U' + id(4) + dlc
                return
            dlc = buf[5]
            if dlc > 8:                                        # bad marker (0x55 was data) -> resync
                del buf[0]
                continue
            if len(buf) < 6 + dlc:
                return                                         # wait for the rest of the frame
            arb = int.from_bytes(buf[1:5], "big")
            data = bytes(buf[6:6 + dlc])
            del buf[:6 + dlc]
            yield arb, data

    def sniff_kline(self, baud=10400, *, data_bits=8, parity=0, stop_bits=1, idle_timeout=None):
        """Passive K-line sniff (see Cable.sniff_kline): set the serial baud/framing and stream
        received bytes.

        *** FIRST CUT - bench-verify the cable forwards K-line RX passively at all: the 0x25 command
        family is built for ACTIVE KWP (fast-init then request/response), so a pure listen mode may
        not exist in the firmware. If AM_Read stays empty while the K-line is active, the cable isn't
        monitoring and this needs a firmware path we haven't found. ***"""
        if self.opened == "CAN":
            raise RuntimeError("sniff_kline: a CAN channel is open; close it first")
        self.AM_SetBaud(baud)
        self.AM_SetChars(data_bits, parity, stop_bits)
        last = time.monotonic()
        try:
            while True:
                n = self.AM_GetQueue()
                if n:
                    chunk = self.AM_Read(min(n, 0x200))
                    if chunk:
                        last = time.monotonic()
                        yield chunk
                        continue
                if idle_timeout is not None and time.monotonic() - last > idle_timeout:
                    return
                time.sleep(0.002)
        finally:
            try:
                self.close_kline()
            except Exception:
                pass

### DEBUG / TEST CODE

def test_cable():
    try:
        cable = MPPSCable(lambda rows, level: print(rows[0]))
        if cable.loaded:
            print(f"Voltage: {cable.AM_GetVolts():.1f} V")
    finally:
        cable.unload()

def list_usb(substr="VID_1C43"):
    sa = ctypes.WinDLL("setupapi", use_last_error=True)
    DIGCF_PRESENT, DIGCF_ALLCLASSES = 0x2, 0x4
    class DID(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("ClassGuid", ctypes.c_byte * 16),
                    ("DevInst", wintypes.DWORD), ("Reserved", ctypes.c_void_p)]
    sa.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    sa.SetupDiGetClassDevsW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_void_p, wintypes.DWORD]
    h = sa.SetupDiGetClassDevsW(None, None, None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
    did = DID(); did.cbSize = ctypes.sizeof(did)
    buf = ctypes.create_unicode_buffer(512)
    i, found = 0, []
    while sa.SetupDiEnumDeviceInfo(ctypes.c_void_p(h), i, ctypes.byref(did)):
        if sa.SetupDiGetDeviceInstanceIdW(ctypes.c_void_p(h), ctypes.byref(did), buf, 512, None):
            if substr.lower() in buf.value.lower():
                found.append(buf.value)
        i += 1
    sa.SetupDiDestroyDeviceInfoList(ctypes.c_void_p(h))
    for f in found:
        print("USB:", f)
    return found

# Addresses of NON-exported helpers, recovered by reverse engineering, relative
# to each DLL's own image base (0x400000). They are NOT in the export table, so
# they can only be reached by address. Keyed by filename; if a DLL is ever
# rebuilt these must be re-derived. Ap01/Ap02 share the enumerator+open but have
# different globals; Ap03's layout differs and its open is index-based.
AP_SYMBOLS = {
    "Ap01.dll": dict(count=0x401604, open=0x401644, validate=0x4020e0,
                     licence=0x402378, challenge=0x40219c, read_word=0x4018c4,
                     get_type=0x4017d4, dev_type=0x40fce0, handle=0x40d118),
    "Ap02.dll": dict(count=0x401604, open=0x401644, validate=0x402240,
                     licence=0x402418, challenge=0x4022fc, read_word=0x401934,
                     get_type=0x4017e8, dev_type=0x40fde0, handle=0x40d118,
                     usb_ioctl=0x401b48),
    "Ap03.dll": dict(count=0x401630, open_by_index=0x401674, validate=0x4025a8,
                     licence=0x402780, challenge=0x402664,
                     get_type=0x40189c, dev_type=0x40fe20, handle=0x40d13c),
}
# usb_ioctl: bool __cdecl Usb_Ioctl(code, in, inlen, out, outlen, *ret, ovl) -
# DeviceIoControl on the driver's own handle. Control channel 0x222084 takes a
# DWORD = wIndex | wValue << 16 (AM_Reset 0x8000, SetMode 0x5000+n, SetKeys).
# read_word: EEPROM word reader, __cdecl(int offset, void *out2) -> bool;
# reads 2 bytes at EEPROM[0x4000 + offset] via IOCTL 0x222080. Ap03 reads the
# licence block differently, so it has no read_word entry.

def diagnose(dll_name="Ap02.dll"):
    """Probe a cable DLL's enumerate/open path to localise detection failures.
    Reaches the non-exported helpers by address via AP_SYMBOLS + LoadedDll.internal."""
    sym = AP_SYMBOLS.get(dll_name)
    if sym is None:
        raise KeyError(f"no symbol table for {dll_name!r}")
    dll = load_dll(dll_name)
    try:
        count = dll.internal(sym["count"], ctypes.c_int)()   # __stdcall(void)->int
        print(f"  {dll_name}: Usb_CountDevices -> {count},", end="")
        if count > 0 and "open" in sym:                      # Ap01 / Ap02
            opened = dll.internal(sym["open"], ctypes.c_int)()
            print(f"  open -> {bool(opened)}  dev_type=0x{dll.read(sym['dev_type'], 1)[0]:02X}")
            if opened:
                # dump the raw encrypted licence straight from EEPROM (same IOCTL
                # family `open` used) - splits a read problem from a crypto problem
                if "read_word" in sym:
                    read_word = dll.internal(sym["read_word"], ctypes.c_int,
                                             [ctypes.c_int, ctypes.c_void_p], cdecl=True)
                    raw = (ctypes.c_uint8 * 0x80)()
                    r0 = read_word(0, ctypes.byref(raw))     # one read first, for safety
                    print(f"  EEPROM[0] read -> {bool(r0)} first2={bytes(raw[:2]).hex()}")
                    if r0:
                        for off in range(0, 0x80, 2):
                            read_word(off, ctypes.byref(raw, off))
                        print("  raw licence:", bytes(raw).hex(' '))
                # split validate into its two halves to see which one fails
                buf = (ctypes.c_uint8 * 0x38)()
                lic = dll.internal(sym["licence"], ctypes.c_int,
                                   [ctypes.c_void_p], cdecl=True)(buf)
                print(f"  ReadAndCheckLicence -> {bool(lic)}")
                print(f"    decrypted record: {bytes(buf)[:0x16].hex(' ')}")
                if lic:
                    chal = dll.internal(sym["challenge"], ctypes.c_int)()
                    print(f"  ChallengeResponse -> {bool(chal)}")
        elif count > 0:                                      # Ap03 (index-based open)
            print("  (Ap03 open is index-based - not auto-probed)")
    finally:
        try:
            dll.AM_CloseDev()                                # release exclusive handle
        except Exception:
            pass
        dll.free()

def diagnose_all():
    for name in ("Ap01.dll", "Ap02.dll", "Ap03.dll"):
        diagnose(name)

def probe_modexp(dll_name="Ap02.dll", key=AES_KEY):
    """Call the PKCS#1 v1.5 RSA-verify (FUN_00402968 @0x402968) directly with the
    real EEPROM ciphertext + the embedded modulus, and print its return code.
    rc: 0 = ok (out holds the record), 0x406 = length, 0x401 = bad padding,
    anything else = the inner bignum modexp (0x402ab0) errored."""
    sym = AP_SYMBOLS[dll_name]
    dll = load_dll(dll_name)
    try:
        if not dll.internal(sym["count"], ctypes.c_int)():
            print("no device"); return
        if not dll.internal(sym["open"], ctypes.c_int)():
            print("open failed"); return
        read_word = dll.internal(sym["read_word"], ctypes.c_int,
                                 [ctypes.c_int, ctypes.c_void_p], cdecl=True)
        ct = (ctypes.c_uint8 * 0x80)()
        for off in range(0, 0x80, 2):
            read_word(off, ctypes.byref(ct, off))
        # the real modulus is AES-deobfuscated from 0x40d152 by FUN_004037a0
        # (key = 16 zero bytes). Use the DLL's own AES so there's no impl risk.
        # Expected fingerprint: first4=1b089 02e ... last4=ac c2 aa 1b
        mcopy = (ctypes.c_uint8 * 0x80)()
        ctypes.memmove(mcopy, dll.at(0x40d152), 0x80)
        kbuf = (ctypes.c_uint8 * 0x10)(*key)
        dll.internal(0x4037a0, None,
                     [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p],
                     cdecl=True)(mcopy, 0x80, kbuf)
        print("  deob modulus: first4", bytes(mcopy[:4]).hex(),
              "last4", bytes(mcopy[-4:]).hex())
        # use the DEOBFUSCATED modulus (mcopy) - the raw .data is still encrypted
        mod = mcopy
        # key blob exactly as FUN_00402628 builds it:
        #   [u16 bitlen=0x400][modulus @ +2][exponent byte 3 @ +0x101]
        blob = (ctypes.c_uint8 * 0x102)()
        blob[0], blob[1] = 0x00, 0x04          # 0x400 little-endian
        ctypes.memmove(ctypes.byref(blob, 2), mod, 0x80)
        blob[0x101] = 3
        out = (ctypes.c_uint8 * 0x100)()
        outlen = ctypes.c_uint32(0)
        scratch = (ctypes.c_uint8 * 0x40)()
        modexp = dll.internal(0x402968, ctypes.c_int,
                              [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                               ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p], cdecl=True)
        rc = modexp(out, ctypes.byref(outlen), ct, 0x80, blob, scratch)
        print(f"modexp rc=0x{rc & 0xffffffff:X}  outlen={outlen.value}")
        print("  out head:", bytes(out)[:32].hex(' '))
        print("  out tail:", bytes(out)[0x70:0x80].hex(' '))
    finally:
        try:
            dll.AM_CloseDev()
        except Exception:
            pass
        dll.free()
