"""
Suzuki_Marelli_8DS - Marelli 8DS.P3 ECU (Suzuki Swift 1.3 DDiS).

Supported sessions:
The only supported sessions are default and 0x85 from startup

Capture evidence (read-only CAN sniff, 2026-11-12)
--------------------------------------------------
A passive full-bus CAN sniff (CANable/Candlelight, 500 kbaud) of a generic diagnostic +
service scan tool talking to THIS 8DS on the car.

 * Diag channel = 0x7E0 (tester) / 0x7E8 (ECU), 11-bit ISO-TP, 500 kbaud. Matches
   DIAG_TX/DIAG_RX. The only non-broadcast IDs on the bus - no boot channel observed.
 * Protocol = KWP2000 over CAN (confirms kwp=True). TesterPresent is the bare byte 0x3E
   -> 0x7E (no sub-function). Services used: 1A (ReadEcuIdent), 18 (readDTCByStatus),
   12 (readFreezeFrame), 21 (readDataByLocalId), 30 (ioControlByLocalId).
 * NO diagnostic session: StartDiagnosticSession 10 81 AND 10 C0 both -> 7F 10 12
   (subFunctionNotSupported), every time. The ECU serves everything in its power-on
   default with only bare-3E keep-alive. => correct NOT to attempt any 10 xx session.
 * NO SecurityAccess (0x27) in the capture - even the DPF actuator control ran without it.
   (The 27 seed/key is now recovered from the firmware instead; see read().)
 * NO boot/programming traffic at all. This capture gives ZERO reference for boot entry - but
   read() is possible without it (service 0x23 reads RAM directly after 27). write() is stubbed
   (NotImplementedError), pending a from-scratch rebuild on the firmware 0x34/0x36/0x3D handlers.

 * Identify record IDs this ECU actually answers (service 0x1A), with real payloads:
     0x8E -> ASCII "33920-60P0"   (part number; matches DRIVER.part_numbers 33920-60P01)
     0x8A -> ASCII "33920-60P0*"  (part number + variant marker)
     0x90 -> ASCII, 19 bytes, all '0' on this car (VIN field, blank/unprogrammed)
     0x8D -> 00 01                (2-byte id)
   NB 0x8E/0x8A/0x8D are new ids (first seen in the sniff). Combined with our own
   identify trace - which confirmed 0x90 (VIN), 0x99 (programming date 2013-06-27),
   0x92/0x97 (supported but FF filler) and 0xC1/0x96 (not supported, 7F) - IDENT_IDS below
   is now fully hardware-verified. 0x8A/0x8D exact meanings are still to be confirmed.

 * DTCs (service 18 00 FF00 -> 58 <count> + 3-byte records): 12 stored. The two codes we
   added to suzuki_codes.txt are CONFIRMED PRESENT on this ECU: P1642 and P1645, both
   status 0x60 (present at time of request, MIL off). Others incl. P0409/P0190/P0120/
   P0220/P2081 (0xE0, present, MIL on) and P0504 (0x60). Status is the ISO 14230-3 field
   layout (dtc.decode_status kwp=True), not the UDS bitfield.
   This verifies the CODES exist (a bus sniff carries no text, so the descriptions came
   separately): P1642/P1645 are the Suzuki immobilizer-comms codes, now set + verified in
   suzuki_codes.txt. The P0* codes seen are standard SAE, already in the generic DB.

 * Service functions (prototyped below as dpf_* - service 0x30 ioControlByLocalId):
   local id 0x72 (DPF regeneration) -> 7F 30 22 (conditionsNotCorrect, engine not ready);
   local id 0x74 (DPF init/replace) -> 70 74 08 (OK).

 * Live data (prototyped below as live_data() - service 0x21 readDataByLocalIdentifier):
   the scan tool polled record local-ids 0x50, 0x51, 0x52, 0x53, 0x55 in a repeating loop
   (0x54 was NOT polled). Each answers 61 <id> <block> as a multiframe ISO-TP response;
   the observed block lengths are fixed per id (9/56/46/74/104 payload bytes - see
   LIVE_DATA_IDS). The bus sniff carries no decoded labels (the tool decodes internally),
   and re-reads of the same id differ in a few bytes (confirming they are live values), so
   the prototype returns the RAW block per id; the physical field map is still TODO.

 * Also seen but not yet prototyped: 0x12 freeze-frame enumerated 00..0C (each tagged with
   its DTC).

"""
from __future__ import annotations
from contextlib import contextmanager
import time

from .base import Application, EcuDriver

# Protocol library (cable-agnostic): the driver is a thin "list of protocol steps" over the
# standard UDS/KWP services in protocol.uds (SecurityAccess, ReadMemoryByAddress, ident, 3E).
from ...protocol import transport as tp
from ...protocol.uds import UdsClient, UdsError
from ...protocol.kwp import KwpClient               # KWP2000-over-K-line client (read() flash path)
from ...diagnostics import did, dtc, suzuki
from ...programming.marelli import key_8ds_2byte     # 8DS 2-byte SecurityAccess key (firmware @0x4788)
from ...programming.marelli import key_lvl01_alt     # 4-byte Lehmer SA key = the mode-0 key (FUN_00004548)
from ...programming.marelli import key_mode5         # 4-byte level-5 "mode 5" SA key (Kwp_SA_CalcKey_Level5 @0x4718)
from ...programming.marelli import key_mode0_6round  # 4-byte seed/key programming alg
from ...programming.marelli import dl_scramble_8ds    # pre-scramble for the 0x34/0x36 download (fmt 0x0F)
from ...checksum.python import marelli_8 as checksum  # MM8 calibration checksum fix (write_calib)
from ...utils.tracer import TraceLevel

# -- CAN identity -------------------------------------------------------------
BAUD = 500_000
# 11-bit standard OBD addressing (matches the Suzuki/Opel 6-series; contrast F011's 29-bit ids).
DIAG_TX, DIAG_RX = 0x7E0, 0x7E8                     # tester / ECU, 11-bit ISO-TP
BOOT_TX, BOOT_RX = 0x1ee10c1b, 0x1ee10c1a           # Mode0 / boot mode 29-bit IDs
PROG_TX, PROG_RX = 0x628, 0x629                     # Mode5 cmd: ECU RX=0x628 (TX), ECU TX=0x629 (RX)
                                                    # per FUN_00013d1c nibble 3 (bbc=RX 0x628, bcc=TX 0x629)

# -- SecurityAccess L1 config (service 0x27) ----------------------------------
# HARDWARE-OBSERVED on the 8DS (2026-11-15):
#   01 3E            -> 7E                 TesterPresent accepted
#   02 27 01         -> 67 01 51 42        SecurityAccess L1 SUPPORTED; seed = 0x5142 (2 BYTES)
# The seed->key is now SOLVED from the 8DS firmware itself (S13_9DE0.ori): the service 0x27
# handler kwp_sid_27 (@0x10BC8) selects a 2-byte seed when (*(u8)(_DAT_40000cb4+0x9d)&0xf)==3
# (the 8DS's config) and computes the expected key with Kwp_SecurityAccess_CalcKey_8DS_2byte
# (@0x4788) - reimplemented as programming.marelli.key_8ds_2byte. VERIFIED: key_8ds_2byte(0x5142)
# = 0x7492, so the on-car 67 01 51 42 is answered by 27 02 74 92. (This is the SAME routine as the
# 8F3 firmware @0x47B4 - the 8DS is the 8F3 codebase configured 2-byte. key_603/key_lvl09 were the
# wrong-width donor guesses and are dropped.) The key is firmware-verified, but a wrong key
# would burn a retry-counter attempt; the firmware has a 0x36/0x37 lockout path.
SEC_LEVEL_1    = 0x01                                 # requestSeed sub-function (sendKey = level+1 = 0x02)
SEED_LEN_8DS = 2                                    # firmware seed/key width (bytes) - the mode-3 width


# -- Memory read via KWP service 0x23 (ReadMemoryByAddress), over CAN ---------------
# kwp_sid_23 @0x11B04: gate = SecurityAccess unlocked (+0xEA, set by a good 27 02) -> else 7F 23 22; also
# +0xB7==1 (normal comms), NOT a diagnostic session. Request 23 <addr:3 BE> <len:1> -> 63 <data...> (no
# address echo), len < 0xFC (firmware max 0xFB).
# ADDRESS REALITY (settled from the firmware, NOT physical flash): the 0x23 request address is only 3
# bytes, so over CAN it can address ONLY the effective range addr+len < 0x200000. That is the CPU's
# effective/MMU space - mostly 0xFF (unmapped) with internal SRAM aliased into the low addresses - NOT
# the physical flash. Physical flash read-out over CAN is walled by design (anti-cloning). The handler
# also whitelists SRAM 0x40000000..0x40014000, but only for an internal 4-byte-address caller that the
# 3-byte CAN request can't reach. So _can_ram_read() dumps this whole 0..0x1FFFFF effective image (what
# we captured before) for offline inspection - including the live SRAM/config aliased at low addresses
# (e.g. the context @0x40000c40 -> effective 0xc40, kline_rx_enabled @0x40000cf8 -> effective 0xcf8, IF
# the MMU aliases SRAM there - verify in the saved image). The service lives in protocol.uds
# (UdsClient.read_memory_by_address); this driver supplies the range + block size.
FLASH_START  = 0x0
FLASH_SIZE   = 0x200000                             # 2 MB target image
EEPROM_START = 0x0                                  # TODO
EEPROM_SIZE  = 0x2000                               # 64kbit (8192 x 8bit) ST 95640WT SPI EEPROM
                                                    # 32byte page write
READ_LIMIT   = 0x1FFFFF                             # 0x23 flash bound: addr+len < 0x200000
READ_CHUNK   = 0xD0                                 # bytes per 0x23 request (see note)
TP_KEEPALIVE = 2.0                                  # seconds between TesterPresent during the dump
# READ_CHUNK bound by two confirmed limits: the ECU 0x23 handler caps a request at 0xFB data bytes,
# and the MPPS cable firmware (ISO-TP modes 2/3/7/8) reassembles at most 255 bytes per message (it
# reads only the low byte of the ISO-TP First-Frame length). 0xD0 also packs the ISO-TP response
# exactly: 0x63 SID + 0xD0 data = 209 bytes = FF(6) + 29*CF(7), i.e. 30 full CAN frames, no partial
# tail. It may go as high as 0xFB (0xFC-byte response, still < 255) at the cost of a padded last CF.

# Flash-readability probe. The firmware's compat-check (FUN_00003c14, called during 0x31/0x37) reads
# the calibration part-number string at PROBE_ADDR by a plain deref, so if 0x23 is returning REAL flash
# we should see printable part-number bytes here; if it returns the usual FF/zeros, flash is not mapped
# in this context. We test bare (after unlock) and, failing that, after the 10 93 programming session.
PROBE_ADDR   = 0x1D004A                             # calibration part-number string in flash (@0x1C0000+0x1004a)
READ_START   = 0x4000                               # skip the low 16 KB (SRAM-overlay/boot; reads FF)
SESSION_PROG = bytes((0x10, 0x84, 0x04))            # 8DS programming session 0x84 (NOT F010's 10 93, which
#                                                     the 8DS rejects 7F 10 12; kwp_sid_10 sets +0x155=0x84)


def _upload_read(uds, addr: int, length: int) -> bytes:
    """Session-0x84 upload-read: 36 23 <addr:3 BE> <len:1> -> 76 23 <addr:3> <len> <data>. Needs a
    prior 0x35 RequestUpload (sub 0x23). Returns the data bytes; raises on a bad response. `length`
    must be < 0xFA (handler cap)."""
    req = bytes((0x36, 0x23)) + addr.to_bytes(3, "big") + bytes((length & 0xFF,))
    resp = uds.request(req)
    if not resp or resp[0] != 0x76:
        raise RuntimeError(f"upload 36 23 @{addr:#08x}/{length}: "
                           f"{resp.hex() if resp else '(no reply)'}")
    data = resp[6:6 + length]                        # skip 76 23 <addr:3> <len>
    if len(data) != length:
        raise RuntimeError(f"upload 36 23 @{addr:#08x}: wanted {length}, got {len(data)}")
    return data


def _flash_probe(reader, tracer, tag) -> bool:
    """Read PROBE_ADDR via reader(addr, length) and report whether it's REAL flash (printable, not
    all FF/00) or garbage. Logs the bytes + ASCII so the part number is visible. Returns True if real."""
    try:
        data = reader(PROBE_ADDR, 0x20)
    except Exception as e:                           # noqa: BLE001
        if tracer:
            tracer.string(f"flash probe ({tag}) failed: {e!r}", TraceLevel.ERROR)
        return False
    ok = not all(b in (0x00, 0xFF) for b in data)    # real flash has content; FF/00 = not mapped
    if tracer:
        ascii_ = data.decode("latin-1", "replace").replace("\x00", ".")
        tracer.string(f"flash probe ({tag}) @{PROBE_ADDR:#08x}: {data.hex(' ')}  '{ascii_}'",
                      TraceLevel.INFO)
        tracer.string(f"flash probe ({tag}): "
                      + ("REAL FLASH - this read method works!"
                         if ok else "FF/00 - flash NOT readable this way"),
                      TraceLevel.INFO)
    return ok


# -- Live SRAM window + config/gate flag offsets (decoded by _parse_ram) --------------
# Confirmed from a full 2MB dump: over CAN, 0x23 returns the EFFECTIVE image and the ONLY mapped region is
# the internal SRAM (0x40000000..0x40014000) aliased into effective 0..0x14000 (80 KB; last non-FF byte at
# 0x13FFF). Everything 0x14000..0x1FFFFF is 0xFF (unmapped, NOT physical flash). So _can_ram_read() grabs
# just this 80 KB (seconds) instead of the useless ~30-min full sweep, and _parse_ram() decodes the live
# config. Flag offsets below are the SRAM addresses minus 0x40000000 (= their effective offset in the read).
SRAM_PHYS_BASE = 0x40000000        # SRAM physical base; effective offset = phys_addr - this
SRAM_WINDOW    = 0x14000           # 80 KB: the mapped SRAM alias (= the 0x23 handler's SRAM whitelist)
_OFF_CALIB_PTR        = 0x0CB4     # DAT_40000cb4: BE32 pointer to the calibration/config block (in SRAM)
_OFF_KLINE_RX_ENABLED = 0x0CF8     # DAT_40000cf8: 1 = K-line RX draining enabled, 0 = off (live gate result)
_OFF_FLASH_GATE_154   = 0x0D94     # ctx+0x154: 0xF1 = CAN mode-3 (flash blocked), 0x01 = K-line flash gate open
_OFF_KLINE_LEARNED    = 0x0D26     # DAT_40000d26: learned K-line target (0x10) or 0xFF (initial)
_OFF_FLASH_BASE_EC0   = 0x0EC0     # DAT_40000ec0: BE32 flash base pointer (0x1C0000 calib / 0x1E0000)
_CALIB_MODE_OFF       = 0x9D       # calib+0x9D: low nibble = ECU mode (3 = 8DS)
_CALIB_FLAGS_OFF      = 0x9E       # calib+0x9E: bit0 = K-line enable
_KLINE_ENABLE_BIT     = 0x01
# Companion I/O coprocessor "ready" handshake: 0x12345678 at 0x2007C000 - a SEPARATE region OUTSIDE the
# 0..0x1FFFFF effective image (searched the full dump: not present anywhere), so it is UNREADABLE over CAN.
_COMPANION_MAGIC_ADDR = 0x2007C000
_COMPANION_MAGIC      = 0x12345678


def _can_ram_read(cable, progress=None, *, start=0, length=SRAM_WINDOW) -> bytes:
    """Read the live SRAM window over CAN (default 0..0x14000, 80 KB) and decode its config to the trace.

    This is the ONLY mapped region 0x23 returns over CAN: internal SRAM 0x40000000..0x40014000 aliased into
    effective 0..0x14000. Above 0x14000 is unmapped 0xFF (NOT physical flash - that is walled; see read()).
    So we grab just the 80 KB (seconds) rather than the useless ~30-min full 2MB sweep, then _parse_ram()
    traces the decoded live config (ECU mode, calibration K-line-enable bit, kline_rx_enabled, the flash
    gate, ...). open_can timing is forced to ZERO + fc_stmin=0 for the fastest the ECU allows (it self-paces
    its CFs regardless, ~5ms each). Pass start/length for another slice (e.g. start=0, length=FLASH_SIZE for
    the full effective image - mostly FF, very slow)."""
    uds = UdsClient(cable, kwp=True)                              # KWP2000 dialect over CAN (bare 3E, 1A)
    tracer = getattr(cable, "tracer", None)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX,              # fast timing (fc_stmin=0 -> no FC gap,
                   delay=0, cf_separation=0, fc_stmin=0)          # though the 8DS self-paces regardless)
    out = bytearray()
    end = min(start + length, READ_LIMIT)                         # keep addr+len < 0x200000 (the 0x23 bound)
    try:
        uds.tester_present()                                      # bare 3E -> 7E
        seed = uds.security_access(SEC_LEVEL_1, key_8ds_2byte, seed_len=SEED_LEN_8DS)  # 27 01/02 -> +0xEA unlock
        if tracer:
            tracer.string(f"8DS SecurityAccess L1 unlocked: seed {seed:#06x} "
                          f"-> key {key_8ds_2byte(seed):#06x}", TraceLevel.INFO)
        addr = start
        last_tp = time.monotonic()
        while addr < end:
            n = min(READ_CHUNK, end - addr)
            out += uds.read_memory_by_address(addr, n)            # 23 <addr:3> <len:1> -> 63 <data>
            addr += n
            if progress:
                progress(addr - start, end - start)
            if time.monotonic() - last_tp > TP_KEEPALIVE:
                uds.tester_present()                              # keep the session alive
                last_tp = time.monotonic()
        data = bytes(out)
        _parse_ram(data, tracer, base=start)                     # decode the live config flags to the trace
        return data
    finally:
        cable.close_can()


def _parse_ram(data: bytes, tracer=None, base: int = 0) -> dict:
    """Decode the live 8DS config/gate flags from a RAM image (the SRAM window _can_ram_read grabs) and
    trace each value + a final K-line verdict. `data` starts at effective address `base` (0 for the default
    read). Only flags whose offset falls inside `data` are decoded; the companion handshake (0x2007C000) is
    a separate region absent from any CAN image, so it is reported as unreadable. Returns the values dict."""
    n = len(data)

    def u8(off):
        i = off - base
        return data[i] if 0 <= i < n else None

    def be32(off):
        i = off - base
        return int.from_bytes(data[i:i + 4], "big") if 0 <= i and i + 4 <= n else None

    def log(msg):
        if tracer:
            tracer.string(msg, TraceLevel.INFO)

    log("--- 8DS RAM decode (live config, SRAM 0x40000000 overlay) ---")

    # Calibration block: follow the RAM pointer, then read its mode + flags bytes.
    calib_ptr = be32(_OFF_CALIB_PTR)
    mode = flags = kline_cal_en = None
    if calib_ptr is not None and (calib_ptr & 0xFFF00000) == SRAM_PHYS_BASE:
        coff = calib_ptr - SRAM_PHYS_BASE                        # effective offset of the calib block
        mode = u8(coff + _CALIB_MODE_OFF)
        flags = u8(coff + _CALIB_FLAGS_OFF)
        if mode is not None and flags is not None:
            kline_cal_en = flags & _KLINE_ENABLE_BIT
            log(f"calib @{calib_ptr:#010x} (eff {coff:#07x}): "
                f"mode(+0x9D)={mode:#04x} (nibble {mode & 0xF}, 3=8DS)  flags(+0x9E)={flags:#04x} "
                f"(bit0 K-line-enable = {kline_cal_en})")
        else:
            log(f"calib pointer {calib_ptr:#010x} -> block outside this image; config bytes not decoded")
    elif calib_ptr is not None:
        log(f"calib pointer = {calib_ptr:#010x} (not an SRAM address; config not decoded)")

    rx_en = u8(_OFF_KLINE_RX_ENABLED)
    gate = u8(_OFF_FLASH_GATE_154)
    learned = u8(_OFF_KLINE_LEARNED)
    flash_base = be32(_OFF_FLASH_BASE_EC0)

    if rx_en is not None:
        log(f"kline_rx_enabled (0xCF8) = {rx_en:#04x}  -> K-line RX draining {'ON' if rx_en else 'OFF'}")
    if gate is not None:
        g = {0xF1: "CAN mode-3 (flash read blocked)",
             0x01: "classic KWP / K-line (flash read unlocked)"}.get(gate, "other")
        log(f"flash gate +0x154 (0xD94) = {gate:#04x}  -> {g}")
    if learned is not None:
        tag = "0x10 (ECU)" if learned == 0x10 else ("0xFF (initial)" if learned == 0xFF else "?")
        log(f"kline_learned_addr (0xD26) = {learned:#04x}  ({tag})")
    if flash_base is not None:
        log(f"flash base ptr (0xEC0) = {flash_base:#010x}  (calib base in flash)")

    # Companion handshake - not in any CAN image.
    log(f"companion magic {_COMPANION_MAGIC:#010x} @ {_COMPANION_MAGIC_ADDR:#010x}: "
        f"NOT present in this image (separate coprocessor region, unreadable over CAN)")

    # Verdict.
    reasons = []
    if kline_cal_en == 0:
        reasons.append("calibration K-line-enable bit (calib+0x9E bit0) is CLEAR")
    if rx_en == 0:
        reasons.append("kline_rx_enabled=0")
    enabled = bool(kline_cal_en) and bool(rx_en)
    log(f"=> K-LINE {'ENABLED' if enabled else 'DISABLED'}"
        + (f"  ({'; '.join(reasons)})" if reasons else ""))
    if kline_cal_en == 0:
        log("   root cause = calibration (not wiring/companion); cannot be flipped over CAN "
            "(no RAM-write service; 0x2E 3F00 config DID is mode-0/8 only). Companion gate unverifiable here.")

    return {"calib_ptr": calib_ptr, "mode": mode, "calib_flags": flags,
            "kline_cal_enable": kline_cal_en, "kline_rx_enabled": rx_en,
            "flash_gate_154": gate, "kline_learned_addr": learned, "flash_base": flash_base}


# -- K-LINE transport (bench): the classic-KWP protocol that WOULD expose flash --------
# K-LINE READ IS BLOCKED ON THE CONFIGURED 8DS (firmware-settled 2026-11-17). Over K-line the ECU runs
# classic KWP (+0x154 can be 1) which has the 36 23 upload-read that reads physical flash - the only
# in-circuit flash read path. BUT the 8DS never answers K-line: FUN_00002ed8 only enables K-line
# reception (sets kline_rx_enabled @ SRAM 0x40000cf8) when BOTH (1) the CALIBRATION K-line-enable bit is
# set - `*(calib + 0x9E) & 1 == 1`, where calib = *DAT_40000cb4 (a RAM-resident config pointer; +0x9D&0xf
# == 3 is the 8DS mode) - AND (2) the companion I/O coprocessor posts 0x12345678 at 0x2007c000. On this
# CAN-only Swift the calib bit is (almost certainly) clear, so received K-line bytes are never drained
# from the coprocessor ring (0x2007c100) into the parser -> the ECU is deaf on K-line regardless of
# wiring/ignition. And we cannot flip it over CAN: there is NO RAM-write service (kwp_sid_3D is a stub,
# kwp_sid_34/36 are flash-sector-only), and the 0x2E DID 0x3F00 config-write exists but only in the
# mode-0/8 writable-DID table, not mode 3. => in-circuit K-line enable is firmware-bolted; a full flash
# read needs bench BDM/JTAG. _kline_flash_read() below is kept for a bench where K-line IS enabled.
# Over CAN the 8DS runs "mode 3" (+0x154 == 0xF1) with NO flash read. Over K-LINE the ECU's receive
# parser (FUN_00017f74) sets +0x154 from the classic-KWP frame header, enabling the 36 23 upload-read
# (and the F010 boot path). So read() talks K-line. Only the TRANSPORT differs from the CAN version -
# the service logic (SecurityAccess key_8ds_2byte, the 36 23 upload-read, _flash_probe, the dump loop)
# is reused as-is. Addresses / init constant are KWP2000 defaults; adjust on the bench if the ECU does
# not answer the fast-init.
KLINE_BAUD    = 10400
KL_TARGET     = 0x10          # ECU K-line address. CONFIRMED by the 8DS K-line parser FUN_00017f74:
#                              target 0x10 is accepted while DAT_40000d26 == 0xFF (initial state);
#                              0x33 is the functional/broadcast address. F010 also uses 0x10.
# KL_SOURCE is the tester address, and the frame SOURCE also drives the flash-read gate. The K-line
# parser (Kwp_KLine_RxParser_SetFlashGate) does `+0x154 = <frame source>`, accepting only 0xF1 or 0x01:
#   source 0xF1 -> +0x154 = 0xF1 ("mode 3", flash read BLOCKED - same value the CAN path forces)
#   source 0x01 -> +0x154 = 0x01 (classic KWP, flash read ENABLED: 35/36 23 upload-read works)
# BUT the ECU only brings the SESSION up (fast-init StartCommunication) on the normal diagnostic
# address 0xF1 - a 0x01-sourced fast-init got no reply on the bench. So the handshake + session run on
# 0xF1 (KL_SOURCE), and 0x01 (KL_SOURCE_FLASH) is applied per-request only to the flash-read phase
# (35/36 23), where the parser flips +0x154 to 1 for exactly those frames. TODO(next): switch the
# cable source to KL_SOURCE_FLASH around the upload-read once the 0xF1 handshake is confirmed live.
KL_SOURCE       = 0xF1        # tester source for the handshake + session (the address the ECU answers)
KL_SOURCE_FLASH = 0x01        # per-request source for the flash-read phase -> sets +0x154 = 1 (gate open)
KL_INIT_CONST   = 0x19        # kwp_init_2501 init constant = fast-init 25ms low pulse (F010 uses 0x19)
# StartComm success = response service byte 0xC1 (= 0x81 + 0x40); see start_communication.


# -- Enable K-line over CAN via coding-mode re-code (PERSISTENT, BRICK-RISK - deliberate use only) -------
# The 8DS boots listening for a CAN coding handshake (CodingMode_BootEntry_SetMode0 @0x28a8) that drops it
# to MODE 0, which unlocks service 0x2E DID 0x3F00 to rewrite calib+0x9D/0x9E (incl. the K-line-enable bit0)
# and PERSIST it to EEPROM. This permanently re-codes the ECU calibration - mis-coding = brick/immobiliser -
# so it is NEVER run by read(); arm it deliberately (ARM_RECODE) and call the two steps yourself.
#
# *** RE-RUN / IDEMPOTENCY (answer: do NOT run blindly - VALIDATE FIRST) ***
#   _can_enter_mode0 OVERWRITES calib+0x9D/0x9E (mode->0, flags->0x13/0x1B). Running it when the ECU is
#   already configured UN-codes it, forcing a re-code. So the safe flow is: read the SRAM (_can_ram_read +
#   _parse_ram), and ONLY re-code if kline_cal_enable is 0. If K-line is already enabled, SKIP both steps and
#   go straight to the K-line read. The 0x2E 3F00 write is value-idempotent but mode-0-gated and writes EEPROM
#   (wear + risk), so gate it on "not already enabled" too. Never just chain these into read().
ARM_RECODE      = False       # master safety gate: coding-mode entry + config write do nothing unless True
CODING_TRIGGER  = bytes((0x8F, 0x54, 0x62, 0x98, 0xAC, 0xDF, 0xE2, 0x00))   # tester->ECU: enter-coding req
CODING_CHAL_PFX = bytes((0xF8, 0xEF, 0xD5, 0x12))                           # ECU->tester: F8 EF D5 12 <seed:4>
CODING_RESP_PFX = bytes((0x8E, 0x65, 0x73, 0xBB))                           # tester->ECU: 8E 65 73 BB <key:4>
CODING_ACK_PFX  = bytes((0xE8, 0x11, 0x32, 0xAB))                           # ECU->tester: ack -> mode 0 set
CODING_WINDOW_S = 1.0         # seconds to land the handshake after reset (bench-tune; power-cycle for timing)
RESET_BOOT_S    = 3.0         # seconds to wait out an 11 ECUReset reboot before the next op (bench-tune)
# UNVERIFIED on the bench: the handshake rides RAW 8-byte CAN frames (NOT ISO-TP, no PCI length byte); the ids
# default to the diag pair (DIAG_TX/DIAG_RX) but sniff the boot to confirm which id the ECU answers F8.. on.


def _can_enter_mode0(cable, tracer) -> bool:
    """Win the boot-time CAN coding handshake to drop the ECU into MODE 0 (coding), unlocking 0x2E 3F00.
    Resets, spams the trigger in the post-reset window for the seed challenge, answers with
    coding_mode_key(seed), and watches for the E8 ack (the ECU acks only on a match); confirms via
    _check_mode0. Raw 8-byte frames on BOOT_TX/BOOT_RX (0x1EE10C1B/0x1EE10C1A); returns True if in mode 0."""
    from ...programming.marelli import coding_mode_key

    _can_ecu_reset(cable, tracer)                            # 11 01 (own session-0x85 channel) -> reboot into coding window
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)   # immediately run the handshake
    ack = None
    try:
        seed = None                                          # 1+2: trigger -> read F8 EF D5 12 <seed>
        deadline = time.monotonic() + CODING_WINDOW_S
        while seed is None and time.monotonic() < deadline:
            cable.write(CODING_TRIGGER)                      # raw 8-byte enter-coding request
            frame = cable.read(0.05)
            if frame and frame[:4] == CODING_CHAL_PFX and len(frame) >= 8:
                seed = int.from_bytes(frame[4:8], "big")
            time.sleep(0.1)                                  # interval between sends
        if seed is None:
            if tracer:
                tracer.string("coding: no challenge (F8 EF D5 12 ..) - missed the boot window, wrong id, "
                              "or coding entry not reachable this way", TraceLevel.ERROR)
            return False
        key = coding_mode_key(seed)
        if tracer:
            tracer.string(f"coding challenge: seed {seed:#010x} -> key {key:#010x}", TraceLevel.INFO)
        time.sleep(0.1)                                      # let the ECU settle into phase 2

        t_end = time.monotonic() + 15                       # watch for the E8 ack (ECU acks only on a match)
        while time.monotonic() < t_end:
            cable.write(CODING_RESP_PFX + key.to_bytes(4, "big"))   # 3: send 8E 65 73 BB <key>
            frame = cable.read(0.05)
            if frame and frame[:4] == CODING_ACK_PFX:
                ack = frame
                break
            key += 1 & 0xFFFFFFFF
    finally:
        cable.close_can()

    if ack is not None and tracer:
        tracer.string(f"coding ack: {ack.hex(' ')}", TraceLevel.INFO)

    success = ack is not None
#    try:                                                     # confirm (also catches a match whose ack we missed)
#        if _check_mode0(cable, tracer) == 0:
#            success = True
#    except Exception as e:
#        if tracer:
#            tracer.string(str(e), TraceLevel.ERROR)

    if tracer:
        tracer.string(f"MODE 0 {'ENTERED' if success else 'FAILED'}", TraceLevel.INFO)
    return success


def _can_enable_kline_mode0(cable, orig_flags: int, tracer) -> None:
    """In MODE 0 (after _can_enter_mode0), set the K-line-enable bit AND restore MODE 3 via 0x2E DID 0x3F00,
    persist, then reset to apply - all on one channel.

    The 0x3F00 handler (kwp_sid_2E @0x119B8) writes the request payload straight into the LIVE calibration:
    payload byte0 -> calib+0x9D (MODE), byte1 -> calib+0x9E (FLAGS), then Eeprom_PersistShadowField persists
    them. So we send `2E 3F00 03 <orig_flags|0x01>`:
      * calib+0x9D <- 0x03               => the ECU drops straight back to MODE 3 (live), not left in coding;
      * calib+0x9E <- orig_flags | 0x01  => K-line-enable bit0 set, the car's original flags preserved.
    Writing mode 0x03 (NOT 0, the current coding mode) is exactly what makes the apply-reset legal: 0x11
    ECUReset is NOT in the mode-0 permission table (@0x19178 -> 7F 11 11 in mode 0), but IS allowed in mode 3
    (table @0x196f4, session 0x85). Because the 2E put us back in mode 3, the apply-reset (_can_ecu_reset) can
    then enter session 0x85 + SA and issue 11 01 (the 2E only flips a calib byte, so the ECU stays up in mode
    3 - no reboot until the reset). The reboot re-runs the boot init so the persisted calib takes effect
    (kline_rx_enabled goes live, if the companion gate also passes). Raises on a non-positive write.
    `orig_flags` = the car's calib+0x9E read in
    mode 3 BEFORE entering mode 0 (so the real config is restored with just the K-line bit added).

    SA note: the 0x2E unlock in MODE 0 is the 4-byte Lehmer key (FUN_00004548 == key_lvl01_alt), NOT the
    mode-3 2-byte key; after the mode flips to 3, _can_ecu_reset opens its OWN session-0x85 channel and
    re-unlocks with the 2-byte key for 0x11."""
    new_flags = (orig_flags | _KLINE_ENABLE_BIT) & 0xFF
    
    with can_kwp_sa_sess(cable, None, SEC_LEVEL_1, key_lvl01_alt, 4, tracer) as uds:
        if not ARM_RECODE:
            raise RuntimeError("K-line is OFF in calibration and ARM_RECODE is False. Validated: mode 3, "
                               "K-line bit clear. Set ARM_RECODE=True to re-code (PERSISTENT EEPROM write, "
                               "brick-risk).")
        req = bytes((0x2E, 0x3F, 0x00, 0x03, new_flags))                      # byte0=0x03 -> back to MODE 3
        resp = uds.request(req)
        if not resp or resp[0] != 0x6E:
            raise RuntimeError(f"2E 3F00 config write ({req.hex()}) failed - are we in mode 0? "
                               f"resp: {resp.hex() if resp else '(none)'}")

    # Now in MODE 3 (calib+0x9D = 0x03). The apply-reset (_can_ecu_reset, below) opens its OWN
    # session-0x85 + SA channel and fires 0x11 (a full Ecu_HardReset_WatchdogSpin reboot).
    _can_ecu_reset(cable, tracer)         # 11 01 -> reboot to apply
    time.sleep(RESET_BOOT_S)              # wait out the apply reboot


def _can_ecu_reset(cable, tracer) -> None:
    """11 01 ECUReset (full watchdog reboot, Ecu_HardReset_WatchdogSpin @0x5800). Opens its OWN channel in
    diagnostic session 0x85 + SecurityAccess (via can_kwp_sa_sess): 0x11 is permission-gated to session 0x85
    in mode 3 (table @0x196f4 - any other session -> 7F 11 80) and SA-gated (-> 7F 11 33 if locked). Must be
    called in MODE 3 (0x11 is absent from the mode-0 table @0x19178 -> 7F 11 11 in mode 0). The ECU resets
    mid-reply, so a missing/non-0x50 response is expected and swallowed."""
    with can_kwp_sa_sess(cable, 0x85, SEC_LEVEL_1, key_8ds_2byte, SEED_LEN_8DS, tracer) as uds:
        uds.request(bytes((0x11, 0x01)))                        # the ECU resets; it may not reply cleanly
    time.sleep(0.1)


def _can_read_state(uds, tracer) -> dict:
    """Short 0x23 reads of the live config/gate on an already-open, SA-unlocked channel in NORMAL COMMS
    (NO diagnostic session), returning {calib_ptr, mode, calib_flags, kline_rx_enabled}. Reads the calib
    pointer (4 B @0xCB4), the 2 config bytes (calib+0x9D mode / +0x9E flags) via that pointer, and live
    kline_rx_enabled (1 B @0xCF8). *** 0x23 is NOT session-independent: kwp_sid_23 @0x11B04 gates on
    +0xB7==1 (normal comms), and the ECU rejects 0x23 in any started session with 7F 23 80
    (serviceNotSupportedInActiveDiagnosticSession) - confirmed on the bench. So the caller MUST supply a
    no-session SA-unlocked channel, NOT a 10 85 session. Used for both the pre-check and the verify read."""
    calib_ptr = int.from_bytes(uds.read_memory_by_address(_OFF_CALIB_PTR, 4), "big")
    if (calib_ptr & 0xFFF00000) != SRAM_PHYS_BASE:
        raise RuntimeError(f"calib pointer @0x{_OFF_CALIB_PTR:x} = {calib_ptr:#010x} is not an SRAM "
                           f"address - aborting (unexpected firmware/state)")
    calib_eff = calib_ptr - SRAM_PHYS_BASE
    mode, flags = uds.read_memory_by_address(calib_eff + _CALIB_MODE_OFF, 2)
    rx_enabled = uds.read_memory_by_address(_OFF_KLINE_RX_ENABLED, 1)[0]
    if tracer:
        tracer.string(f"calib @{calib_ptr:#010x}: mode={mode:#04x} (nibble {mode & 0xF}) flags={flags:#04x} "
            f"-> K-line {'ON' if flags & _KLINE_ENABLE_BIT else 'OFF'}", TraceLevel.INFO)
    return {"calib_ptr": calib_ptr, "mode": mode & 0xF, "flags": flags, "kline_rx_enabled": rx_enabled}


def _check_kline_enabled(cable, tracer):
    with can_kwp_sa_sess(cable, None, SEC_LEVEL_1, key_8ds_2byte, SEED_LEN_8DS, tracer) as uds:
        state = _can_read_state(uds, tracer)                    # 0x23 reads - NORMAL comms (session=None); 0x23 is rejected in a session
        if state["mode"] != 0x03:
            raise RuntimeError(f"unexpected mode nibble {state['mode']} (want 3 = 8DS) - refusing to re-code")
        live_enabled = bool(state["kline_rx_enabled"])
        return live_enabled, state["flags"]


def _check_mode0(cable, tracer):
    with can_kwp_sa_sess(cable, None, SEC_LEVEL_1, key_lvl01_alt, 4, tracer) as uds:
        state = _can_read_state(uds, tracer)
        return state["mode"]


@contextmanager
def can_kwp_sa_sess(cable, session, sa_level, alg, seed_len, tracer,
                    rx_id=DIAG_RX, tx_id=DIAG_TX, fc_stmin=None):
    """
    Context manager for a UDS secure session. Defaults to the diagnostic channel
    (DIAG_RX/DIAG_TX); pass rx_id/tx_id for another channel - e.g. the 0x629 mode-5
    full-read channel. fc_stmin=0 forces no flow-control gap (fast bulk reads).
    """
    cable.open_can(BAUD, tp.ISOTP, rx_id, tx_id, delay=0, cf_separation=0, fc_stmin=fc_stmin)
    try:
        uds = UdsClient(cable, kwp=True)
        uds.tester_present()                                         # bare 3E -> 7E
        if session is not None:
            frame = bytearray([0x10])
            frame.extend(session)
            resp = uds.request(frame)                   # enter session 0x85 (gates 11 in mode 3)
            if not resp or resp[0] != 0x50:
                sess = session[0] if session else 0
                # Abort: proceeding to SecurityAccess from the wrong session wedges the mode-5 channel.
                if tracer:
                    tracer.string(f"10 {sess:02X} (enter session) -> {resp.hex() if resp else '(none)'} - aborting, "
                            f"ECU not in session 0x{sess:02X}", TraceLevel.DECODED)
                raise UdsError(f"session 0x{sess:02X} rejected: {resp.hex() if resp else '(no response)'}")
        uds.security_access(sa_level, alg, seed_len)                 # 0x23 reads + 0x11 reset are SA-gated
        yield uds
    finally:
        cable.close_can()


@contextmanager
def can_open_raw(cable, rx_id, tx_id):
    """
    Assumes the channel is already open and in a session but allows
    changing the CAN IDs.
    Doesn't close can
    """
    cable.open_can(BAUD, tp.ISOTP, rx_id, tx_id, delay=0, cf_separation=0, fc_stmin=0)
    try:
        uds = UdsClient(cable, kwp=True)
        yield uds
    finally:
        pass


def default_session_81(cable) -> None:
    """Return the ECU to the default session 0x81 via the programming channel's commit-and-reboot
    command (raw mode5 cmd 0x10), then wait out the reboot.

    arm_calib_write leaves the ECU stuck in session 0x84 with its mode5 coding session still live
    (g_coding_unlock_state=4), so this re-attaches to that session rather than re-entering KWP:
    a fresh 10 84 NAKs 7F 10 80 (SID 0x10 needs 0x81). Raw cmd 0x10 hard-resets the ECU (the same
    reset as 11 01) but ONLY when g_mode5_gate_cf4 != 0; it then boots back into default 0x81 with
    the EEPROM-shadowed calib arm intact. With perm 0x03 (no 0x40) and the reset firing before the
    erase branch, nothing is erased or flashed. The reboot pre-empts the reply, so the frame is sent
    fire-and-forget, then we sleep RESET_BOOT_S. Call immediately after arm_calib_write."""
    tracer = getattr(cable, "tracer", None)
    _mode5_open(cable)                                       # re-attach to the live 0x84 mode5 session
    gate = _mode5_word(cable, 0x40000cf4) >> 24              # g_mode5_gate_cf4: reset fires only if != 0
    if not gate:
        cable.close_can()
        raise UdsError("raw 0x10 reset unavailable: g_mode5_gate_cf4=0 (mode5 not active) - "
                       "cannot leave session 0x84")
    cable.write(MODE5_RESET.ljust(8, b"\x00"))              # cmd 0x10 commit+hard-reset, fire-and-forget
    cable.close_can()
    if tracer:
        tracer.string(f"g_mode5_gate_cf4={gate}; mode5 10 (commit+reboot) -> ECU resetting to 0x81",
                      TraceLevel.DECODED)
    time.sleep(RESET_BOOT_S)


def _enable_kline(cable, flags, tracer, progress) -> None:
    """Re-code the ECU calibration to enable K-line. The CALLER (_check_kline_enabled / read) has already
    read the live state in NORMAL comms and established that K-line is OFF and mode == 3; this performs the
    one-time, PERSISTENT re-code, taking the car's original calib+0x9E `flags` to restore (bit0 added).

    Two CAN steps:
      1. _can_enter_mode0: 11 ECUReset to open the boot window, then win the coding handshake -> MODE 0
         (live-RAM only; a power cycle reverts it - nothing is persisted yet).
      2. _can_enable_kline_mode0: 0x2E 3F00 writes calib+0x9D=0x03 (restores mode 3) + calib+0x9E=flags|0x01
         (K-line bit) and PERSISTS to EEPROM - the ONLY irreversible write, gated on ARM_RECODE - then resets
         to apply so the next boot re-runs FUN_00002ed8 and brings kline_rx_enabled live.
    Returns None; the caller re-reads (normal comms) to verify. Sessions: the state READS are normal comms
    (0x23 is rejected in a started session, 7F 23 80); only the two 0x11 resets use session 0x85, which
    _can_ecu_reset enters on its own channel - so 0x85 is never held across the exchange, just re-entered."""

    # --- Step 1: 11 ECUReset to open the boot window, then win the coding handshake (RAW CAN) -> MODE 0.
    while not _can_enter_mode0(cable, tracer):
        progress(20, 100)
#    if not _can_enter_mode0(cable, tracer):
#        raise RuntimeError("coding-mode entry failed (see trace). ECU NOT re-coded; power-cycle to be safe "
#                           "(mode 0 is live-only and does not persist).")

    # --- Step 2: MODE 0 -> 2E 3F00 sets the K-line bit AND restores MODE 3, then the apply-reset reboots.
    _can_enable_kline_mode0(cable, flags, tracer)      # original flags | K-line; persists + resets


def _kline_flash_read(cable, progress=None) -> bytes:
    """Full 2 MB PHYSICAL flash read over K-LINE - the only in-circuit path that reads real flash, via
    the 36 23 upload-read that exists only when +0x154 == 1 (classic KWP, i.e. K-line).

    *** CURRENTLY BLOCKED on this ECU: the 8DS.P329 does not answer K-line because its calibration K-line-
    enable bit (`*(calib+0x9E)&1`) is clear, so kline_rx_enabled @0x40000cf8 is never set - see the block
    comment above. It cannot be enabled over CAN. This function is kept for a bench/unit where K-line IS
    enabled (calib bit set + companion up), where the sequence is valid. ***

      init    : open K-line 10400 8N1 -> fast-init StartCommunication (0x81) on source 0xF1
      PHASE A : 27 01/02 SecurityAccess (key_8ds_2byte) -> ECU +0xEA set
      PHASE A2: detect read method - bare 23, or 10 84 04 session + 35/36 23 upload (needs +0x154==1,
                which the K-line source drives; see KL_SOURCE_FLASH)
      PHASE B : dump READ_START..0x1FFFFF with the working reader
    If a K-line-enabled unit does not answer the fast-init, adjust KL_TARGET/KL_SOURCE/KL_INIT_CONST."""

    kwp = KwpClient(cable)                                         # KWP2000-over-K-line client (protocol/kwp.py)
    tracer = getattr(cable, "tracer", None)
    cable.open_kline(KLINE_BAUD, 8, 0, 1, KL_TARGET, KL_SOURCE,    # 10400 8N1 + KWP addressing + pulse
                     init_const=KL_INIT_CONST)
    out = bytearray()
    try:
        kb = kwp.start_communication()                            # fast-init StartCommunication (0x81)
        if tracer:
            tracer.string(f"K-line StartCommunication -> {kb.hex() if kb else '(none)'}", TraceLevel.INFO)
        kwp.tester_present()                                      # bare 3E -> 7E

        # PHASE A: SecurityAccess L1 -> unlock (+0xEA)
        seed = kwp.security_access(SEC_LEVEL_1, key_8ds_2byte, seed_len=SEED_LEN_8DS)
        if tracer:
            tracer.string(f"8DS SecurityAccess L1 unlocked: seed {seed:#06x} "
                          f"-> key {key_8ds_2byte(seed):#06x}", TraceLevel.INFO)

        # PHASE A2: find a WORKING read method by probing PROBE_ADDR (the firmware reads the real
        # part number there). Method 1 = bare service 0x23. Method 2 = session 0x84 upload-read
        # (10 84 04 -> 35 23 RequestUpload -> 36 23 blocks) - now enabled by classic KWP (+0x154==1).
        reader = None
        r23 = lambda a, l: kwp.read_memory_by_address(a, l)      # Method 1: ReadMemoryByAddress
        if _flash_probe(r23, tracer, "bare 0x23"):
            reader = r23
        else:
            resp = kwp.request(SESSION_PROG)                     # enter session 0x84 (10 84 04)
            if tracer:
                tracer.string(f"StartDiagSession {SESSION_PROG.hex()} -> {resp.hex()}", TraceLevel.DECODED)
            up = kwp.request(bytes((0x35, 0x23)))                # RequestUpload, memory (sub 0x23)
            if tracer:
                tracer.string(f"RequestUpload 35 23 -> {up.hex()}", TraceLevel.DECODED)
            if up and up[0] == 0x75:                             # 75 = positive -> upload armed
                rup = lambda a, l: _upload_read(kwp, a, l)       # Method 2: 36 23 upload-read
                if _flash_probe(rup, tracer, "upload 36 23"):
                    reader = rup
        if reader is None:
            raise RuntimeError(
                "flash not readable over K-line - neither bare 0x23 nor the 0x84 upload (35/36 23) "
                "returned real flash (see the probe lines).")

        # PHASE B: bulk dump READ_START..0x1FFFFF with the working reader. The low 16 KB is the
        # SRAM-overlay/boot region (reads FF), so start at READ_START and pad 0..READ_START.
        out += b"\xFF" * READ_START
        addr = READ_START
        last_tp = time.monotonic()
        while addr < READ_LIMIT:
            length = min(READ_CHUNK, READ_LIMIT - addr)          # keep addr+len < 0x200000
            out += reader(addr, length)
            addr += length
            if progress:
                progress(addr, FLASH_SIZE)
            if time.monotonic() - last_tp > TP_KEEPALIVE:
                kwp.tester_present()                             # keep the K-line P3 timer alive
                last_tp = time.monotonic()

        out += b"\xFF" * (FLASH_SIZE - len(out))                 # pad to 2 MB (byte 0x1FFFFF above bound)
        return bytes(out)
    finally:
        try:
            kwp.request(bytes((0x11, 0x01)))                     # 11 EcuReset -> normal mode
        except Exception:
            pass
        cable.close_kline()


# -- CalcKey ORACLE HARVEST (coding-key recovery) --------------------------------------------
# When the ECU answers the coding trigger it computes DAT_40000c38 = CalcKey(seed) and stores it in SRAM.
# VERIFIED: 0x40000c38 is written ONLY by CodingMode_SendFrame_SeedAck and read ONLY by MatchRxFrame -
# nothing in normal operation touches it. So we never need to know CalcKey: reset -> trigger -> capture the
# challenge seed -> let the coding window time out -> read 0xC38 back over normal CAN. Each (seed, key) pair
# is a free oracle sample; a handful lets Z3 recover the car's CalcKey constants offline (the P329 donor
# gives the algorithm's structure; only the four constants moved on a P3xx build).
CODING_KEY_ADDR  = 0x0C38     # DAT_40000c38 = CalcKey(seed), effective SRAM addr; readable via 0x23 (SA-gated)
PHASE2_TIMEOUT_S = 18.0       # wait out the coding phase-2 window (~15s) + boot before the diag read (bench-tune)
N_CODING_PAIRS   = 5          # how many (seed, key) pairs read() harvests


def _collect_coding_pair(cable, tracer):
    """Harvest ONE (seed, key) oracle pair. Reset into the coding boot window, spam the trigger and catch the
    ECU's challenge `F8 EF D5 12 <seed>` (the ECU has now stored CalcKey(seed) at 0x40000c38). Send NO key;
    wait out the phase-2 window + boot, then read 0xC38 back over normal CAN. Returns (seed, key) or None."""
    _can_ecu_reset(cable, tracer)                            # 11 01 -> reboot into the coding window
    seed = None
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
    try:
        deadline = time.monotonic() + CODING_WINDOW_S
        while seed is None and time.monotonic() < deadline:
            cable.write(CODING_TRIGGER)                      # raw 8-byte enter-coding request
            frame = cable.read(0.05)
            if frame and frame[:4] == CODING_CHAL_PFX and len(frame) >= 8:
                seed = int.from_bytes(frame[4:8], "big")
            time.sleep(0.1)
    finally:
        cable.close_can()
    if seed is None:
        if tracer:
            tracer.string("coding pair: no challenge (F8 EF D5 12 ..) - missed the boot window", TraceLevel.ERROR)
        return None
    if tracer:
        tracer.string(f"coding pair: seed {seed:#010x} captured; waiting {PHASE2_TIMEOUT_S:.0f}s for the window "
                      f"to time out + boot, then reading CalcKey(seed) @{CODING_KEY_ADDR:#06x}", TraceLevel.INFO)
    time.sleep(PHASE2_TIMEOUT_S)                             # phase 2 (~15s) must expire -> normal comms resumes
    uds = UdsClient(cable, kwp=True)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX, delay=0, cf_separation=0)
    try:
        uds.tester_present()
        uds.security_access(SEC_LEVEL_1, key_8ds_2byte, seed_len=SEED_LEN_8DS)   # 0x23 is SA-gated (normal comms)
        key = int.from_bytes(uds.read_memory_by_address(CODING_KEY_ADDR, 4), "big")
    finally:
        cable.close_can()
    return seed, key


N_CODING_DUMPS = 5            # (seed, SRAM-dump) samples; 5 over-determines the key offset (160 bits > 128)


def _collect_coding_dump(cable, tracer, progress=None):
    """One (seed, 80 KB SRAM dump) sample for LOCATING the CalcKey-output variable in this build (the donor's
    0xC38 reads zero on the car - the global moved, as the eSCI tables did). Reset -> trigger -> capture the
    challenge seed -> wait out the window -> dump the SRAM window. Returns (seed, dump) or None."""
    _can_ecu_reset(cable, tracer)                           # 11 01 -> reboot into the coding window
    seed = None
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
    try:
        deadline = time.monotonic() + CODING_WINDOW_S
        while seed is None and time.monotonic() < deadline:
            cable.write(CODING_TRIGGER)
            frame = cable.read(0.05)
            if frame and frame[:4] == CODING_CHAL_PFX and len(frame) >= 8:
                seed = int.from_bytes(frame[4:8], "big")
            time.sleep(0.1)
    finally:
        cable.close_can()
    if seed is None:
        if tracer:
            tracer.string("coding dump: no challenge (F8 EF D5 12 ..) - missed the boot window", TraceLevel.ERROR)
        return None
    if tracer:
        tracer.string(f"coding dump: seed {seed:#010x}; waiting {PHASE2_TIMEOUT_S:.0f}s then dumping 80 KB SRAM",
                      TraceLevel.INFO)
    time.sleep(PHASE2_TIMEOUT_S)                            # phase 2 must expire -> normal comms resumes
    dump = _can_ram_read(cable, progress)                  # 0..0x14000 (SA + 0x23 loop)
    return seed, dump


# --- (seed, key) PAIR HARVESTER (crack the car's CalcKey offline) ---------------------------------
# The car build moved the CalcKey-output global from the donor's 0xC38 to 0x0D2C (mirror 0x9050):
# confirmed seed-dependent (stable within a boot, differs per seed; the donor's 5-round algo does NOT
# reproduce it, so this build reshaped CalcKey). We can't read it during the blocking boot window, but
# AFTER the window 0x0D2C still holds CalcKey(seed) for the seed we just captured - a free oracle pair.
# Harvest N pairs, then recover the algorithm offline (test affine-over-GF(2) first; else iterated ARX).
# All seed-derived words found in the dumps (stable within a boot, differ per seed). 0x0D2C (mirror
# 0x9050) is the prime key candidate; the rest are harvested too in case the real comparison value is
# one of them. Record format per boot: [seed:4 BE] then one [val:4 BE] per address, in THIS order.
HARVEST_ADDRS = (0x0D2C, 0x0D30, 0x105C, 0x1060, 0x1064, 0x5094, 0x9050, 0x9060)
HARVEST_N     = 40             # pairs to collect (>=33 lets a GF(2)-affine key be solved exactly)


def harvest_pairs(cable, progress=None) -> bytes:
    """Collect HARVEST_N oracle samples to crack the car's CalcKey. Each loop: reset into the coding
    window, trigger, capture the ECU's `F8 EF D5 12 <seed>` challenge (ECU now stores the seed-derived
    values), wait out the window, then 0x23-read 4 bytes at each HARVEST_ADDRS entry. Returns one record
    per boot: [seed:4 BE] + [val:4 BE] per address (BE), in HARVEST_ADDRS order. Cable may hang if a read
    lands in the boot window - power-cycle and raise PROBE_FIRST_DELAY_S."""
    tracer = getattr(cable, "tracer", None)
    out = bytearray()
    got = 0
    for i in range(HARVEST_N):
        if progress:
            progress(i, HARVEST_N)
        seed = None
        try:
            _can_ecu_reset(cable, tracer)                       # 11 01 -> reboot into the coding window
            cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
            try:
                deadline = time.monotonic() + CODING_WINDOW_S
                while seed is None and time.monotonic() < deadline:
                    cable.write(CODING_TRIGGER)
                    frame = cable.read(0.05)
                    if frame and frame[:4] == CODING_CHAL_PFX and len(frame) >= 8:
                        seed = int.from_bytes(frame[4:8], "big")
                    time.sleep(0.1)
            finally:
                cable.close_can()
            if seed is None:
                if tracer:
                    tracer.string(f"[{i + 1}] no challenge - missed the window, retrying", TraceLevel.ERROR)
                continue
            time.sleep(PROBE_FIRST_DELAY_S)                     # let the window expire (hang if read too early)
            uds = UdsClient(cable, kwp=True)
            cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX, delay=0, cf_separation=0, fc_stmin=0)
            try:
                uds.tester_present()
                uds.security_access(SEC_LEVEL_1, key_8ds_2byte, seed_len=SEED_LEN_8DS)
                vals = [int.from_bytes(uds.read_memory_by_address(a, 4), "big") for a in HARVEST_ADDRS]
            finally:
                cable.close_can()
        except Exception as e:                                 # noqa: BLE001 - one bad boot must not kill the run
            if tracer:
                tracer.string(f"[{i + 1}] error {e!r} - continuing", TraceLevel.ERROR)
            continue
        out += seed.to_bytes(4, "big") + b"".join(v.to_bytes(4, "big") for v in vals)
        got += 1
        if tracer:
            tracer.string(f"[{got:2d}/{HARVEST_N}] seed {seed:#010x}: "
                          + " ".join(f"{a:#06x}={v:08x}" for a, v in zip(HARVEST_ADDRS, vals)), TraceLevel.INFO)
    if progress:
        progress(HARVEST_N, HARVEST_N)
    if tracer:
        tracer.string(f"--- harvested {got}/{HARVEST_N} (seed,key) pairs; save + send the blob ---",
                      TraceLevel.INFO)
    return bytes(out)


# --- SAME-BOOT KEY PROBE (catch the CalcKey output in the slice right after the boot window) ---
# The handshake runs in a BLOCKING boot superloop (CodingMode_BootEntry_SetMode0 polls the CAN mailbox
# via FUN_00013e94); no UDS 0x23 is serviced until it exits. The donor stores CalcKey(seed) at 0xC38,
# but that reads 0 on the car (same global layout, yet never written -> the car build doesn't persist
# there). If instead it writes the key to a nearby slot the app soon overwrites, a single late read
# misses it. So sample the coding region REPEATEDLY from the earliest moment UDS answers. Window
# 0x0B80..0x0E000 holds every coding global + the varying candidates (0xc4ex / 0xc8xx / 0xdc38) and is
# all the non-zero data worth watching here; it reads in ~0.25s so we can snapshot it ~1-2x/second.
# WARNING: the first 0x23 while the ECU is STILL in the boot window gets no ACK -> the MPPS firmware
# HANGS (power-cycle the cable). PROBE_FIRST_DELAY_S is tuned to land just after the window; raise it
# if the cable hangs, lower it to catch the key earlier.
PROBE_REGION        = (0x0B80, 0x0E000)   # effective SRAM window to snapshot each pass
PROBE_FIRST_DELAY_S = 4.0                 # wait after seed capture before the first read (just past the window)
PROBE_SAMPLES       = 14                  # number of snapshots
PROBE_INTERVAL_S    = 0.6                 # gap between snapshots
PROBE_WATCH         = (0x0C38, 0x0DC38, 0x0C4EC, 0x0C4F4, 0x0C504, 0x0C50C,
                       0x0C8BC, 0x0C8C0, 0x0C8D4, 0x0C8EC, 0x0C8F0, 0x0C908)  # offsets traced each pass


def probe_key(cable, progress=None) -> bytes:
    """EXPERIMENT (wired to read()): catch the coding key live. Reset -> trigger -> capture the seed, then
    repeatedly 0x23-read the coding SRAM region (PROBE_REGION), tracing PROBE_WATCH each pass, to see if any
    word briefly holds a seed-dependent value (= CalcKey(seed)) before being overwritten. Returns
    [seed:4 BE][start:4 BE][end:4 BE][snapshot]*N for offline analysis. The cable may HANG if the first read
    lands inside the boot window - power-cycle it and raise PROBE_FIRST_DELAY_S."""
    tracer = getattr(cable, "tracer", None)
    _can_ecu_reset(cable, tracer)                           # 11 01 -> reboot into the coding window
    seed = None
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
    try:
        deadline = time.monotonic() + CODING_WINDOW_S
        while seed is None and time.monotonic() < deadline:
            cable.write(CODING_TRIGGER)
            frame = cable.read(0.05)
            if frame and frame[:4] == CODING_CHAL_PFX and len(frame) >= 8:
                seed = int.from_bytes(frame[4:8], "big")
            time.sleep(0.1)
    finally:
        cable.close_can()
    if seed is None:
        if tracer:
            tracer.string("probe: no challenge (F8 EF D5 12 ..) - missed the boot window", TraceLevel.ERROR)
        return b""
    start, end = PROBE_REGION
    if tracer:
        tracer.string(f"probe: seed {seed:#010x}; sampling {start:#06x}..{end:#06x} x{PROBE_SAMPLES} from "
                      f"+{PROBE_FIRST_DELAY_S:.0f}s - watch for a word that equals CalcKey(seed)", TraceLevel.INFO)
    time.sleep(PROBE_FIRST_DELAY_S)                         # land just past the window (cable hangs if too early)
    out = bytearray(seed.to_bytes(4, "big") + start.to_bytes(4, "big") + end.to_bytes(4, "big"))
    uds = UdsClient(cable, kwp=True)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX, delay=0, cf_separation=0, fc_stmin=0)
    try:
        uds.tester_present()
        uds.security_access(SEC_LEVEL_1, key_8ds_2byte, seed_len=SEED_LEN_8DS)   # 0x23 is SA-gated (normal comms)
        for s in range(PROBE_SAMPLES):
            snap = bytearray()
            addr = start
            while addr < end:
                nby = min(READ_CHUNK, end - addr)
                snap += uds.read_memory_by_address(addr, nby)       # 23 <addr:3> <len:1>
                addr += nby
            out += snap
            if tracer:
                vals = " ".join(f"{off:#06x}={int.from_bytes(snap[off - start:off - start + 4], 'big'):08x}"
                                for off in PROBE_WATCH)
                tracer.string(f"  [{s + 1:2d}] {vals}", TraceLevel.INFO)
            if progress:
                progress(s + 1, PROBE_SAMPLES)
            uds.tester_present()                                    # keep the session + pace the sampling
            time.sleep(PROBE_INTERVAL_S)
    finally:
        cable.close_can()
    if tracer:
        tracer.string("--- probe done; save + send the blob if any watch word went non-zero ---", TraceLevel.INFO)
    return bytes(out)


# -- Full-flash read via the IOTerminal "mode 5" / CAN 0x629 channel ----------------------------
# The normal 0x23/0x7E0 diag path is walled to the SRAM alias (anti-cloning; see read()/kwp_sid_23).
# IOTerminal reads the FULL 2 MB physical flash over a SEPARATE CAN channel. Reconstructed from the
# 8DS firmware (S13_9DE0.ori) and the tool (iot_OPFIMMECUv47):
#   * CAN channel descriptor @0x411d8: id 0x629, mask 0x7FF (11-bit), transfer len 0x800, buf 0x40008bf0.
#   * SecurityAccess LEVEL 5 ("mode 5"): 27 05 -> 67 05 <seed:4>; key = key_mode5(seed); 27 06 <key:4>
#     -> 67 06. Seed is timer-random (FUN_000046F0) so it is read from the 67 05 reply. key_mode5 is
#     firmware-exact (Kwp_SA_CalcKey_Level5 @0x4718).
#   * read request = [service][addr:4 BE][len:2 BE] -> response data, 0x800-byte blocks, 0..0x200000.
# NOT bench-verified yet - these need one live 0x629 capture to pin down (marked *** TODO ***):
READ_REQ_ID  = 0x629        # tester -> ECU (firmware RX channel descriptor @0x411d8: the transport SM
                            #   0x4379c processes requests here). Mode 5 must be active (cal_mode5_enable).
READ_RSP_ID  = 0x628        # ECU -> tester: the PAIRED channel @0x411c4 (id 0x628, mask 0x7FF). Confirmed
                            #   pair 0x628/0x629 in the fw; if no reply, swap REQ/RSP (direction unverified).
# *** The 0x629 read is NOT a single KWP service - it's the mode5_mem_cmd_processor @0x14a5c byte-protocol
#     (a command byte + args), RAW PHYSICAL memory access (mode5_addr_resolve_raw: bank 0 -> ptr = addr):
#       cmd 0x02 = SET ADDRESS: [02][tag][00][bank=0][addr:4 BE]  -> DAT_4000000c = addr
#       cmd 0x04 = READ:        [04][tag][len]                    -> returns len bytes from addr, AUTO-INCREMENTS
#       cmd 0x03 = WRITE, 0x10/0x18/0x22 = program/transfer, 0x14 = erase, 0x06 = block erase/program.
#     NO address wall - it reads *(addr) directly, so FLASH (0x0..0x200000), SRAM (0x40000000+) and any
#     memory-mapped region are all readable. Gated by permission bits DAT_40000b85 (bit0=addr, bit1=read),
#     granted by the mode-5 / level-5 SecurityAccess. Exact CAN framing of these on 0x629 still to confirm.
# --- mode5_mem_cmd_processor @0x14a5c byte-command protocol (RAW 8-byte CAN frames) --------------
# This is the SAME byte-command protocol as the Marelli boot loader (protocol/marelli.py MarelliBoot),
# but reached in the RUNNING application once the coding unlock (session 0x84 + SA 0x62/0x63) has set
# g_coding_unlock_state to 3/4 - that opens the FUN_000140c8 gate so the mode5 receive loop processes
# frames at all. The commands are RAW 8-byte frames on the programming IDs (PROG_TX->ECU, PROG_RX<-ECU),
# NOT ISO-TP. The processor SILENTLY DROPS every command until the in-band session-open (cmd 0x01) sets
# DAT_40000008 bit 0x20 - that was why a bare set-address got no reply.
#
# Sequence (firmware-exact, see mode5_mem_cmd_processor):
#   cmd 0x01  [01 00 <id:2BE> ..]   open mode5 cmd session (id 0x0000 = wildcard; bumps state 3->4)
#   cmd 0x17  [17 00 <id:2BE> ..]   grant permissions: perm_flags = cal[0x1ff14] allow&~deny.
#                                   id 0x7777 (and 0x50C2) -> perm_flags 0x03 = READ(bit1)|WRITE(bit0).
#   cmd 0x0F  [0F 00 <len> <bank> <addr:4BE>]  atomic SET-ADDR + READ: returns <len> bytes from
#                                   mode5_addr_resolve_raw(bank, addr). bank 0 = raw physical pointer
#                                   (NO address wall) -> Flash 0..0x200000, SRAM 0x40000000+, etc.
# Response is a fixed 8-byte frame [FF][status][tag][d0..d4]: status 0x00 = OK, so <= 5 data bytes/read.
# (cmd 0x02 set-addr + cmd 0x04 read auto-increment also work, but 0x0F is atomic -> robust against a
#  dropped raw frame desyncing the stream, at the cost of re-sending the address each 5-byte read.)
MODE5_CONNECT  = bytes([0x01, 0x00, 0x00, 0x00, 0, 0, 0, 0])   # id 0x0000 wildcard
MODE5_PERM_RW  = bytes([0x17, 0x00, 0x77, 0x77, 0, 0, 0, 0])   # id 0x7777 -> perm_flags 0x03
MODE5_RESET    = bytes([0x10, 0x00, 0x00, 0x00, 0, 0, 0, 0])   # commit+hard-reset -> reboot to session 0x81
MODE5_RESP_OK  = 0xFF           # resp[0]
MODE5_MAX_DATA = 5              # data bytes per response frame ([FF][status][tag] + 5)


def _mode5_cmd(cable, frame: bytes, tracer=None):
    "Send one raw 8-byte mode5 frame, return the 8-byte reply (raises on no reply / NAK)."
    if not cable.write(bytes(frame).ljust(8, b"\x00")):
        raise RuntimeError(f"mode5 raw send not acked ({bytes(frame)[:2].hex()})")
    reply = cable.read()
    if not reply:
        raise RuntimeError(f"mode5 {bytes(frame)[:2].hex()}: no reply")
    if reply[0] != MODE5_RESP_OK or reply[1] != 0x00:
        raise RuntimeError(f"mode5 {bytes(frame)[:2].hex()} NAK: {bytes(reply).hex()}")
    return bytes(reply)


def _mode5_open(cable):
    """Switch the cable to the RAW programming channel and run the cmd 0x01 (session) / 0x17 (perm)
    handshake. The coding unlock must already be in effect (caller did session 0x84 + SA 0x62/0x63).
    After this, cmd 0x0F/0x20 frames (_mode5_word, _mode5_arm_calib_flag) work."""
    cable.open_can(BAUD, tp.RAW, PROG_RX, PROG_TX, delay=0, cf_separation=0)
    _mode5_cmd(cable, MODE5_CONNECT)        # open mode5 cmd session (sets DAT_40000008 bit 0x20)
    _mode5_cmd(cable, MODE5_PERM_RW)        # perm_flags = 0x03 (read+write)


def _mode5_read(cable, start_addr: int, size: int, progress=None, bank: int = 0) -> bytes:
    """Stream a physical-memory read over the mode5 raw-command channel. The coding unlock must
    already be in effect (caller did session 0x84 + SA 0x62/0x63). Opens the RAW programming
    channel, runs the cmd 0x01 (session) / 0x17 (perm) handshake, then cmd 0x0F reads in <=5-byte
    chunks with the absolute address in every frame."""
    tracer = getattr(cable, "tracer", None)
    if tracer:
        tracer.string(f"Slow read from: @{start_addr:#08x}, size: {size:#08x}, frames: {size // 5}", TraceLevel.INFO)
    _mode5_open(cable)

    out = bytearray()
    addr = start_addr
    end = start_addr + size
    while addr < end:
        n = min(MODE5_MAX_DATA, end - addr)
        frame = bytes([0x0F, 0x00, n, bank & 0xFF]) + addr.to_bytes(4, "big")
        reply = _mode5_cmd(cable, frame)
        data = reply[3:3 + n]
        if len(data) < n:
            raise RuntimeError(f"mode5 read @{addr:#08x}: wanted {n}, got {len(data)} ({reply.hex()})")
        out += data
        addr += n
        if progress:
            progress(addr - start_addr, size)
    return bytes(out)


# ---------------------------------------------------------------------------
# Persistent calib-write arm (mode5_prog_active_cf6 / EEPROM "program-complete" flag)
#
# A fast ISO-TP KWP download to the calibration region (0x1C0000) is rejected with
# 7F 34 42 unless the persistent flag mode5_prog_active_cf6 (@0x40000cf6, shadowed to
# EEPROM status word @cb0+0x46) is non-zero. We can set it from inside the already-open
# mode5 session with cmd 0x20 sub 0x83 -> mode5_cmd_20_prog_ctrl@0x15780, which calls
# set_mode5_prog_active_cf6(2) when:
#   * req[6:8] == DAT_40000bf8  (a checksum word we read back first, so it always matches)
#   * DAT_40000bfc in {0, 0x10000, 0x1a0000, 0x1b0000}  (program-region cursor; 0 on a fresh
#     session, i.e. after a pure read that never ran cmd 0x0E / a program)
# perm_flags 0x03 (from id 0x7777) satisfies the sub-0x83 perm gate (needs &0x12). No program
# key, no erase, no flash write -- it only flips the persistent arm so the next calib-only
# download is accepted. Best-effort: never fail the read if the ECU declines.
_CF6_REGION_OK = (0x00000000, 0x00010000, 0x001a0000, 0x001b0000)


def _mode5_word(cable, addr: int) -> int:
    "Read a 32-bit big-endian word from physical memory over the open mode5 channel."
    reply = _mode5_cmd(cable, bytes([0x0F, 0x00, 4, 0x00]) + addr.to_bytes(4, "big"))
    return int.from_bytes(reply[3:7], "big")


def _mode5_arm_calib_flag(cable, tracer=None) -> bool:
    """While the mode5 session is still open, set the persistent calib-write arm
    (mode5_prog_active_cf6) via cmd 0x20 sub 0x83. Returns True if the flag read back
    non-zero. Best-effort: logs and returns False on any decline/error."""
    def log(msg, level=TraceLevel.INFO):
        if tracer:
            tracer.string(msg, level)
    try:
        log(f"Checking calibration write is enabled")
        cf6 = _mode5_word(cable, 0x40000cf6) >> 24   # mode5_prog_active_cf6 (byte at 0xcf6)
        if cf6:
            log(f"calib-write arm already set: mode5_prog_active_cf6 = {cf6}")
            return True
        region = _mode5_word(cable, 0x40000bfc)   # DAT_40000bfc program-region cursor
        cksum = _mode5_word(cable, 0x40000bf8)    # DAT_40000bf8 expected-checksum word
        if region not in _CF6_REGION_OK:
            log(f"calib-arm skipped: region cursor {region:#010x} not idle", TraceLevel.ERROR)
            return False
        if cksum > 0xFFFF:
            log(f"calib-arm skipped: checksum word {cksum:#010x} out of range", TraceLevel.ERROR)
            return False
        # cmd 0x20 sub 0x83: [20][tag][83][p3][p4][p5][ck_hi][ck_lo]; checksum at bytes 6..7.
        _mode5_cmd(cable, bytes([0x20, 0x00, 0x83, 0x00, 0x00, 0x00,
                                 (cksum >> 8) & 0xFF, cksum & 0xFF]))
        cf6 = _mode5_word(cable, 0x40000cf6) >> 24   # mode5_prog_active_cf6 (byte at 0xcf6)
        if cf6:
            log(f"calib-write arm set: mode5_prog_active_cf6 = {cf6}")
            return True
        log("calib-arm: cmd 0x20/0x83 accepted but flag still 0", TraceLevel.ERROR)
        return False
    except Exception as e:
        log(f"calib-arm not set ({e})", TraceLevel.ERROR)
        return False


def arm_calib_write(cable) -> bool:
    """Set the persistent calib-write arm (mode5_prog_active_cf6) so a calibration-only KWP download
    to 0x1C0000 is accepted (7F 34 42 fix). Opens its own low-level mode5 raw-frame session - coding
    unlock on the DIAG channel (0x84-04 + coding SA key_mode0_6round) then the RAW-channel cmd
    0x01/0x17 handshake - and flips the flag via _mode5_arm_calib_flag. Call before write_calib; the
    flag is EEPROM-shadowed so it survives this session closing. Returns True if it read back set."""
    tracer = getattr(cable, "tracer", None)
    with can_kwp_sa_sess(cable, [0x84, 0x04], 0x62, key_mode0_6round, 4, tracer,
                         rx_id=DIAG_RX, tx_id=DIAG_TX, fc_stmin=0):
        _mode5_open(cable)
        return _mode5_arm_calib_flag(cable, tracer)


def _read_flash(cable, progress=None) -> bytes:
    """Full 2 MB PHYSICAL flash read via the mode5 raw-command channel.

    Two stages on ONE continuous channel session:
      1. Coding unlock on the DIAGNOSTIC channel (ISO-TP 0x7E0/0x7E8): session 0x84 (10 84 04) then
         coding SecurityAccess 0x62/0x63 with key_mode0_6round. This sets g_coding_unlock_state=3,
         which opens the FUN_000140c8 gate so the ECU's mode5 receive loop processes frames at all.
      2. _mode5_read switches the cable to the RAW programming channel (PROG_RX/PROG_TX) and runs the
         in-band mode5 handshake (cmd 0x01 session-open -> state 4, cmd 0x17 perm) then streams cmd 0x0F
         physical reads. bank 0 = raw pointer, so this is the real unwalled 2 MB flash.
    The unlock -> mode5 switch happens inside the `with` (before it closes CAN) so coding mode never
    lapses; cmd 0x01 bumps the state to 4 (programming-active) which keeps the gate open for the read."""
    tracer = getattr(cable, "tracer", None)
    with can_kwp_sa_sess(cable, [0x84, 0x04], 0x62, key_mode0_6round, 4, tracer,
                         rx_id=DIAG_RX, tx_id=DIAG_TX, fc_stmin=0):
        out = _mode5_read(cable, FLASH_START, FLASH_SIZE, progress)
    return out


def _read_eeprom(cable, progress=None) -> bytes:
    """EEPROM read - NOT yet working: the 95640 is an EXTERNAL SPI device, not in the MPC5565 memory
    map, so the mode5 bank-0 raw-pointer read does not reach it. It needs either a non-zero mode5
    addr-resolve bank that maps to the SPI image or a dedicated EEPROM command (TODO: trace
    mode5_addr_resolve_raw @0x140b8 for a bank that returns the SPI shadow)."""
    raise NotImplementedError("8DS EEPROM is external SPI (95640); mode5 bank-0 read can't reach it "
                              "- need the SPI bank/command (see mode5_addr_resolve_raw).")


def _find_sesses(cable):
    "Only default and 0x85 supported, also 0x84 04"
    tracer = getattr(cable, "tracer", None)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX, delay=0, cf_separation=0, fc_stmin=0)
    uds = UdsClient(cable, kwp=True)
    uds.tester_present()
    for sess in range(1, 0xFF):
        resp = uds.request(bytes((0x10, sess)))
        if resp and len(resp) == 2:
            tracer.string(f"Found supported session: {sess:#010x}", TraceLevel.INFO)
        time.sleep(0.1)


def _find_sec_levels(cable):
    "Security level 0x1 is supported in both default and 0x85 sessions"
    tracer = getattr(cable, "tracer", None)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX, delay=0, cf_separation=0, fc_stmin=0)
    uds = UdsClient(cable, kwp=True)
    uds.tester_present()
    for sess in (None, 0x85):
        if sess is not None:
            resp = uds.request(bytes((0x10, sess)))
        for sec in range(1, 0xFF, 2):
            try:
                resp = uds.security_access(sec, key_8ds_2byte, seed_len=2)
                tracer.string(f"{resp:#010x} SEC Level", TraceLevel.INFO)
            except Exception as e:
                pass
            time.sleep(0.1)

def read(cable, progress=None) -> bytes:
    return _read_flash(cable, progress)


def _read_mode0_keypairs(cable, progress=None) -> bytes:
    """*** CalcKey-OUTPUT LOCATOR (was read(); the real flash read is read_proper) ***
    The donor's CalcKey-output address (0xC38) reads zero on this P3xx build, so the variable moved. This
    captures N_CODING_DUMPS (seed, full-80 KB-SRAM) samples - trigger the handshake (ECU computes CalcKey(seed)
    somewhere in SRAM), then dump SRAM. Returns [seed:4 BE][len:4 BE][dump] * N as one blob; offline we find
    the word that tracks the seed (= CalcKey output) to get its real address, then switch to _collect_coding_pair."""
    tracer = getattr(cable, "tracer", None)
    out = bytearray()
    got = 0
    for i in range(N_CODING_DUMPS):
        if progress:
            progress(i, N_CODING_DUMPS)
        try:
            res = _collect_coding_dump(cable, tracer, progress)
        except Exception as e:                             # noqa: BLE001 - one bad sample must not kill the run
            if tracer:
                tracer.string(f"sample {i + 1}/{N_CODING_DUMPS}: error {e!r} - continuing", TraceLevel.ERROR)
            res = None
        if res is None:
            continue
        seed, dump = res
        out += seed.to_bytes(4, "big") + len(dump).to_bytes(4, "big") + dump
        got += 1
        if tracer:
            tracer.string(f"=== SAMPLE {got}: seed {seed:#010x}, {len(dump)} B SRAM captured ===", TraceLevel.INFO)
    if progress:
        progress(N_CODING_DUMPS, N_CODING_DUMPS)
    if tracer:
        tracer.string(f"--- captured {got}/{N_CODING_DUMPS} (seed, SRAM-dump) samples; save the file + send it ---",
                      TraceLevel.INFO)
    return bytes(out)


# RequestDownload end address (addr+len-1) must land on a flash sector boundary (kwp_sid_34
# @0x11c8c), else 7F 34 43. 0x020000..0x1FFFFF skips sector 0 (boot/vectors).
_DL_SECTOR_ENDS = (0x1FFFFF, 0x4FFFF, 0x5FFFF)
_DL_PROBE_ADDR  = 0x020000
_DL_PROBE_LEN   = 0x1E0000                  # end = 0x1FFFFF
_DL_PROBE_FMT   = 0x0F                       # mode-3 download format byte (low nibble set)
# 0x34/0x36/0x31/0x11 are programming services: in the DEFAULT session they NAK 7F xx 80 ("wrong
# session"). They need the extended/programming session - only default, 0x85 and 0x84-04 exist
# (_find_sesses), and 0x11 reset needs 0x85, so 0x85 is the one. If 0x85 still gives 7F 34 80, try
# [0x84, 0x04] (the coding session that gates mode5).
_DL_PROBE_SESSION = [0x85]


def _nrc_name(sid: int, resp: bytes) -> str:
    "Short decode of a service response: positive SID+0x40, or 7F <sid> <nrc>."
    if not resp:
        return "(no reply)"
    if resp[0] == sid + 0x40:
        return f"POSITIVE {resp.hex()}"
    if resp[0] == 0x7F and len(resp) >= 3:
        nrc = {0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
               0x22: "conditionsNotCorrect", 0x24: "requestSequenceError",
               0x31: "requestOutOfRange", 0x33: "securityAccessDenied",
               0x72: "generalProgrammingFailure", 0x73: "wrongBlockSequenceCounter",
               0x78: "responsePending", 0x80: "notAllowedInActiveSession"}.get(resp[2], "?")
        return f"7F {sid:02X} {resp[2]:02X} ({nrc})"
    return f"unexpected {resp.hex()}"


_IMAGE_SIZE  = 0x200000                       # full image / download end 0x1FFFFF (sector boundary)
_FULL_START  = 0x020000                       # write_full: program + calib (boot sector 0 untouched)
_CALIB_START = 0x1C0000                       # write_calib: calibration only (0x1C0000..0x200000, 256 KB)
_PROG_BLOCK  = 0xF0                            # 240 data bytes/0x36 (<=0xFB)


def _program_region(uds, image, start, progress=None, *, fix_checksums=False, label="write") -> None:
    """Core KWP flash-download programmer over an ALREADY-OPEN session `uds` (the caller brings up
    can_kwp_sa_sess, so each write picks its own session/SA).

    PROGRAMS FLASH: 34 (arm+erase [start,0x200000)) -> 36 scrambled blocks (contiguous, 240 B) -> 37.
    0x34 ERASES [start,0x200000): for write_calib (start 0x1C0000) that is just the two 128 KB calib
    sectors - the program (0x0..0x1C0000) is never touched. Flash target is the ECU's internal
    auto-advancing pointer (set to `start`), so data is streamed CONTIGUOUS from `start`; each 0x36's
    3-byte address is only a continuity check.

    `image` is the full 2 MB image; only image[start:0x200000] is written, pre-scrambled
    (dl_scramble_8ds). With fix_checksums the MM8 calib checksums are corrected first. Fail-fast on
    any NAK. After a run, VERIFY by read() + diff."""
    if image is None:
        raise ValueError(f"{label}(): no image supplied")
    image = bytearray(image)
    if len(image) != _IMAGE_SIZE:
        raise ValueError(f"{label}(): image is {len(image):#x} bytes; need a full {_IMAGE_SIZE:#x}")
    tracer = getattr(uds.cable, "tracer", None)

    if fix_checksums:
        found, corrected = checksum.fix(image, prog_start=start)   # checksum/python/marelli_8
        if not found:
            raise RuntimeError(f"{label}(): image has no MM8 checksum marker (AA 55 CC 33) - not a "
                               f"valid MJD8 calibration; refusing to write")
        if tracer:
            tracer.string((f"[{label}] CHECKSUM: {corrected}/{found} were wrong and corrected - image "
                           f"was modified") if corrected else
                          f"[{label}] checksum: {found} verified, none needed fixing",
                          TraceLevel.ERROR if corrected else TraceLevel.DEBUG)
    image = bytes(image)
    # The ECU DESCRAMBLES each 8-byte download block before programming (fmt 0x0F path), so send the
    # pre-scrambled bytes - the ECU descrambles them back to the plaintext image in flash.
    data = dl_scramble_8ds(image[start:_IMAGE_SIZE])
    span = _IMAGE_SIZE - start

    # Arm - ERASES [start,0x200000) (~5 s responsePending) then 74.
    r = uds.request_download(start, span, fmt=_DL_PROBE_FMT)
    if not (r and r[0] == 0x74):
        raise RuntimeError(f"{label}: RequestDownload (arm/erase) @{start:#08x} failed: "
                           f"{_nrc_name(0x34, r)} - nothing programmed/erased")
    if tracer:
        tracer.string(f"[{label}] armed {start:#08x}..{_IMAGE_SIZE - 1:#08x} ({r.hex()}); "
                      f"streaming {span} bytes in {_PROG_BLOCK}-byte blocks", TraceLevel.INFO)

    # Stream contiguously: 36 <addr:3BE> <block>.
    addr, off = start, 0
    while off < len(data):
        block = data[off:off + _PROG_BLOCK]
        resp = uds.transfer_data(block, addr=addr)
        if not (resp and resp[0] == 0x76):
            raise RuntimeError(f"{label}: TransferData @{addr:#08x} ({len(block)} B) failed: "
                               f"{_nrc_name(0x36, resp)} - flash LEFT PARTIAL; re-run to retry")
        addr += len(block)
        off += len(block)
        if progress:
            progress(off, len(data))

    # Finalize. All data was already programmed by the 0x36 blocks (each 0x76); 0x37 only
    # validates here (no program on the failure path).
    resp = uds.request_transfer_exit()
    if resp and resp[0] == 0x77:
        final = "finalised/validated OK"
    elif resp and len(resp) >= 3 and resp[0] == 0x7F and resp[1] == 0x37 and resp[2] == 0x77:
        # 7F 37 77 = exit compat check (dl_exit_compat_check: new calib ID @0x1D004A vs live RAM
        # baseline cb4+0x33) failed - EXPECTED when the ECU booted on erased/old calib. Flash IS
        # written; a reboot reloads the good calib and the check passes.
        final = ("all blocks programmed, final checksum invalid. Flash IS written - REBOOT "
                 "and read-back to confirm; do NOT re-run blindly.")
    else:
        raise RuntimeError(f"{label}: RequestTransferExit failed after all blocks programmed: "
                           f"{_nrc_name(0x37, resp)} - flash is written; reboot + read-back first")

    if tracer:
        tracer.string(f"[{label}] programmed {start:#08x}..{_IMAGE_SIZE - 1:#08x}. {final} "
                      f"VERIFY: reboot, read(), diff vs the image.", TraceLevel.INFO)


def write_full(cable, image=None, progress=None) -> None:
    """FULL write: program image[0x020000:0x200000] - program + calibration (boot sector 0 untouched).
    Use to recover a flash whose program region was erased. The MM8 calibration checksums are
    auto-fixed first (marelli_8) - computed from the full `image` argument (NO ECU read needed), so an
    edited image is written valid; a straight restore of a known-good dump (e.g. ..._org.Bin) is a
    no-op there (verified found=2 corrected=0). The data is then pre-scrambled (dl_scramble_8ds) so
    the ECU descrambles it back. This is the function wired to DRIVER.write. See _program_region.
    Note: write_full starts at 0x020000, so a sector-0 checksum (@0x1FFFC, in 0..0x20000) cannot be
    written by this path - only the map/global sums that live in the calibration region are.
    Session: 0x85 + level-1 SA."""
    tracer = getattr(cable, "tracer", None)
    session, sa_level, alg, seed_len = ([0x85], SEC_LEVEL_1, key_8ds_2byte, SEED_LEN_8DS)
    with can_kwp_sa_sess(cable, session, sa_level, alg, seed_len, tracer,
                         rx_id=DIAG_RX, tx_id=DIAG_TX) as uds:
        _program_region(uds, image, _FULL_START, progress, fix_checksums=True, label="write_full")


def write_calib(cable, image=None, progress=None) -> None:
    """CALIBRATION-ONLY write (F011-style): program image[0x1C0000:0x200000] (256 KB) - the two
    calibration sectors only. The program and boot are NEVER erased or written, so a bad calibration
    write can't reach the program and the ECU always stays reprogrammable. Auto-fixes the MM8
    calibration checksums first (marelli_8), so an EDITED calibration gets valid checksums.

    Programs over a normal 0x85 + level-1 SA session only. The standard kwp_sid_34 NAKs 0x1C0000
    with 7F 34 42 unless the persistent mode5_prog_active_cf6 flag is set, so this ASSUMES a prior
    arm_calib_write + power-cycle already set it - it does NOT arm here. If 0x34 NAKs 7F 34 42, the
    arm was lost: run arm_calib_write once, power-cycle, then retry. See _program_region."""
    tracer = getattr(cable, "tracer", None)
    # Assumes the persistent calib arm (mode5_prog_active_cf6, EEPROM-shadowed) is already set from a
    # prior arm_calib_write + power-cycle, so this goes straight to the 0x85 download - no 0x84 entry.
    # If 0x34 NAKs 7F 34 42, the arm was lost: run arm_calib_write once, power-cycle, then retry.
    session, sa_level, alg, seed_len = ([0x85], SEC_LEVEL_1, key_8ds_2byte, SEED_LEN_8DS)
    with can_kwp_sa_sess(cable, session, sa_level, alg, seed_len, tracer,
                         rx_id=DIAG_RX, tx_id=DIAG_TX) as uds:
        _program_region(uds, image, _CALIB_START, progress, fix_checksums=True, label="write_calib")


# The KWP identifiers read on the diag channel - service 0x1A (ReadECUIdentification),
# NO SecurityAccess - each with its parser (diagnostics/suzuki.py). An identifier the ECU
# does not answer (7F) or answers with all-0xFF filler is skipped (read_did_kwp /
# parse_ident). Every id here is HARDWARE-VERIFIED on this 8DS.P3 (result noted per line):
#   - our own identify trace (logs/...MJD8DS..._Identify_261111_1906.log) covers
#     0x90/0x92/0x96/0x97/0x99/0xC1;
#   - the read-only CAN sniff (2026-11-12) covers 0x8E/0x8A/0x8D.
# Not read here, by result on this ECU:
#   - 0xC1, 0x96 -> 7F 1A 12 (SubFunctionNotSupported);
#   - 0x92, 0x97 -> supported (positive 5A) but all-0xFF filler on the test car, so they
#     carry no field. Re-add them to this list if a unit is found that returns real data.
IDENT_IDS = [
    (0x8E, suzuki.parse_ident),    # part number "33920-60P0"      (sniff)
    (0x8A, suzuki.parse_ident),    # part number + "*"             (sniff)
    (0x90, suzuki.parse_ident),    # VIN (blank/all-'0' on this car) (both)
    (0x8D, suzuki.parse_ident),    # 00 01 - meaning TBD           (sniff)
    (0x99, suzuki.parse_ident),    # programming date 2013-06-27   (our trace)
]


def identify(cable, make=None) -> dict:
    """Read the ECU identity on the diag channel (11-bit 0x7E0/0x7E8, mode 2): the KWP
    0x1A ReadECUIdentification identifiers O006.dll's EcuData reads, each decoded to
    labelled fields (see diagnostics/suzuki.py). No SecurityAccess needed. `make` is the
    vehicle OEM (from the UI/driver descriptor, e.g. 'Suzuki'), used to resolve DTC text
    OEM-first then generic. Returns {'fields': [(label, value), ...]}."""
    uds = UdsClient(cable, kwp=True)            # protocol/uds - KWP2000 dialect (bare 3E, 1A)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX)
    try:
        uds.tester_present()
        fields: list = []
        for id_num, parser in IDENT_IDS:
            fields += did.read_did_kwp(uds, id_num, parser)
        # Read and clear DTCs, as O006.dll's EcuData does (some ECUs will not
        # program while fault codes are stored). This ECU is KWP2000: read via service
        # 0x18 (not UDS 0x19 02), clear via 0x14 with a 2-byte group - see
        # dtc.read_and_clear_kwp. Each code goes in the Name column, its description
        # (from diagnostics/DtcCodes) in the Value column.
        codes, cleared = dtc.read_and_clear_kwp(uds)
        if codes:
            fields.append(("DTCs", f"{len(codes)} found"
                           + (" and cleared" if cleared else " (clear failed)")))
            tracer = getattr(cable, "tracer", None)
            for code, status in codes:
                if tracer:                      # full statusOfDTC decode -> Trace (Decoded)
                    tracer.string(f"{code} status {status:#04x}: "
                                  f"{', '.join(dtc.decode_status(status, kwp=True))}",
                                  TraceLevel.DECODED)
                fields.append((code, dtc.status_value(status, dtc.describe(code, make))))
        else:
            fields.append(("DTCs", "none stored"))
        return {"fields": fields}
    finally:
        cable.close_can()


# -- Service / actuator routines (service 0x30 inputOutputControlByLocalId) ----
# PROTOTYPES for a future "service functions" enhancement - NOT yet wired into the UI or
# the DRIVER descriptor. Captured verbatim from a scan tool's DPF service on this ECU
# (diag channel 0x7E0/0x7E8, no session, no security). The trailing data bytes' meaning
# is not decoded, so each replays the captured request exactly. Positive response is
# 0x70 <localId> ...; 0x7F 30 22 is conditionsNotCorrect (the ECU/engine is not in a
# state that permits the action - e.g. a DPF regen needs the engine warm and running).
# These are actuator commands that change ECU/vehicle state: gate them behind an explicit
# user action and the right engine conditions before ever enabling them.

def _io_control(cable, payload: bytes) -> bytes:
    """Send one KWP inputOutputControlByLocalId (service 0x30) request on the diag channel
    and return the raw response bytes (a 0x7F negative is returned as-is). Opens/closes the
    diag channel the same way identify() does - bare-3E keep-alive, no session/security."""
    uds = UdsClient(cable, kwp=True)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX)
    try:
        uds.tester_present()
        return uds.request(payload)
    finally:
        cable.close_can()


def dpf_regeneration(cable) -> bytes:
    """Request a DPF (diesel particulate filter) regeneration - service 0x30, local id
    0x72. Captured request: 30 72 08 80 80 00. In the sniff this returned 7F 30 22
    (conditionsNotCorrect), so it is expected to need the engine warm and running; the
    tool's UI reported "DPF Regeneration - Failed" for exactly this response. Returns the
    raw response (resp[0] == 0x70 on success)."""
    return _io_control(cable, bytes((0x30, 0x72, 0x08, 0x80, 0x80, 0x00)))


def dpf_replace_reset(cable) -> bytes:
    """Reset the DPF soot/ash counters after a filter replacement ("Init/Replace DPF") -
    service 0x30, local id 0x74. Captured request: 30 74 08 40 40 00 00, which returned
    70 74 08 (OK) in the sniff. Returns the raw response (resp[0] == 0x70 on
    success)."""
    return _io_control(cable, bytes((0x30, 0x74, 0x08, 0x40, 0x40, 0x00, 0x00)))


# -- Live data (service 0x21 readDataByLocalIdentifier) ------------------------
# PROTOTYPE for a future "live data / measured values" view - NOT yet wired into the UI or
# the DRIVER descriptor. Captured from the scan tool's live-data poll on this 8DS (diag
# channel 0x7E0/0x7E8, KWP2000, NO session, NO security - the same surface identify() uses).
# The tool read record local-ids 0x50/0x51/0x52/0x53/0x55 in a repeating loop (service 0x21),
# each answering a multiframe `61 <id> <block>`. The block is a packed structure of many
# physical values; the sniff has no field labels (the tool decodes it internally) so we
# return the RAW block per id and leave the field map as a TODO. The `length` below is the
# payload length (bytes after the `61 <id>` echo) observed on the test car - a quick framing
# sanity check, not a hard gate (a block may be shorter if a field is unpopulated).
#
# Reference blocks (first clean read, hex, payload after `61 <id>`), for future decode work:
#   0x50 ( 9 B): 05 00 00 00 00 00 C1 00 21
#   0x51 (56 B): 00 00 00 00 20 11 DF 13 2F 87 2D E6 BB 54 00 00 00 5B E9 00 00 00 00 00 C1
#                86 00 00 00 02 00 00 00 00 00 00 00 00 80 00 00 00 C2 32 06 BD 10 00 00 00
#                00 00 00 00 03 20
#   0x52 (46 B): 00 00 00 00 03 C0 00 00 00 00 00 00 8F 64 03 E0 FF FF FF FF 03 D4 00 00 00
#                00 80 00 00 05 00 00 00 00 00 00 00 00 00 00 07 00 80 00 7F FF
#   0x53 (74 B): FF FF FF FF C1 86 00 00 00 19 99 00 ... (mostly 00 filler on this car)
#   0x55 (104 B): FF FF FF FF 00 00 00 00 7F FF 00 00 00 09 8C 01 09 21 19 0C 00 04 04 ...
#                 (contains what looks like a packed date/time 18 28 12 06 and ASCII 'CCM')
LIVE_DATA_IDS = [
    # (local id, observed payload length)   -- field map TODO
    (0x50,   9),
    (0x51,  56),
    (0x52,  46),
    (0x53,  74),
    (0x55, 104),
]


def _read_rli(uds, rli: int) -> bytes:
    """Read one KWP readDataByLocalIdentifier (service 0x21) record and return the raw block
    (bytes after the `61 <rli>` echo). Raises on a negative / mismatched response. ISO-TP
    multiframe reassembly is handled by the transport, so the response is the whole block."""
    resp = uds.request(bytes((0x21, rli & 0xFF)))
    if not resp or resp[0] != 0x61 or resp[1] != (rli & 0xFF):
        raise RuntimeError(f"readDataByLocalId 21 {rli:02X} failed: "
                           f"{resp.hex() if resp else '(no reply)'}")
    return resp[2:]


def live_data(cable, ids=None) -> dict[int, bytes]:
    """Read the ECU's live-data records (service 0x21 readDataByLocalIdentifier) on the diag
    channel (11-bit 0x7E0/0x7E8, KWP2000, bare-3E keep-alive, no session/security - the path
    that already works on this ECU). Reads each record id in `ids` (default LIVE_DATA_IDS, the
    0x50/0x51/0x52/0x53/0x55 set the scan tool polled) and returns {id: raw_block_bytes}.

    The block is a packed structure of physical values whose field layout is not yet known
    (the bus sniff carried no labels), so the RAW bytes are returned for the caller/UI to
    decode later - see LIVE_DATA_IDS for the reference blocks and observed lengths. An id the
    ECU does not answer (7F) raises; pass a narrower `ids` list to skip it. Opens/closes the
    diag channel exactly as identify() does."""
    uds = UdsClient(cable, kwp=True)
    cable.open_can(BAUD, tp.ISOTP, DIAG_RX, DIAG_TX)
    tracer = getattr(cable, "tracer", None)
    try:
        uds.tester_present()
        out: dict[int, bytes] = {}
        for item in (ids if ids is not None else LIVE_DATA_IDS):
            rli, exp_len = item if isinstance(item, tuple) else (item, None)
            block = _read_rli(uds, rli)
            out[rli] = block
            if tracer:
                note = "" if exp_len is None else f" (expected {exp_len})"
                tracer.string(f"live 21 {rli:02X}: {len(block)} bytes{note}: {block.hex()}",
                              TraceLevel.DECODED)
        return out
    finally:
        cable.close_can()


# -- Self-describing driver descriptor (replaces DataBase.ini/.json) --
DRIVER = EcuDriver(
    id="Suzuki_Marelli_8DS",
    ecu_make="Marelli",
    ecu_type="Multijet MJD 8DS",
    part_numbers=("33920-60P01",),
    checksum_module="",
    options={"speed": "ignored", "data": "ignored",
             "comms": "unused", "security": "unused"},
    connection="CAN",
    can_read=True, can_write=True, auto_checksum=True, frm_time=5,   # write() stubbed - rebuild TODO
    applications=[
        Application("Suzuki", "Swift", "1.3 JTDM (DDiS)"),
    ],
    read=read, write=write_calib, identify=identify,   # write_calib = calib-only 0x1C0000..;
                                                       # write_full = full 0x020000.. restore
)
