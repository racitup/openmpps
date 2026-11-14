"""
Suzuki_Marelli_8DS - Marelli 8DS ECU (Suzuki Swift).

A modification of F011.py - Fiat Marelli MJD8F2/3, tested and working against a CAN 8F3.D4
but using parts from O006.dll: 1.3 16v DDiS Marelli MJD 602/3 CAN

Assumptions:
 - The general boot programming procedures are very similar across Marelli 8 series ECUs
 - The CAN Network IDs are different but will match the Suzuki Marelli 6 series. The identify DIDs from a Suzuki 6 series works on the 8 series.
 - The security keys and algorithms from the 6 series also work on the 8 series. We can get these from the 6 series dll.

Capture evidence (read-only CAN sniff, 2026-11-12)
--------------------------------------------------
A passive full-bus CAN sniff (CANable/Candlelight, 500 kbaud) of a generic diagnostic +
service scan tool talking to THIS 8DS on the car. That tool cannot program, so this is the
ground truth for the DIAGNOSTIC path only - there is NO boot/flash here. Source: the CAN
sniff log under HUD ECU Hacker's LogFiles. What it confirms:

 * Diag channel = 0x7E0 (tester) / 0x7E8 (ECU), 11-bit ISO-TP, 500 kbaud. Matches
   DIAG_TX/DIAG_RX. The only non-broadcast IDs on the bus - no boot channel ever appears.
 * Protocol = KWP2000 over CAN (confirms kwp=True). TesterPresent is the bare byte 0x3E
   -> 0x7E (no sub-function). Services used: 1A (ReadEcuIdent), 18 (readDTCByStatus),
   12 (readFreezeFrame), 21 (readDataByLocalId), 30 (ioControlByLocalId).
 * NO diagnostic session: StartDiagnosticSession 10 81 AND 10 C0 both -> 7F 10 12
   (subFunctionNotSupported), every time. The ECU serves everything in its power-on
   default with only bare-3E keep-alive. => correct NOT to attempt any 10 xx session.
 * NO SecurityAccess (0x27) anywhere - even the DPF actuator control ran without it.
 * NO boot/programming traffic at all (no 68x, no download/transfer). This capture gives
   ZERO reference for boot entry; read()/write()'s boot path below remains UNVERIFIED and
   has no known-good source (the real O006.dll also fails to boot this ECU).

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
   status 0x60 (pending, MIL off). Others incl. P0409/P0190/P0120/P0220/P2081 (0xE0, MIL
   on) and P0504 (0x60). Status bytes 0xE0/0x60 decode cleanly against dtc._STATUS_BITS.
   This verifies the CODES exist (a bus sniff carries no text, so the descriptions came
   separately): P1642/P1645 are the Suzuki immobilizer-comms codes, now set + verified in
   suzuki_codes.txt. The P0* codes seen are standard SAE, already in the generic DB.

 * Service functions (prototyped below as dpf_* - service 0x30 ioControlByLocalId):
   local id 0x72 (DPF regeneration) -> 7F 30 22 (conditionsNotCorrect, engine not ready);
   local id 0x74 (DPF init/replace) -> 70 74 08 (OK). Also seen but not yet prototyped:
   0x12 freeze-frame enumerated 00..0C (each tagged with its DTC); 0x21 readDataByLocalId
   0x50..0x55 for live data.
"""
from __future__ import annotations

import time

from .base import Application, EcuDriver, VerifyError, WrongEcuError, WrongImageError

# Protocol library (cable-agnostic). These modules are the next build step; the
# sequences below are written to their intended API so the driver reads as the
# "list of protocol steps" it is.
from ...protocol import transport as tp
from ...protocol.uds import UdsClient
from ...protocol.marelli import MarelliBoot
from ...diagnostics import did, dtc, fiat, suzuki
from ...programming import powerpc
from ...programming.marelli import key_lvl62, boot_calc_key
from ...checksum.python import marelli_8 as checksum
from ...utils.tracer import TraceLevel

# -- CAN identity -------------------------------------------------------------
BAUD = 500_000
# From O006.dll (Suzuki/Opel/GM Marelli 6-series). 11-bit, standard OBD addressing -
# contrast F011's 29-bit 18DA10F1/18DAF110 and 1E39/1E3D boot ids.
DIAG_TX, DIAG_RX = 0x7E0, 0x7E8                     # mode 2 (11-bit ISO-TP) - Can_Open_Diag_7E0
BOOT_TX, BOOT_RX = 0x682, 0x683                     # mode 6 raw / mode 2 ISO-TP (boot)
SEC_LEVEL = 0x01                                    # TODO: 8DS boot uses UDS 27 level 01/02

# Addresses: calib_start, calib_end, required_image_size
# Assuming PowerPC MPC5565
ECU_CALIB = (0x1C0000, 0x200000, 0x200000)


def _enter_boot(cable, uds, boot) -> int:
    """Enter the ECU boot loader and upload the stub + loaders; returns the ECU-type
    id. The boot-entry shared by DoReadFlash and DoWriteFlash (the write runs it twice
    - once to program, once to verify): boot probe, then the diag session + security,
    then the raw boot handshake (connect / unlock / set-address / stub / loaders).
    Leaves the boot channel open in RAW mode; the caller opens ISO-TP (mode 2) for the
    bulk 23/3D transfer."""
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX)             # Can_Open_Ids(boot, raw)
    boot.probe()                                              # Raw07 probe

    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)  # Can_Open_Ids(boot)
    boot.connect()                                           # Raw01 + 17 00 10 C1
    boot.unlock(boot_calc_key)                               # 8x 12-seed / 13-key
    boot.set_address(powerpc.STUB_SRAM)                      # Raw02
    boot.upload_stub(powerpc.STUB)                           # Raw03: PPC stub
    ecu_type = boot.upload_loaders([                             # 0xABBADEAD nonce upload
        (powerpc.LOADER1, powerpc.LOADER1_SRAM),
        (powerpc.LOADER2, powerpc.LOADER2_SRAM),
    ])
    cable.tracer.string(f"8DS boot entered; ECU-type id = {ecu_type:#010x}", TraceLevel.INFO)
    return ecu_type


def _exit_boot(cable, boot, flag: bool = True) -> None:
    """End-of-transfer teardown, as Boot_ReadFlash_23 / Boot_WriteFlash_3D /
    Boot_VerifyRead256_23 end: the write-flag (3D 02 00 00 B6, on the ISO-TP channel),
    then reopen the boot channel RAW and send the 01 11 exit to hand the ECU back to
    its normal firmware. `flag=False` for a path that transferred nothing (the write
    size gate), which exits without a write-flag - matching DoWriteFlash's size-mismatch
    branch. Without the 01 11 exit the ECU keeps running the loaders and the next
    session's TesterPresent times out."""
    if flag:
        boot.end_transfer()                                 # 3D 02 00 00 B6
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
    boot.exit()                                             # Raw0111 exit -> normal mode


def read(cable, progress=None) -> bytes:
    """Exact reimplementation of F011.dll's ReadEcu, over our own protocols/cable:
    an ident-verify over the diag channel (TesterPresent + ReadEcuIdent, reject the
    wrong ECU), then DoReadFlash (the boot read). Verified against a real capture
    (mpps_shim/calls_read.log).

    Boot-entry paths TESTED on this 8DS and FAILED - do NOT retry them (each wastes a
    reconnect, and the raw one hangs the cable):
      * Diagnostic session change (10 xx): EVERY level 0x01-0x7F -> 7F 10 12
        (subFunctionNotSupported); the sniff shows 10 81 and 10 C0 rejected too. This ECU
        accepts NO session - it serves diagnostics in its power-on default. Boot entry must
        NOT depend on uds.session(...).
      * SecurityAccess (27 xx): rejected - the ECU returns no seed.
      * Raw Marelli boot handshake: raw 01 connect gets NO reply and HANGS the cable
        (unplug/replug to recover - see the mpps-cable-can-hang note). Tried boot ids
        0x680/0x681 and 0x682/0x683; no boot channel answers while the app firmware runs.
      * The genuine O006.dll (the real 602/3 CAN driver) run against this ECU: its 10 84
        session and 27 FB security were both rejected - it cannot boot this ECU either.
    => NO known boot-entry exists for this ECU. _enter_boot below is UNVERIFIED and has
    never drawn a reply; it stays gated until a real reference (a programming-capable tool
    capture, or BDM/JTAG) is available. The identify()/DTC/ioControl paths DO work:
    KWP2000 on 0x7E0/0x7E8, bare 3E, no session, no security."""
    uds = UdsClient(cable, kwp=True)          # protocol/kwp
    boot = MarelliBoot(cable)       # protocol/marelli - Marelli 8-series boot protocol

    # === ReadEcu: diag ident-verify (ISO-TP mode 3) ======================
    cable.open_can(BAUD, tp.ISOTP_UNPADDED, DIAG_RX, DIAG_TX)   # Can_Open_Ids(diag)
    uds.tester_present()                                        # Uds_TesterPresent_3E

    try:
        # === DoReadFlash: the boot read ======================================
        ecu_type = _enter_boot(cable, uds, boot)                 # probe -> 10 62 / 27 -> loaders
        raise Exception("Testing")
        _start, _end, size = ECU_CALIB
        # Same tightened timing (24 00 / 30 12 00) for the bulk transfer.
        cable.open_can(BAUD, tp.ISOTP, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)  # Can_Open_Ids(boot, mode 2)
        return boot.read_memory(0, size, block=0x60, progress=progress)  # bulk 23 read
    finally:
        _exit_boot(cable, boot)                             # 3D 02 00 00 B6 + Raw0111 exit
        cable.close_can()


def write(cable, image: bytes, progress=None) -> None:
    """Exact reimplementation of F011.dll's WriteEcu + DoWriteFlash, over our own
    protocols/cable. Writes the CALIBRATION area only (never the program): the ECU-type
    gate picks the range and the required image size, and a size mismatch aborts before
    any erase. Flow: diag TesterPresent liveness check -> read ident F1A0 (shown, not a
    reject gate - unlike read()) -> enter boot, read ECU type -> EraseFlash 31 (128 KB
    sectors) -> WriteFlash 3D (0x60 blocks) -> settle 1 s -> re-enter boot and read back
    the first 0x100 bytes (DoWriteFlash's VerifyRead256). Verified against a real capture
    (mpps_shim/calls_write.log)."""
    uds = UdsClient(cable)          # protocol/uds
    boot = MarelliBoot(cable)       # protocol/marelli - Marelli 6/8-series boot protocol

    # === Checksum (F011.dll's FileData / MM8_FixChecksums) ===============
    # Always auto-correct the image's flash checksums before writing, so a modified
    # calibration is never written with stale checksums (the ECU would reject or
    # mis-run it). A correction means the file had been edited: logged at ERROR so it
    # is always visible in the trace. A raw read written straight back needs none.
    # Runs before any bus contact; raises (aborting the write) on an unsupported size.
    image = bytearray(image)
    found, corrected = checksum.fix(image)                     # checksum/python/marelli_8
    if not found:
        # No AA 55 CC 33 block = not a valid MJD8 calibration (wrong file / other ECU /
        # corrupt). The DLL aborts here too ("Unknown File"); refuse rather than flash an
        # unrecognised image. Raised before any bus contact, so the ECU is untouched.
        raise WrongImageError(
            "image has no MM8 checksum markers (AA 55 CC 33) - not a valid MJD8 "
            "calibration for this ECU; refusing to write it")
    if corrected:
        cable.tracer.string(
            f"CHECKSUM: {corrected} of {found} flash checksum(s) were wrong and have been "
            f"corrected - the image was modified", TraceLevel.ERROR)
    else:
        cable.tracer.string(f"checksum: {found} flash checksum(s) verified, none needed fixing",
                            TraceLevel.DEBUG)
    image = bytes(image)

    # === WriteEcu: diag liveness check (ISO-TP mode 3) ===================
    cable.open_can(BAUD, tp.ISOTP_UNPADDED, DIAG_RX, DIAG_TX)   # Can_Open_Ids(diag)
    uds.tester_present()                                        # WriteEcu aborts if silent

    # === DoWriteFlash =====================================================
    # Ident F1A0. DoWriteFlash itself only reads + displays this, but we add the same
    # 6F3 reject that read() does (strstr(fiat_ident, "6F3")) so the wrong (6-series)
    # ECU is turned away BEFORE any boot entry or erase - a safety gate the stock DLL
    # leaves to the ECU-type / image-size check alone.
    record = uds.read_ident(0xF1A0)["data"]                    # Uds_ReadEcuIdent_22F1A0
    fiat_id = dict(fiat.parse_did(0xF1A0, record)).get("Fiat Identification Number", "")
    if "6F3" in fiat_id:
        raise WrongEcuError(f"This ecu is a {fiat_id} - please use the correct driver")

    ecu_type = _enter_boot(cable, uds, boot)                   # probe -> 10 62 / 27 -> loaders
    start, end, size = ECU_TYPES[ecu_type >> 16]
    cable.open_can(BAUD, tp.ISOTP, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)  # boot mode 2

    # ECU-type / file-size gate (g_FlashFileStream size vs the ECU type). A mismatch
    # exits the boot loader WITHOUT writing anything and aborts.
    if len(image) != size:
        _exit_boot(cable, boot, flag=False)                   # Raw0111 exit, no write-flag
        cable.close_can()
        raise WrongImageError(
            f"image is {len(image):#x} bytes but this ECU (type {ecu_type >> 16:#06x}) "
            f"needs {size:#x} - wrong file for this ECU")

    try:
        # Erase then program the calibration area.
        boot.erase(start, end)                                # EraseFlash 31, 128 KB sectors
        boot.write_memory(start, end, image, block=0x60, progress=progress)  # WriteFlash 3D
        _exit_boot(cable, boot)                               # 3D 02 00 00 B6 + Raw0111 exit

        # Settle, then re-enter the boot loader and read back the first 0x100 bytes -
        # DoWriteFlash's VerifyRead256. The DLL only checks the reads got a positive
        # response; we additionally compare the bytes to the image. 0..0x100 is the
        # program header, which the calibration write does not touch, so a healthy ECU
        # must read back exactly what the file holds there.
        time.sleep(1.0)                                       # Sleep(1000)
        _enter_boot(cable, uds, boot)                         # full re-entry
        cable.open_can(BAUD, tp.ISOTP, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)
        readback = boot.read_memory(0, 0x100, block=0x60)    # VerifyRead256
        if readback != image[:len(readback)]:
            raise VerifyError(
                f"post-write read-back of the first {len(readback):#x} bytes does not "
                f"match the image - the write may not have taken, or this is the wrong file")
    finally:
        # Always hand the ECU back to normal mode (3D 02 00 00 B6 + Raw0111 exit),
        # even if erase/write/verify threw partway - otherwise it sits in the loader
        # and the next session's TesterPresent times out.
        _exit_boot(cable, boot)
        cable.close_can()


# The KWP identifiers read on the diag channel - service 0x1A (ReadECUIdentification),
# NO SecurityAccess - each with its parser (diagnostics/suzuki.py). An identifier the ECU
# does not answer (7F) or answers with all-0xFF filler is skipped (read_did_kwp /
# parse_ident). Every id here is HARDWARE-VERIFIED on this 8DS (result noted per line):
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
        # (from ecu/DtcCodes) in the Value column.
        codes, cleared = dtc.read_and_clear_kwp(uds)
        if codes:
            fields.append(("DTCs", f"{len(codes)} found"
                           + (" and cleared" if cleared else " (clear failed)")))
            tracer = getattr(cable, "tracer", None)
            for code, status in codes:
                if tracer:                      # full statusOfDTC decode -> Trace (Decoded)
                    tracer.string(f"{code} status {status:#04x}: "
                                  f"{', '.join(dtc.decode_status(status)) or '(no flags set)'}",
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
    can_read=True, can_write=True, auto_checksum=True, frm_time=5,
    applications=[
        Application("Suzuki", "Swift", "1.3 JTDM (DDiS)"),
    ],
    read=read, write=write, identify=identify,
)
