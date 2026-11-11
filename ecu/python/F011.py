"""
F011 - Marelli MJD8F2/3 (Fiat/Alfa/Lancia 1.3-2.3 JTDM), part 55255948.

A stand-alone Python re-implementation of the MPPS V18 F011.Drv/F011.dll ECU driver,
built by reverse engineering that DLL (md5 e4e65a0d...; see the step map below).
The driver itself holds only the ECU's identity and the ORDER of protocol steps; all
the actual bus work lives in the cable-agnostic protocol library (openmpps.protocol),
and all MPPS cable framing (the 30 11 opcode, the [len][payload] reply) lives in the
MPPSCable class. Swap in another Cable (e.g. a candleLight CAN interface) and this
driver is unchanged.

=============================================================================
VERIFIED PROTOCOL (from F011.dll)
=============================================================================
CAN: 500 kbit/s, 29-bit ids. Two channels, re-opened (not stacked) as the flow
moves between them - the firmware transport mode is set per open:

  diag   TX 18DA10F1  RX 18DAF110   mode 3  ISO-TP, exact DLC   (normal UDS)
  boot   TX 1E394001  RX 1E3D4001   mode 6  RAW 8-byte frames   (boot handshake)
                                     mode 2  ISO-TP, padded      (23/3D bulk xfer)

Transport is done IN THE CABLE FIRMWARE: the driver hands a whole UDS payload to
the cable and gets a whole UDS response back. (On the MPPS cable, Uds_Request
prepends one ISO-TP length byte and the firmware emits SF/FF+CF from it; a raw
cable would run ISO-TP in protocol/isotp.py instead. Either way the driver is the
same.)

READ  (DoReadFlash @0x403084), returns the full image (0 .. size):
  1. boot(mode6): Raw07 probe
  2. diag(mode3): DiagSessionControl 10 62 ; SecurityAccess 27 62/63 (seed->key)
  3. boot(mode6): Raw01 connect ; Raw12/13 unlock x4 ; Raw02 set-address 40010000 ;
                  Raw03 upload stub ; upload loaders + read ECU type id
  4. boot(mode2): ReadMemoryByAddress 23, 0x60-byte blocks, 0..size
  5. finish: 3D 02 00 00 B6 write-flag ; Raw01/11 exit

WRITE (DoWriteFlash @0x403244), writes the CALIBRATION area only (never program):
  1. diag ident F1A0 (confirm this ECU)
  2. boot(mode6) Raw07 probe
  3. diag(mode3): 10 62 ; 27 62/63
  4. boot(mode6): Raw01 ; Raw12/13 ; Raw02 40010000 ; Raw03 stub ; loaders + ECU type
  5. boot(mode2): EraseFlash 31 (128 KB/0x20000 sectors) ; WriteFlash 3D (0x60 blocks)
  6. Sleep 1 s, then re-enter boot (repeat 3-4) and VerifyRead256 23 (first 0x100 bytes)
  7. finish: 3D 02 00 00 B6 ; Raw01/11 exit

ECU-type gate (g_EcuTypeId >> 16, read during the loader upload) selects the range
and the required image size:

  0x5565 / 0x5554 -> calib 1C0000..200000, image 2.0 MB
  0x5553          -> calib 140000..180000, image 1.5 MB

SecurityAccess (level 0x62): request seed sub-func 0x62, 4-byte big-endian seed;
key = Uds_SecurityAccess_CalcKey(seed); send key sub-func 0x63. The algorithm is in
programming/marelli.py (key_lvl62), verified against the DLL:
  k = seed; repeat 6x: k = rotl((k + 0x281D4AA3) ^ 0x10478565, 2)
                       if that value & 0x40000000: k = rotl(k ^ 0x5AA11AA1, 4)
                       k = k + 0x0512DC1A

The UI Speed and Data options are read by WriteEcu but never used; Comms and
Security host callbacks are not resolved at all (see options= below).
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
from ...diagnostics import did, dtc, fiat
from ...programming import powerpc
from ...programming.marelli import key_lvl62, boot_calc_key
from ...checksum.python import marelli_8 as checksum
from ...utils.tracer import TraceLevel

# -- CAN identity -------------------------------------------------------------
BAUD = 500_000
DIAG_TX, DIAG_RX = 0x18DA10F1, 0x18DAF110          # mode 3 (ISO-TP exact DLC)
BOOT_TX, BOOT_RX = 0x1E394001, 0x1E3D4001          # mode 6 raw / mode 2 ISO-TP
SEC_LEVEL = 0x62                                    # SecurityAccess request sub-func

# ECU-type id (high word) -> (calib_start, calib_end, required_image_size).
# Read is always 0..image_size; write targets calib_start..calib_end.
ECU_TYPES = {
    0x5565: (0x1C0000, 0x200000, 0x200000),
    0x5554: (0x1C0000, 0x200000, 0x200000),
    0x5553: (0x140000, 0x180000, 0x180000),
}


def _enter_boot(cable, uds, boot) -> int:
    """Enter the ECU boot loader and upload the stub + loaders; returns the ECU-type
    id. The boot-entry shared by DoReadFlash and DoWriteFlash (the write runs it twice
    - once to program, once to verify): boot probe, then the diag session + security,
    then the raw boot handshake (connect / unlock / set-address / stub / loaders).
    Leaves the boot channel open in RAW mode; the caller opens ISO-TP (mode 2) for the
    bulk 23/3D transfer."""
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX)             # Can_Open_Ids(boot, raw)
    boot.probe()                                              # Raw07 probe
    cable.open_can(BAUD, tp.ISOTP_UNPADDED, DIAG_RX, DIAG_TX)  # Can_Open_Ids(diag)
    uds.session(0x62)                                         # DiagnosticSessionControl 10 62
    uds.security_access(SEC_LEVEL, key_lvl62)                 # SecurityAccess 27 62 / 27 63
    # DoReadFlash/DoWriteFlash tighten the timing (24 00 / 30 12 00) for the boot work.
    cable.open_can(BAUD, tp.RAW, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)  # Can_Open_Ids(boot)
    boot.connect()                                           # Raw01 + 17 00 10 C1
    boot.unlock(boot_calc_key)                               # 8x 12-seed / 13-key
    boot.set_address(powerpc.STUB_SRAM)                      # Raw02
    boot.upload_stub(powerpc.STUB)                           # Raw03: PPC stub
    return boot.upload_loaders([                             # 0xABBADEAD nonce upload
        (powerpc.LOADER1, powerpc.LOADER1_SRAM),
        (powerpc.LOADER2, powerpc.LOADER2_SRAM),
    ])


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
    (mpps_shim/calls_read.log)."""
    uds = UdsClient(cable)          # protocol/uds
    boot = MarelliBoot(cable)       # protocol/marelli - Marelli 6/8-series boot protocol

    # === ReadEcu: diag ident-verify (ISO-TP mode 3) ======================
    cable.open_can(BAUD, tp.ISOTP_UNPADDED, DIAG_RX, DIAG_TX)   # Can_Open_Ids(diag)
    uds.tester_present()                                        # Uds_TesterPresent_3E
    record = uds.read_ident(0xF1A0)["data"]                     # Uds_ReadEcuIdent_22F1A0
    fiat_id = dict(fiat.parse_did(0xF1A0, record)).get("Fiat Identification Number", "")
    # F011.dll ReadEcu: strstr(fiat_ident, "6F3") - a match is the wrong ECU (this
    # driver is the 8-series; a 6-series ECU uses the F007 driver).
    if "6F3" in fiat_id:
        raise WrongEcuError(f"This ecu is a {fiat_id} - please use the correct driver")

    # === DoReadFlash: the boot read ======================================
    ecu_type = _enter_boot(cable, uds, boot)                 # probe -> 10 62 / 27 -> loaders
    _start, _end, size = ECU_TYPES[ecu_type >> 16]
    # Same tightened timing (24 00 / 30 12 00) for the bulk transfer.
    cable.open_can(BAUD, tp.ISOTP, BOOT_RX, BOOT_TX, delay=0, cf_separation=0)  # Can_Open_Ids(boot, mode 2)
    try:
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


# The DIDs EcuData reads on the diag channel, each with the parser for its layout
# (mirrors F011.dll: F1A0 identity block + the immobiliser/odometer status DIDs).
# A DID the ECU does not answer is simply skipped.
# TODO: move generic functionality to generic
IDENT_DIDS = [
    (0xF1A0, fiat.parse_did),      # ECU identification block (HW/SW numbers, ISO code)
    (0x2000, fiat.parse_did),      # immobiliser status bits
    (0x2001, fiat.parse_did),      # odometer (km)
    (0x2002, fiat.parse_did),      # odometer at last programming
    (0x2003, fiat.parse_did),      # ECU flash count
    (0x2010, fiat.parse_did),      # ECU programming status
]


def identify(cable, make=None) -> dict:
    """Read the ECU identity on the diag channel: the same DIDs F011.dll's EcuData
    reads, each decoded to labelled fields (see diagnostics/fiat.py). `make` is the
    vehicle OEM (from the UI/driver descriptor, e.g. 'Fiat'), used to resolve DTC text
    OEM-first then generic. Returns {'fields': [(label, value), ...]}."""
    uds = UdsClient(cable)                      # protocol/uds
    cable.open_can(BAUD, tp.ISOTP_UNPADDED, DIAG_RX, DIAG_TX)
    try:
        uds.tester_present()
        fields: list = []
        for did_num, parser in IDENT_DIDS:
            fields += did.read_did_uds(uds, did_num, parser)
        # Read and clear DTCs, as F011.dll's EcuData does (some ECUs will not
        # program while fault codes are stored). Each code goes in the Name column,
        # its description (dtc-database, OEM-first then generic) in the Value column.
        codes, cleared = dtc.read_and_clear_uds(uds)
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


# -- Self-describing driver descriptor (replaces DataBase.ini/.json for F011) --
DRIVER = EcuDriver(
    id="F011",
    ecu_make="Marelli",
    ecu_type="Multijet MJD8F2/3",
    part_numbers=("55255948",),
    checksum_module="Fiat Marelli MJD",          # auto-checksum handled by the ECU type gate
    # WriteEcu reads GetSpeed/AskReadLen but never uses them; GetComms/GetSecurity
    # are not resolved. (Matches DataBase.json, from mpps_option_scan.)
    options={"speed": "ignored", "data": "ignored",
             "comms": "unused", "security": "unused"},
    connection="CAN",
    can_read=True, can_write=True, auto_checksum=True, frm_time=5,
    applications=[
        Application("Alfa Romeo", "Mito", "1.3 JTDM"),
        Application("Fiat", "500", "1.3 JTDM"),
        Application("Fiat", "Doblò", "1.3 JTDM"),
        Application("Fiat", "Ducato", "2.0 JTDM"),
        Application("Fiat", "Ducato", "2.3 JTDM"),
        Application("Fiat", "Fiorino", "1.3 JTDM"),
        Application("Fiat", "Grande Punto", "1.3 JTDM"),
        Application("Fiat", "Qubo", "1.3 JTDM"),
        Application("Fiat", "Strada", "1.3 JTDM"),
        Application("Lancia", "Musa", "1.3 JTDM"),
        Application("Lancia", "Ypsilon", "1.3 JTDM"),
    ],
    read=read, write=write, identify=identify,
)
