"""
Re-flash the cable's application firmware from bootloader mode (dev_type 0xAA)
back to application mode (0x55) - the counterpart of mpps_cable_brick.py.

Run with the 32-bit interpreter from the folder above openmpps:
    py -3-32 openmpps/utils/mpps_cable_unbrick.py            # flash (asks first)
    py -3-32 openmpps/utils/mpps_cable_unbrick.py --dry-run  # build + check frames only
    py -3-32 openmpps/utils/mpps_cable_unbrick.py --dry-run --verify-capture calls_0xAA_frames.bin

Replicates exactly what genuine MPPS sends to a 0xAA cable (captured with the
Ap02 logging shim, calls_0xAA.log):
    AM_GetDevice                 -> dev_type 0xAA (bootloader), fw 0x0708
    AM_SetKeys(0xA5F1)           -> flash lock/key bytes for the bootloader
    32 AH AL          x58        -> erase a 512-byte page, acked 'U'
    33 AH AL LH LL data   x43    -> write a page (no checksum), acked 'U'
    AM_Reset (0x8000)            -> in bootloader mode: reboot; the bootloader
                                    finds a valid app header and launches it
Addresses in the frames are relative to the application base 0x1E00. The frames
are built from the AmtFlash 1.08.21 image (cable/firmware/), in MPPS's order:
erase 0xA200-0xBE00 and 0x0000-0x5400, then write 0x0000-0x54AD contiguously.

If any frame is not acknowledged the script stops WITHOUT resetting, so the
bootloader stays resident and the script can simply be run again.
"""
import argparse
import hashlib
import os
import sys
import time

# Make the openmpps package importable regardless of CWD.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from openmpps.cable.mpps_cable import MPPSCable
from openmpps.utils.mpps_cable_brick import read_dev_type, describe, SILENT
from openmpps.utils.mpps_loader import ensure_mpps_host

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE_PATH = os.path.join(HERE, "..", "cable", "firmware", "AmtFlash.1.08.21_image_at_1E00.bin")
IMAGE_SHA256 = "6dc14b6da06d1314ad8133bd6caa3e60c1db37650b2d11c9c8745560900399d3"

APP_BASE = 0x1E00          # physical flash address of frame address 0x0000
APP_END = 0x72AE           # exclusive; == image end, matches the app header
PAGE = 0x200               # C8051F380 flash page size
FLASH_KEYS = 0xA5F1        # FLKEY pair, delivered with AM_SetKeys
ACK, NAK = 0x55, 0xAA
BOOTLOADER, APPLICATION = 0xAA, 0x55

# Erase order exactly as genuine MPPS sends it (frame-relative addresses).
ERASE_PAGES = list(range(0xA200, 0xC000, PAGE)) + list(range(0x0000, 0x5600, PAGE))


def load_image(path=IMAGE_PATH) -> bytes:
    """Return the application bytes (physical 0x1E00..0x72AD), after checking them."""
    data = open(path, "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != IMAGE_SHA256:
        raise SystemExit(f"Firmware image hash mismatch:\n  {path}\n  got {digest}\n  "
                         f"expected {IMAGE_SHA256}\nRefusing to flash an unknown image.")
    app = data[APP_BASE:APP_END]
    if app[:4] != bytes((0x00, 0x20, APP_END & 0xFF, APP_END >> 8)):
        raise SystemExit("Firmware image header at 0x1E00 is not the expected start/end.")
    return app


def build_frames(app: bytes):
    """Return (erase_frames, write_frames) as genuine MPPS sends them."""
    erase = [bytes((0x32, a >> 8, a & 0xFF)) for a in ERASE_PAGES]
    write = []
    for off in range(0, len(app), PAGE):
        chunk = app[off:off + PAGE]
        n = len(chunk)
        write.append(bytes((0x33, off >> 8, off & 0xFF, n >> 8, n & 0xFF)) + chunk)
    return erase, write


def verify_against_capture(frames, capture_path) -> bool:
    """Compare the generated frames with a captured frame stream (calls_0xAA_frames.bin)."""
    captured = open(capture_path, "rb").read()
    generated = b"".join(frames)
    if generated == captured:
        print(f"Generated frames match the capture exactly ({len(captured)} bytes).")
        return True
    first = next((i for i, (a, b) in enumerate(zip(generated, captured)) if a != b),
                 min(len(generated), len(captured)))
    print(f"MISMATCH vs capture: generated {len(generated)} bytes, captured "
          f"{len(captured)} bytes, first difference at offset {first}.")
    return False


def wait_ack(cable, timeout: float = 3.0) -> bytes:
    """Wait for the 1-byte reply to a bootloader frame; b'' on timeout."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cable.AM_GetQueue() > 0:
            return cable.AM_Read(1)
        time.sleep(0.001)
    return b""


def send_frames(cable, frames, label) -> bool:
    for i, frame in enumerate(frames, 1):
        cable.AM_Write(frame)
        reply = wait_ack(cable)
        if reply != bytes((ACK,)):
            addr = (frame[1] << 8) | frame[2]
            print(f"\n{label} {i}/{len(frames)} at frame address 0x{addr:04X} "
                  f"(physical 0x{addr + APP_BASE:04X}) not acknowledged: "
                  f"{reply.hex() or 'no reply'}")
            return False
        print(f"\r{label} {i}/{len(frames)}", end="", flush=True)
    print()
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="build and check the frames, do not touch the cable")
    ap.add_argument("--verify-capture", metavar="FRAMES_BIN",
                    help="compare the generated frames with a captured frame stream")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args()

    app = load_image()
    erase, write = build_frames(app)
    print(f"Image OK: {len(app)} bytes at 0x{APP_BASE:04X}-0x{APP_END - 1:04X}; "
          f"{len(erase)} erase + {len(write)} write frames.")
    if args.verify_capture and not verify_against_capture(erase + write, args.verify_capture):
        return 4
    if args.dry_run:
        return 0

    before, fw = read_dev_type()
    if before is None:
        print("No cable detected. Plug it in (and close MPPS/OpenMPPS) and re-run.")
        return 1
    print(f"BEFORE: {describe(before, fw)}")
    if before != BOOTLOADER:
        print("Cable is not in bootloader mode - nothing to do.")
        return 0

    if not args.yes:
        answer = input("This erases and re-writes the cable's application flash. Type FLASH to continue: ")
        if answer.strip() != "FLASH":
            print("Aborted.")
            return 5

    cable = MPPSCable(SILENT)
    try:
        if cable.dev.dev_type != BOOTLOADER:
            print("Cable left bootloader mode unexpectedly - aborting.")
            return 3
        if cable.dll_name != "Ap02.dll":
            print(f"Cable was opened by {cable.dll_name}; this re-flash is only verified "
                  "through Ap02.dll - aborting.")
            return 3
        if not cable.dll.AM_SetKeys(FLASH_KEYS):
            print("AM_SetKeys(0xA5F1) failed - aborting before any erase.")
            return 3
        if not (send_frames(cable, erase, "Erase") and send_frames(cable, write, "Write")):
            print("Stopped WITHOUT resetting: the bootloader is still resident. Re-run to retry.")
            return 3
        print("Flash written. Rebooting into the application...")
        cable.AM_Reset()            # returns False: the device resets mid-request
    finally:
        try:
            cable.unload()
        except Exception:
            pass

    print("Waiting for the cable to re-enumerate...")
    after, fw2 = read_dev_type(retries=12, delay=1.5)
    if after is None:
        print("AFTER:  cable did not re-appear within the timeout - unplug/replug and "
              "check with mpps_cable_brick.py (it only reads if already 0xAA).")
        return 2
    print(f"AFTER:  {describe(after, fw2)}")
    return 0 if after == APPLICATION else 3


if __name__ == "__main__":
    ensure_mpps_host()          # the cable drivers only initialise in an Mpps-named process
    raise SystemExit(main())
