"""
Deliberately put the cable into BOOTLOADER mode (dev_type 0xAA) via AM_Reset.

Run with the 32-bit interpreter from the folder above openmpps:
    py -3-32 openmpps/utils/mpps_cable_brick.py

Reads and prints dev_type, exits if the cable is already in bootloader mode
(0xAA), otherwise sends ONE AM_Reset (control code 0x8000 = hard MCU reset into
the bootloader), waits for the cable to re-enumerate and prints dev_type again.

WARNING: the bootloader state persists across power-cycles. So far only
starting genuine MPPS has been seen to bring the cable back to application
mode (0x55). Used to capture MPPS's recovery sequence with the Ap02 shim.
"""
import os
import sys
import time

# Make the openmpps package importable regardless of CWD.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from openmpps.cable.mpps_cable import MPPSCable
from openmpps.utils.mpps_loader import ensure_mpps_host

BOOTLOADER = 0xAA
MODES = {0x55: "Ap02 application", 0x5A: "Ap03 application", 0xAA: "BOOTLOADER"}
SILENT = lambda rows, level: None    # noqa: E731 - quiet render callback


def read_dev_type(retries: int = 1, delay: float = 0.0):
    """Open the cable and return (dev_type, fw_ver), or (None, None) if not present.
    Retries while the device is mid-re-enumeration (AM_GetDevice zeros the struct
    when 0 devices are found, so dev_type reads 0)."""
    for _ in range(retries):
        cable = None
        try:
            cable = MPPSCable(SILENT)
            dt, fw = cable.dev.dev_type, cable.dev.fw_ver
            if dt in MODES:
                return dt, fw
        except Exception:
            pass
        finally:
            if cable is not None:
                try:
                    cable.unload()
                except Exception:
                    pass
        if delay:
            time.sleep(delay)
    return None, None


def describe(dt, fw):
    return f"dev_type=0x{dt:02X} ({MODES.get(dt, 'unknown')}) fw=0x{fw:04X}"


def main() -> int:
    before, fw = read_dev_type()
    if before is None:
        print("No cable detected. Plug it in (and close MPPS/OpenMPPS) and re-run.")
        return 1
    print(f"BEFORE: {describe(before, fw)}")

    if before == BOOTLOADER:
        print("Cable is already in bootloader mode - nothing to do.")
        return 0

    print("Sending AM_Reset (0x8000)...")
    cable = MPPSCable(SILENT)
    try:
        cable.AM_Reset()
    finally:
        try:
            cable.unload()
        except Exception:
            pass

    print("Waiting for the cable to re-enumerate...")
    after, fw2 = read_dev_type(retries=12, delay=1.5)    # up to ~18 s
    if after is None:
        print("AFTER:  cable did not re-appear within the timeout - unplug/replug and re-run to read its state.")
        return 2
    print(f"AFTER:  {describe(after, fw2)}")
    return 0 if after == BOOTLOADER else 3


if __name__ == "__main__":
    ensure_mpps_host()          # the cable drivers only initialise in an Mpps-named process
    raise SystemExit(main())
