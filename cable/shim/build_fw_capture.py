"""
build_fw_capture.py - compile the Ap02 firmware-capture shim with zig cc, check its
exports, and pack it into an MPPS .Drv (utils/mpps_pack.py).

    py -3 openmpps\\cable\\shim\\build_fw_capture.py

Outputs (next to this script):
    Ap02_fw_capture.dll   the compiled 32-bit shim (undecorated AM_* exports)
    Ap02_fw_capture.Drv   the packed driver MPPS loads in place of its Ap02.Drv

Also stages the genuine decrypted driver the shim forwards to, from cable/dll/Ap02.dll
(produced by Setup.bat) to %USERPROFILE%\\mpps_shim\\Ap02_real.dll. Deploying, the
re-flash and restoring the original driver are manual steps (printed at the end).

Requires zig on PATH (https://ziglang.org) - its clang/lld cross-compiles the 32-bit
DLL; the .def file keeps the stdcall exports undecorated (MPPS resolves them by name).
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))                 # ...\openmpps\cable\shim
REPO = os.path.dirname(os.path.dirname(HERE))                      # ...\openmpps
sys.path.insert(0, os.path.join(REPO, "utils"))
from mpps_pack import pack_drv, pe_info                            # noqa: E402

AM_NAMES = [
    "AM_GetDevice", "AM_CloseDev", "AM_Read", "AM_Write", "AM_GetQueue",
    "AM_SetTimeOuts", "AM_SetBaud", "AM_SetChars", "AM_SetLatencyTimer",
    "AM_GetLatencyTimer", "AM_GetVolts", "AM_SetKeys", "AM_Reset", "AM_OpenCan",
]

SRC = os.path.join(HERE, "fw_capture.c")
DEF = os.path.join(HERE, "fw_capture.def")
DLL = os.path.join(HERE, "Ap02_fw_capture.dll")
DRV = os.path.join(HERE, "Ap02_fw_capture.Drv")
REAL_SRC = os.path.join(REPO, "cable", "dll", "Ap02.dll")
STAGE_DIR = os.path.join(os.environ["USERPROFILE"], "mpps_shim")


def main() -> int:
    if not os.path.exists(REAL_SRC):
        print(f"{REAL_SRC} not found - run Setup.bat first (it unpacks the MPPS drivers).")
        return 1
    if shutil.which("zig") is None:
        print("zig not found on PATH - install it from https://ziglang.org")
        return 1

    print("[1] compiling with zig cc ...")
    subprocess.run(["zig", "cc", "-shared", "-target", "x86-windows-gnu", "-O2",
                    "-o", DLL, SRC, DEF], check=True, cwd=HERE)

    dll = open(DLL, "rb").read()
    info = pe_info(dll)
    print(f"    {len(dll)} bytes, imports {info['imports']}")
    assert info["pe32"], "not a 32-bit PE"
    assert info["relocations"], "no base relocations (MPPS's mapper needs them)"
    missing = [n for n in AM_NAMES if n not in info["exports"]]
    assert not missing, f"missing AM_* exports: {missing}"
    decorated = [n for n in info["exports"] if "@" in n or n.startswith("_AM")]
    assert not decorated, f"decorated exports leaked: {decorated}"
    print("    exports OK (all 14 AM_* present, undecorated)")

    print("[2] packing to .Drv ...")
    drv = pack_drv(dll)                     # verified: decrypts back to the DLL
    with open(DRV, "wb") as f:
        f.write(drv)
    print(f"    {DRV}: {len(drv)} bytes (verified)")

    print("[3] staging the genuine driver the shim forwards to ...")
    os.makedirs(STAGE_DIR, exist_ok=True)
    shutil.copy(REAL_SRC, os.path.join(STAGE_DIR, "Ap02_real.dll"))
    print(f"    {STAGE_DIR}\\Ap02_real.dll  <- {REAL_SRC}")

    drives = r"C:\Program Files\MPPS V18\Drives"
    print()
    print("=" * 74)
    print("BUILT. To capture the firmware MPPS writes to a cable in bootloader mode:")
    print("  1. Back up the genuine driver (admin prompt):")
    print(f'       copy "{drives}\\Ap02.Drv" "%USERPROFILE%\\mpps_shim\\Ap02.Drv.bak"')
    print("  2. Drop in the capture shim:")
    print(f'       copy /Y "{DRV}" "{drives}\\Ap02.Drv"')
    print("  3. Put the cable in bootloader mode (0xAA):  py -3-32 openmpps\\utils\\mpps_cable_brick.py")
    print("  4. Start MPPS and let it re-flash the cable (it ends back in 0x55).")
    print(f"  5. The image is {STAGE_DIR}\\firmware_at_1E00.bin")
    print("  6. RESTORE the genuine driver from the .bak.")
    print("=" * 74)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
