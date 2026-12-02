"""
marelli_8.py - proprietary MJD8 (MM8) flash-checksum layout for the Marelli MJD 8-series.

"MM8" is the DLL's own term (the MessageBoxA title "MM8 Checksum" in F011.dll) - most
likely Magneti Marelli 8-series (the MJD8F2/3 family). The 6-series (Suzuki/GM 602/603)
uses a different scheme and would get its own sibling (e.g. marelli_6.py).

WHERE the checksums live and WHICH ranges they cover, for the Fiat/Marelli MJD8F2/3
(the F011 family). The arithmetic itself is generic and lives in checksum.python.generic;
this module supplies only the proprietary bits: the block marker, the PowerPC
checksum-descriptor patterns, and the fixed stored-checksum offsets.

Reverse engineered from F011.dll's MM8_FixChecksums. The ECU verifies several checksums
over the calibration; each stored checksum is a big-endian 16-bit sum followed by its
one's-complement. The sum RANGES are not fixed - they are encoded as lis/addi immediates
in PowerPC checksum-descriptor code inside the calibration, which these patterns locate
(0xFE wildcards the immediate bytes) and the range bounds are read back out of.

Checksums fixed (2 MB image):
  * sector 0   : Sum8(0 .. 0x20000)          stored at 0x1FFFC (fixed offset)
  * map 1      : Sum16BE(start1 .. end1)      stored at marker+0x3E
  * map 2      : Sum16BE(start2 .. end2)      stored at marker+0x5A
  * map 3      : Sum16BE(0x20000 .. ABCDEFGH) stored at marker+0x3A
  * global     : Sum8(0 .. size)             stored at marker+0x0E
where (start,end) come from the descriptor the PAT_2MB_* patterns locate, and `marker`
is the offset of the AA 55 CC 33 block.
"""
from __future__ import annotations

from .generic import (be16, be32, find_delimiter, find_pattern, set_check16,
                      sign16, sum8, sum16be)

# AA 55 CC 33: the calibration block marker; also the base the stored checksums are
# offset from (MM8_FixChecksums / File_ParseIdentAndChecksum).
MARKER = bytes.fromhex("aa55cc33")

# PowerPC checksum-descriptor patterns (0xFE = wildcard over the immediate bytes). Each
# locates the lis/addi pair that loads a checksummed region's bounds.
PAT_2MB_A = bytes.fromhex("92affeaf73e0e0fe1cbf")   # 2 MB: outer locator
PAT_2MB_B = bytes.fromhex("182106e01b81091073fe")   # 2 MB: a bound descriptor

# Stored-checksum offsets, relative to the MARKER base.
OFF_MAP1 = 0x3E
OFF_MAP2 = 0x5A
OFF_MAP3 = 0x3A            # the ABCDEFGH-delimited region
OFF_GLOBAL = 0x0E

SECTOR0_CKSUM = 0x1FFFC    # sector-0 checksum (fixed offset, NOT marker-relative)
SECTOR0_END = 0x20000

PROG_ANCHOR = 0x1FFFFC     # program-health anchor verified by the ECU flash-finalize
                           # (prog_phase_worker case 0x12); value derived in fix()

SIZE_2MB = 0x200000
SIZE_15MB = 0x180000


def _ppc_bound(buf, hi_off: int, lo_off: int) -> int:
    """Decode a region bound from a descriptor: the byte at hi_off shifted into the
    high word (the lis high part) plus the sign-extended 16-bit value at lo_off (the
    addi low part) - i.e. the address a PPC `lis; addi` pair would form."""
    return (buf[hi_off] << 16) + sign16(be16(buf, lo_off))


def _fix16(buf, off: int, start: int, end: int) -> int:
    "Recompute Sum16BE over [start, end); rewrite the stored pair at `off` if it differs. 1 if changed."
    computed = sum16be(buf, start, end) & 0xFFFF
    if be16(buf, off) != computed:
        set_check16(buf, off, computed)
        return 1
    return 0


def _fix8(buf, off: int, start: int, end: int) -> int:
    "Recompute Sum8 over [start, end); rewrite the stored pair at `off` if it differs. 1 if changed."
    computed = sum8(buf, start, end) & 0xFFFF
    if be16(buf, off) != computed:
        set_check16(buf, off, computed)
        return 1
    return 0


def fix(image: bytearray, prog_start: int | None = None) -> tuple[int, int]:
    """Fix the MJD8 flash checksums in `image` (a mutable bytearray) IN PLACE, exactly
    as F011.dll's MM8_FixChecksums does. Returns (found, corrected): how many checksums
    were located and how many actually had to be changed. corrected == 0 means the image
    was already checksum-correct (e.g. an untouched read-back).

    `prog_start`, when given, is the KWP flash-download start address (d34) - write_full
    0x020000, write_calib 0x1C0000 - and writes the program-health anchor at PROG_ANCHOR so
    the ECU's KWP finalize (prog_phase_worker case 0x12, d42==d44) passes. Computed LAST, so
    it covers the corrected image. Left None (the default) for the boot-loader write path
    (F011.dll Boot_WriteFlash_3D), which streams raw bytes and never writes 0x1FFFFC.

    Raises NotImplementedError for a 1.5 MB (0x180000) image: that variant's descriptor
    arithmetic in the DLL is not yet hardware-validated, and writing a wrong checksum can
    leave the ECU unbootable, so it is refused rather than guessed. 2 MB is validated
    against a real image. A file with no AA 55 CC 33 marker returns (0, 0) unchanged."""
    buf = image
    size = len(buf)

    if find_pattern(buf, 0, size - 4, MARKER) == -1:
        return (0, 0)                               # not an MM8 calibration - leave as-is

    if size == SIZE_15MB:
        raise NotImplementedError(
            "1.5 MB (0x180000) MJD8 checksum is not yet validated - refusing to write a "
            "possibly-wrong checksum. Needs a 1.5 MB sample to verify MM8_FixChecksums.")
    if size != SIZE_2MB:
        raise NotImplementedError(f"MJD8 checksum: unsupported image size {size:#x}")

    corrected = 0
    found = 0

    # --- sector-0 checksum at 0x1FFFC (skipped if that dword is erased = 0xFFFFFFFF) ---
    if be32(buf, SECTOR0_CKSUM) != 0xFFFFFFFF:
        corrected += _fix8(buf, SECTOR0_CKSUM, 0, SECTOR0_END)
        found += 1

    base = find_pattern(buf, 0, size - 4, MARKER)   # checksum-table base (marker offset)

    # --- two calibration-map 16-bit checksums (ranges from the PPC descriptors) ---
    p = find_pattern(buf, 0, size, PAT_2MB_A)
    if p != -1:
        p = find_pattern(buf, p, size, PAT_2MB_B)
        if p != -1:
            start = _ppc_bound(buf, p + 0x0B, p + 0x0E)
            end = _ppc_bound(buf, p + 0x13, p + 0x16)
            corrected += _fix16(buf, base + OFF_MAP1, start, end)
            found += 1
            p = find_pattern(buf, p + 0x16, size, PAT_2MB_B)
            if p != -1:
                start = _ppc_bound(buf, p + 0x0B, p + 0x0E)
                end = _ppc_bound(buf, p + 0x13, p + 0x16)
                corrected += _fix16(buf, base + OFF_MAP2, start, end)
                found += 1
                # --- map 3: Sum16BE(0x20000 .. ABCDEFGH delimiter) ---
                g = find_delimiter(buf, 0, size)
                if g != -1:
                    corrected += _fix16(buf, base + OFF_MAP3, 0x20000, g)
                    found += 1

    # --- global 8-bit sum over the whole image, stored at marker+0x0E ---
    corrected += _fix8(buf, base + OFF_GLOBAL, 0, size)
    found += 1

    # --- program-health anchor at PROG_ANCHOR ---
    # The CAN (KWP 34/36/37) finalize sums [prog_start .. 0x1FFFFF] INCLUSIVE (gate ctx+0x154
    # forced to 0xF1 on CAN), so the stored value + its one's-complement are themselves in the
    # sum. Those 4 tail bytes contribute 0x1FE, so the self-consistent value is
    # sum8(prog_start .. anchor) + 0x1FE, stored as value + one's-complement.
    if prog_start is not None:
        anchor = (sum8(buf, prog_start, PROG_ANCHOR) + 0x1FE) & 0xFFFF
        if be16(buf, PROG_ANCHOR) != anchor:
            set_check16(buf, PROG_ANCHOR, anchor)
            corrected += 1
        found += 1

    return (found, corrected)
