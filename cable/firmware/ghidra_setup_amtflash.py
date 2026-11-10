# Set up AmtFlash 1.08.21 (C8051F380 app image, file offset == CODE address) for analysis.
#
# Run from Ghidra's Script Manager on AmtFlash.1.08.21_image_at_1E00.bin
# (language 8051:BE:16:default). Jython 2.7 compatible (no f-strings).
#
# What it does:
#   1. Adds XDATA (EXTMEM) blocks, with the SJA1000 CAN controller window at
#      0x2000 marked volatile (the INT0 ISR reads its Interrupt Register at 0x2003).
#   2. Labels the app header at CODE:1E00 (start/end, little-endian).
#   3. Disassembles the vector table at CODE:2000 and creates a function at every
#      LJMP target, named after its C8051F38x interrupt source.
#   4. Labels SJA1000 PeliCAN registers and the C8051F38x-specific SFRs.
#   5. Runs auto-analysis.
#
# The SFR addresses below are from the C8051F38x datasheet as best recalled -
# verify against the datasheet's SFR table before relying on a name.
#
#@category OpenMPPS
#@menupath

from ghidra.program.model.symbol import SourceType

mem = currentProgram.getMemory()
af = currentProgram.getAddressFactory()
code = af.getAddressSpace("CODE")
ext = af.getAddressSpace("EXTMEM")
sfr = af.getAddressSpace("SFR")


def C(off):
    return code.getAddress(off)


def label(addr, name, comment=None):
    try:
        createLabel(addr, name, True, SourceType.USER_DEFINED)
    except Exception as e:
        print("label %s @ %s failed: %s" % (name, addr, e))
    if comment:
        setEOLComment(addr, comment)


# ---- 1. XDATA blocks -------------------------------------------------------
def add_block(name, start, size, volatile=False):
    a = ext.getAddress(start)
    if mem.getBlock(a) is not None:
        print("XDATA block at 0x%04x already exists - skipped" % start)
        return
    b = mem.createUninitializedBlock(name, a, size, False)
    b.setRead(True)
    b.setWrite(True)
    b.setExecute(False)
    if volatile:
        b.setVolatile(True)
    print("created %s 0x%04x-0x%04x%s" % (name, start, start + size - 1,
                                          " (volatile)" if volatile else ""))

if ext is None:
    print("No EXTMEM address space in this language - XDATA blocks not created")
else:
    add_block("XRAM", 0x0000, 0x2000)              # on-chip XRAM + EMIF low range
    add_block("SJA1000", 0x2000, 0x0100, True)     # memory-mapped CAN controller
    add_block("XDATA_HI", 0x2100, 0x10000 - 0x2100)

# ---- 2. App header ---------------------------------------------------------
setPlateComment(C(0x1E00),
    "APP HEADER (little-endian words)\n"
    "  +0 start = 0x2000\n"
    "  +2 end   = 0x72AE (exclusive; == image end)\n"
    "  +4 0x931B, +6 0x6CE4 : unknown (not CRC-16 CCITT/XMODEM/KERMIT/ARC/MODBUS/X25 of 0x2000..end)\n"
    "0x0000-0x1DFF is the bootloader region (not in this image, 0xFF fill).")
label(C(0x1E00), "APP_HEADER")

# ---- 3. Vector table -------------------------------------------------------
VECTORS = [
    (0x00, "RESET"), (0x03, "INT0_ISR"), (0x0B, "TIMER0_ISR"), (0x13, "INT1_ISR"),
    (0x1B, "TIMER1_ISR"), (0x23, "UART0_ISR"), (0x2B, "TIMER2_ISR"), (0x33, "SPI0_ISR"),
    (0x3B, "SMBUS0_ISR"), (0x43, "USB0_ISR"), (0x4B, "ADC0_WINDOW_ISR"),
    (0x53, "ADC0_EOC_ISR"), (0x5B, "PCA0_ISR"), (0x63, "CP0_ISR"), (0x6B, "CP1_ISR"),
    (0x73, "TIMER3_ISR"), (0x7B, "VBUS_ISR"), (0x83, "UART1_ISR"), (0x8B, "RESERVED_ISR"),
    (0x93, "SMBUS1_ISR"), (0x9B, "TIMER4_ISR"), (0xA3, "TIMER5_ISR"),
]
APP = 0x2000
mem_bytes = getBytes(C(APP), 0xA6)
for off, name in VECTORS:
    if (mem_bytes[off] & 0xFF) != 0x02:          # not an LJMP -> unused (0xFF fill)
        continue
    target = ((mem_bytes[off + 1] & 0xFF) << 8) | (mem_bytes[off + 2] & 0xFF)
    va = C(APP + off)
    disassemble(va)
    label(va, "VEC_" + name)
    ta = C(target)
    disassemble(ta)
    fn = getFunctionAt(ta)
    if fn is None:
        fn = createFunction(ta, name)
    else:
        fn.setName(name, SourceType.USER_DEFINED)
    print("vector 0x%04x %-16s -> 0x%04x" % (APP + off, name, target))

# Keil C51 startup: 0x6221 LJMP 625F (?C_STARTUP), 0x6224 LJMP 52B3 (likely main),
# init-table walker after it uses DPTR=#7022 (?C_INITSEG).
label(C(0x6224), "LJMP_main", "likely LJMP main (Keil C51 ?C_START tail)")
disassemble(C(0x52B3))
if getFunctionAt(C(0x52B3)) is None:
    createFunction(C(0x52B3), "main_candidate")
label(C(0x7022), "C_INITSEG", "Keil C51 init table (DPTR=#7022 in startup)")

# ---- 4a. SJA1000 PeliCAN registers (XDATA 0x2000 + reg) -------------------
SJA = [
    (0, "MOD"), (1, "CMR"), (2, "SR"), (3, "IR"), (4, "IER"), (6, "BTR0"), (7, "BTR1"),
    (8, "OCR"), (11, "ALC"), (12, "ECC"), (13, "EWLR"), (14, "RXERR"), (15, "TXERR"),
    (16, "FRAME_INFO_or_ACR0"), (17, "ACR1_or_ID1"), (18, "ACR2_or_ID2"), (19, "ACR3_or_ID3"),
    (20, "AMR0_or_D"), (21, "AMR1_or_D"), (22, "AMR2_or_D"), (23, "AMR3_or_D"),
    (29, "RMC"), (30, "RBSA"), (31, "CDR"),
]
if ext is not None:
    for reg, name in SJA:
        label(ext.getAddress(0x2000 + reg), "SJA_" + name)

# ---- 4b. C8051F38x-specific SFRs (verify against the datasheet) ------------
F38X_SFR = [
    (0x84, "EMI0TC"), (0x85, "EMI0CF"), (0x8E, "CKCON"), (0x8F, "PSCTL"),
    (0x91, "TMR3CN"), (0x92, "TMR3RLL"), (0x93, "TMR3RLH"), (0x94, "TMR3L"), (0x95, "TMR3H"),
    (0x96, "USB0ADR"), (0x97, "USB0DAT"),
    (0xA4, "P0MDOUT"), (0xA5, "P1MDOUT"), (0xA6, "P2MDOUT"), (0xA7, "P3MDOUT"),
    (0xA9, "CLKSEL"), (0xAA, "EMI0CN"), (0xAC, "SBCON1"), (0xAE, "P4MDOUT"),
    (0xB2, "OSCICN"), (0xB4, "SBRLL1"), (0xB5, "SBRLH1"), (0xB6, "FLSCL"), (0xB7, "FLKEY"),
    (0xB9, "CLKMUL"), (0xBA, "AMX0N"), (0xBB, "AMX0P"), (0xBC, "ADC0CF"),
    (0xBD, "ADC0L"), (0xBE, "ADC0H"), (0xC7, "P4"),
    (0xD1, "REF0CN"), (0xD2, "SCON1"), (0xD3, "SBUF1"),
    (0xD4, "P0SKIP"), (0xD5, "P1SKIP"), (0xD6, "P2SKIP"), (0xD9, "PCA0MD"), (0xDF, "P3SKIP"),
    (0xE1, "XBR0"), (0xE2, "XBR1"), (0xE3, "XBR2"), (0xE4, "IT01CF"), (0xE5, "SMOD1"),
    (0xE6, "EIE1"), (0xE7, "EIE2"), (0xE8, "ADC0CN"), (0xEF, "RSTSRC"),
    (0xF1, "P0MDIN"), (0xF2, "P1MDIN"), (0xF3, "P2MDIN"), (0xF4, "P3MDIN"),
    (0xF6, "EIP1"), (0xF7, "EIP2"), (0xFF, "VDM0CN"),
]
if sfr is not None:
    for a, name in F38X_SFR:
        label(sfr.getAddress(a), name)

# ---- 5. Auto-analysis -----------------------------------------------------
analyzeAll(currentProgram)
print("done - %d functions" % currentProgram.getFunctionManager().getFunctionCount())
