MPPS V18 Firmware rebased to 0x1E00 which appears to be its run location (not definite).
Presumably the bootloader is at 0x0000 and is blank in the image.
Load in ghidra using 8051 / default / 16 / big-endian
Use the supplied script to start the disassembly. Run ghidra from pyghidraRun.bat

If you accidentally get your cable into bootloader mode (0xAA), the best thing to do is
start up the real MPPS which will flash new firmware and unbrick your cable.
