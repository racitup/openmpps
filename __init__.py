__version__ = "0.1.0"

import struct
import sys

# Checks pointer size: 4 bytes = 32bit, 8 bytes = 64bit
ptrsz = struct.calcsize("P") * 8
if ptrsz != 32:
    raise RuntimeError(
        "This package requires a 32bit Python environment. "
        f"Detected {ptrsz}-bit Python on {sys.platform}."
    )