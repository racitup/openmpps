"""Programming protocols: ECU-manufacturer seed/key and boot-loader engines.

One module per ECU manufacturer (marelli.py, ...), each holding that maker's
programming PLATFORMS - security seed->key and boot/flash loaders - shared across
the carmakers that fit the maker's ECUs. Drivers (ecu/python) pick the platform for
their ECU and supply the per-ECU parameters (CAN ids, flash ranges, loader blobs).
"""
