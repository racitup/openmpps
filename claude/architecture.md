# Software Architecture

This is a python 3 vehicle ECU network framework. It also imports binary elements from the user's copy of MPPS for re-use.

## Top-level project layout
- `./cable/` - Cable interfaces that allow access to the vehicle network by either CAN or KLine
- `./checksum/` - Algorithms for calculating checksums of parts of ECU firmware to correct the binary before writing to an ECU
- `./claude/` - Additional notes for AI agents like Claude Code
- `./diagnostics/` - Generic and manufacturer-specific decoding of diagnostic data like CAN traffic, DID and DTC codes and formats
- `./ecu/` - Drivers for communication with vehicle ECUs. ECU firmware and logs are also here
- `./programming/` — Shared code for read and write to vehicle ECUs, normally manufacturer-specific
- `./protocol/` — General vehicle network protocol code, for example UDS and KWP2000 over CAN and KLine. Manufacturer-specific code also lives here for boot and raw protocols
- `./ui/` — User interface code written in python tkinter
- `./utils/` - Other tools and utilities especially for packing/unpacking MPPS artifacts for use
