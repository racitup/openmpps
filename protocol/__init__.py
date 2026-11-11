"""
openmpps.protocol - the wire protocols: CAN transport, ISO-TP, UDS / KWP clients.

Only transport and protocol plumbing lives here. Interpreting the bytes (service /
DID names, trace decoding, DID record layouts) is diagnostics, in openmpps.diagnostics.

Kept import-light: submodules pull in udsoncan / can-isotp, so import the submodule
you need (e.g. `openmpps.protocol.uds`) directly rather than re-exporting here.
"""
