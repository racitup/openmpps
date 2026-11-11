"""
diagnostics - interpreting diagnostic data: DID record layouts and formatting.

Where protocol/ carries the wire protocols (transport, ISO-TP, UDS client), this
package turns raw DID records into labelled, human-readable fields:

  records.py  - parse_fields(): the generic slicer (offset/length -> ascii/hex).
  generic.py  - standard ISO 14229 DIDs and their usual formats (the F18x/F19x IDs).
  fiat.py     - Fiat / Marelli manufacturer DIDs and packed layouts (shared by the
                Fiat/Alfa/Lancia Marelli drivers).

Layering: diagnostics -> protocol (never the other way).
"""
from .records import parse_fields  # noqa: F401 - re-exported for convenience
