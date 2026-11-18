"""
diagnostics - interpreting diagnostic data: DID record layouts and formatting.

Where protocol/ carries the wire protocols (transport, ISO-TP, UDS client), this
package turns raw DID records into labelled, human-readable fields:

  records.py  - the shared decoder: standard field parsers (ascii/hex/int/bcd_date),
                the (name, handler) entry constructors (field/block/special/known), and
                decode() which dispatches a record through its table entry.
  generic.py  - standard ISO 14229 DIDs and their usual formats (the F18x/F19x IDs).
  fiat.py     - Fiat / Marelli manufacturer DIDs and packed layouts (shared by the
                Fiat/Alfa/Lancia Marelli drivers).
  suzuki.py   - Suzuki / Opel / GM Marelli KWP 0x1A identifiers (the 8DS / 6-series).

Layering: diagnostics -> protocol (never the other way).
"""
from .records import parse_fields  # noqa: F401 - re-exported for convenience
