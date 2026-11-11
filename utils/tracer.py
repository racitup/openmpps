"""
Trace / logging primitives shared by the loader, the cable and the UI.

Generic across cables: the Tracer renders trace rows and, for CAN, delegates to a
per-cable decoder. Each cable creates its own Tracer (in Cable.__init__) and passes
its own `decoder_cls`, so the tracer itself stays cable-agnostic and there is no
tracer to re-wire when the cable changes - a new cable brings a new tracer + decoder.
Kept dependency-light (stdlib only; the decoder is injected, not imported here) so
the loader / cable / UI can import it without an import cycle.

The render callback takes (rows, level); the owner (the UI) decides what to show.
"""
from __future__ import annotations

import logging
from enum import IntEnum
from typing import Callable, TYPE_CHECKING

if TYPE_CHECKING:                   # type hints only - avoids import cycles / heavy imports
    from ..cable.cable import CANTransportMode
    from ..diagnostics.decode import CanDecoder

class TraceLevel(IntEnum):
    """Verbosity, lowest first. A message is traced when its level <= the
    tracer's threshold (Tracer.level), so each level includes those below it."""
    ERROR = 10      # failures and warnings
    INFO = 20       # host / ECU / driver messages
    FRAMES = 30     # CAN frames: ID, data, direction - no decode
    DECODED = 40    # CAN frames with the UDS decode column
    DEBUG = 100     # everything: host callbacks, cable commands and acks

class Tracer:
    def __init__(self,
        render_cb: Callable[[list, TraceLevel], None],
        decoder_cls: type[CanDecoder],
        level: TraceLevel = TraceLevel.DECODED,
    ) -> None:
        self.render = render_cb
        self._decoder_cls = decoder_cls     # the cable's CanDecoder (or a subclass)
        self._can_decoder = None            # built lazily (pulls udsoncan) on first use
        # Threshold, checked BEFORE any formatting or decoding so a quiet level
        # costs (almost) nothing per frame / callback. The owner (UI) sets it.
        self.level = level

    def enabled(self, level: TraceLevel) -> bool:
        return level <= self.level

    def string(self, text: str, level: TraceLevel = TraceLevel.ERROR) -> None:
        if level <= self.level:
            self.render([text], level)

    def log_handler(self) -> logging.Handler:
        """A stdlib logging.Handler that renders records into this trace. Libraries
        that report through Python logging (e.g. udsoncan, which logs timeouts and
        negative responses at ERROR) would otherwise print to stderr; attach this to
        their logger to keep those lines in the trace instead."""
        return _TracerLogHandler(self)

    # ------------------------------------------------------------- CAN decode
    @property
    def _decoder(self):
        if self._can_decoder is None:
            self._can_decoder = self._decoder_cls()
        return self._can_decoder

    def OpenCAN(self, rx_id: int, tx_id: int, mode: CANTransportMode) -> None:
        """Tell the decoder a CAN channel was opened: the arbitration ids (not in the
        per-frame bytes, so the decoder needs them to fill the ID column) and the
        generic CANTransportMode. Logged at DEBUG."""
        self.string(f"OpenCAN rx=0x{rx_id:X} tx=0x{tx_id:X} "
                    f"mode={getattr(mode, 'name', mode)}", TraceLevel.DEBUG)
        self._decoder.OpenCAN(rx_id, tx_id, mode)

    def CAN(self, data: bytes, rx: bool) -> None:
        """Decode one cable CAN payload and render it as a trace row
        (ID | Data | Direction | Decode). The decoder may return None to suppress a
        row. A row with an arbitration id is an actual CAN frame -> ERROR (always
        shown); rows without one are internal cable commands / acks -> DEBUG."""
        # Levels: an actual CAN frame (has an id) is FRAMES, its decode column is
        # filled from DECODED up; cable commands / acks (no id) are DEBUG. Below
        # FRAMES nothing is decoded at all.
        if self.level < TraceLevel.FRAMES:
            return
        decoder = self._decoder
        decoder.describe = self.level >= TraceLevel.DECODED   # skip the UDS decode
        row = decoder.decode(data, rx)
        if row is not None:
            level = TraceLevel.FRAMES if row[0] else TraceLevel.DEBUG
            if level <= self.level:
                if not decoder.describe:
                    row = (*row[:3], "")
                self.render(list(row), level)

    def KLine(self, data: bytes, rx: bool) -> None:
        pass                            # K-line decoding: TODO


class _TracerLogHandler(logging.Handler):
    "Bridges stdlib log records into a Tracer (WARNING+ -> ERROR row, else DEBUG)."

    def __init__(self, tracer: Tracer) -> None:
        super().__init__()
        self._tracer = tracer

    def emit(self, record: logging.LogRecord) -> None:
        level = TraceLevel.ERROR if record.levelno >= logging.WARNING else TraceLevel.DEBUG
        try:
            self._tracer.string(self.format(record), level)
        except Exception:
            self.handleError(record)
