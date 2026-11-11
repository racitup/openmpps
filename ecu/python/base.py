"""
base.py - the self-describing Python ECU driver model and registry.

A Python driver is one module in this package (ecu/python/<ID>.py) that defines a
module-level `DRIVER = EcuDriver(...)`. Unlike the MPPS .Drv/.dll drivers, a Python
driver is STAND-ALONE: it carries everything the UI needs itself, so the Python
driver path has no dependency on DataBase.ini or DataBase.json.

  - the vehicle catalogue it serves (`applications`), with the per-row flags that
    used to live in DataBase.ini (Read / Write / AutoChecksum / Note / FrmTime);
  - which UI options actually do anything (`options`), the data that
    utils/mpps_option_scan.py writes into DataBase.json for the DLL drivers;
  - the CAN identity and the read/write protocol sequences (in the driver module).

`discover()` enumerates the package and returns {id: EcuDriver}. `rows()` flattens
the drivers back into the same row dicts MppsDatabase produces, so the existing
row-driven UI works unchanged when the "Python driver" source is selected.
"""
from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Callable, Optional

# Row-dict keys, matching utils/mpps_database.KEYS so the UI can treat a Python
# driver's rows exactly like a DataBase.ini row.
ROW_KEYS = ['Make', 'Model', 'Engine', 'EcuMake', 'EcuType', 'Connection',
            'Read', 'Write', 'AutoChecksum', 'Note', 'DrvFile', 'ChecksumModule']


class WrongEcuError(Exception):
    "A driver's read/write found the connected ECU is not one it handles."


class WrongImageError(Exception):
    "The image handed to write() does not match the connected ECU (wrong size)."


class VerifyError(Exception):
    "A post-write read-back did not match the image that was written."


@dataclass(frozen=True)
class Application:
    """One vehicle this driver serves - a single DataBase.ini engine line.
    make/model/engine identify the car; the flags default to the driver's own but
    can be overridden per application if a vehicle ever differs."""
    make: str
    model: str
    engine: str
    note: str = "Full OBD Read"


@dataclass
class EcuDriver:
    """A stand-alone Python ECU driver descriptor. The read/write/identify hooks
    receive a live Cable (the generic cable API) and drive it through the
    cable-agnostic protocol library - never the AM_* calls directly."""
    id: str                                   # "F011" (matches the historic .Drv stem)
    ecu_make: str                             # "Marelli"
    ecu_type: str                             # canonical EcuType shown in the UI
    applications: list[Application]           # the vehicles served
    # Per-driver option support, same vocabulary as DataBase.json / mpps_option_scan:
    #   "used" | "ignored" | "unused"  (the UI greys out anything not "used").
    options: dict[str, str] = field(default_factory=dict)
    connection: str = "CAN"
    can_read: bool = True
    can_write: bool = True
    auto_checksum: bool = True
    frm_time: int = 5                         # key-off countdown steps after a write
    part_numbers: tuple[str, ...] = ()        # e.g. ("55255948",) - informational
    checksum_module: Optional[str] = None     # best-guess Check*.dll descriptor, if known
    # Protocol sequences. Signatures:
    #   read(cable, progress=None)          -> bytes            (full flash image)
    #   write(cable, image, progress=None)  -> None             (raises on failure)
    #   identify(cable, make=None)          -> dict             (ident fields; make = OEM)
    read: Optional[Callable] = None
    write: Optional[Callable] = None
    identify: Optional[Callable] = None

    def rows(self) -> list[dict]:
        "This driver's applications as DataBase.ini-style row dicts for the UI."
        out = []
        for app in self.applications:
            out.append({
                'Make': app.make, 'Model': app.model, 'Engine': app.engine,
                'EcuMake': self.ecu_make, 'EcuType': self.ecu_type,
                'Connection': self.connection,
                'Read': int(self.can_read), 'Write': int(self.can_write),
                'AutoChecksum': int(self.auto_checksum), 'Note': app.note,
                # Bare id, not a filename: a Python driver has no driver *file* to name
                # (the DLL twin's DataBase row carries the real <id>.Drv). This shares the
                # 'DrvFile' column with the DLL rows; every consumer takes splitext()[0],
                # which is the id either way.
                'DrvFile': self.id, 'ChecksumModule': self.checksum_module,
            })
        return out


_PKG = __name__.rsplit('.', 1)[0]                         # e.g. "openmpps.ecu.python"

# Module name -> the exception that stopped it loading, from the last discover().
# The UI can surface these ("F011: No module named ...protocol.marelli") without a
# single broken driver taking out the whole list.
load_errors: dict[str, Exception] = {}


def discover() -> dict[str, EcuDriver]:
    """Import every driver module in this package and collect its DRIVER. A module
    with no module-level DRIVER (e.g. this base) is skipped; one that fails to import
    is skipped too and recorded in load_errors, so enumeration never crashes on a
    single bad driver."""
    drivers: dict[str, EcuDriver] = {}
    load_errors.clear()
    pkg = importlib.import_module(_PKG)
    for info in pkgutil.iter_modules(pkg.__path__):
        if info.name == "base":
            continue
        try:
            mod = importlib.import_module(f"{_PKG}.{info.name}")
        except Exception as e:                            # noqa: BLE001 - keep enumerating
            load_errors[info.name] = e
            continue
        drv = getattr(mod, "DRIVER", None)
        if isinstance(drv, EcuDriver):
            drivers[drv.id] = drv
    return drivers


def rows() -> list[dict]:
    "Every Python driver's rows, flattened - the Python-source equivalent of db.rows."
    out: list[dict] = []
    for drv in discover().values():
        out.extend(drv.rows())
    return out


def driver_options() -> dict[str, dict]:
    """Per-driver UI option support, in the SAME shape as DataBase.json's "drivers"
    map ({id: {"options": {...}}}) - a drop-in for host_ui._load_driver_options when
    the Python driver source is selected, so _apply_option_support greys the Speed /
    Data / Comms / Security widgets a driver does not use. The vocabulary matches
    mpps_option_scan: "used" | "ignored" | "unused"."""
    return {drv.id: {"options": dict(drv.options)} for drv in discover().values()}
