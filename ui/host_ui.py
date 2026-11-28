"""
host_ui.py - the OpenMPPS tkinter front-end (and the host side the ECU DLL talks to).

Layout:
  Top band   - cable / make / model / ECU-maker / network / protocol / ECU selectors,
               an Identity-Read button, and an ECU Identity (name:value) panel.
  Below      - two columns: left a tabbed view (one "Programming" tab with Read/Write),
               right a trace table that renders lists of strings as columns.

The make / model / ECU-maker / ECU lists are populated dynamically from the decrypted
DataBase.ini (once, on startup) and filtered against each other. The class also implements
the UI/file/timing host callbacks (write_line, show_progress, save_read_file, ...) that an
ECU DLL resolves via load_ecu_dll(..., ui=self).

Architecture: HostCallbacks dispatches device calls to a ECU_DLL_IO and UI/file/timing
calls to a Host. This UI is the Host; a ECU_DLL_IO is wired in alongside it, so a real
cable and the UI run at the same time. load_ecu_dll(path, cable, self) passes both.

Design goal:
- Two-pane view: Tabbed and Trace
- Network type/protocol selection
- Cable select
- Make/OEM
- Model
- Manufacturer/Supplier
- Active ECU Select
- Active ECU Identity Info panel
Tabs:
- Live table: one row per CAN/KLine ID, columns: ID, Latest value coloured by change, SRC, DEST, last seen, decoded values. Define DBC value attributes
- ECU table: Type, Identity, CAN/KLine ID, DTCs, UDS services. Scan button
- DID table with select checkbox column: Periodic Read DID, graph checkbox, decoded value. Define DBC value attributes.
- Graph view: plot the selected values with time, same plot, different coloured lines
- DBC editor: split between global (OBD2), OEM, Vehicle, Supplier types
- ECU Configuration
- ECU Routine
- ECU Read/Write
Trace Columns:
- Timestamp
- CAN ID
- Hex Data
- Direction
- Decode
Maybe: Tuning/Software Edit

TODO: Refactor into tabs
"""
import collections
import configparser
import ctypes
import json
import os
import re
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from tkinter import font as tkfont
from typing import Callable, Optional

if __package__:
    # normal launch: py -3-32 -m openmpps.ui.host_ui  (see OpenMPPS.bat)
    from ..utils.tracer import TraceLevel
    from ..utils.mpps_loader import ensure_mpps_host, load_ecu_dll, LoadedDll
    from ..utils.mpps_database import MppsDatabase
    from ..cable.cable import Cable
    from ..cable.mpps_cable import MPPSCable
    from ..cable.python.sim_8ds import Sim8DS, Sim8DSOracle
    from ..ecu.python import base as py_drivers
    from ..ecu.server import IOTerminalServer
else:
    # run directly as a script (no package context): put the openmpps parent on
    # sys.path and import by absolute package name instead.
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    from openmpps.utils.tracer import TraceLevel
    from openmpps.utils.mpps_loader import ensure_mpps_host, load_ecu_dll, LoadedDll
    from openmpps.utils.mpps_database import MppsDatabase
    from openmpps.cable.cable import Cable
    from openmpps.cable.mpps_cable import MPPSCable
    from openmpps.cable.python.sim_8ds import Sim8DS, Sim8DSOracle
    from openmpps.ecu.python import base as py_drivers
    from openmpps.ecu.server import IOTerminalServer

# Fixed dropdown choices. Two hardware-free bench ECUs (Cables that answer KWP as the 8DS):
#   "Sim: Marelli 8DS" - faithful bench (verifies keys, serves reads) for driver/UI testing.
#   "Sim: 8DS Oracle"  - chosen-seed harvester: with Source=IOTerminal it feeds the real
#                        app structured seeds and logs the key it computes (harvested_pairs.txt).
CABLES: dict[str, type[Cable]] = {
    "MPPS Cable": MPPSCable,
    "Sim: Marelli 8DS": Sim8DS,
    "Sim: 8DS Oracle": Sim8DSOracle,
}
# The filter selectors start with a blank entry = "no filter" (the default).
NETWORK_TYPES = ["", "CAN", "KLine"]
PROTOCOLS = ["", "UDS"]          # only UDS is distinguishable in the database
VOLTS_POLL_MS = 1000             # how often to refresh the voltage readout from the cable

# The user options the ECU drivers query, as on Mpps.exe's main form (TFrmMain
# RdSpeed / RdData / RdComms / mSec): (label, item captions, default index, help).
# GetSpeed / AskReadLen / GetComms return the selected index; GetSecurity the check.
# The host only reports the choice - each driver decides what it does with it.
_DRIVER_NOTE = ("Only used by ECU drivers that support this option; others ignore it. "
                "The driver decides the exact effect.")
SPEED_OPTIONS = ("Speed", ("Fast (Bench mode)", "Medium (Default)", "Slow (Recovery)"), 1,
                 "How fast the driver talks to the ECU.\n"
                 "• Fast (Bench mode): quickest; for an ECU on the bench with a "
                 "stable power supply.\n"
                 "• Medium (Default): normal in-car use.\n"
                 "• Slow (Recovery): most conservative; for recovering an ECU, "
                 "e.g. after a failed write.\n\n" + _DRIVER_NOTE)
DATA_OPTIONS = ("Data", ("Full (Where possible)", "Data only (Default)"), 1,
                "How much of the ECU a Read covers.\n"
                "• Full (Where possible): the whole flash, on ECUs that allow it.\n"
                "• Data only (Default): just the calibration (map) data.\n\n"
                + _DRIVER_NOTE)
COMMS_OPTIONS = ("Comms", ("Auto (Default)", "Force KLine only", "Force CAN only"), 0,
                 "Which bus to use, for ECUs reachable over both K-line and CAN.\n"
                 "• Auto (Default): the driver chooses.\n"
                 "• Force KLine only / Force CAN only: use just that bus.\n\n"
                 + _DRIVER_NOTE)
SECURITY_CAPTION = "Bypass security (VAG EDC15 only)"     # checked by default

# Option control (HostUI attr) -> option key in DataBase.json (mpps_option_scan.py).
OPTION_KEYS = {"opt_speed": "speed", "opt_data": "data",
               "opt_comms": "comms", "opt_security": "security"}
OPTION_NAMES = {"speed": "Speed", "data": "Data", "comms": "Comms", "security": "Security"}


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_uint8), ("BatteryFlag", ctypes.c_uint8),
                ("BatteryLifePercent", ctypes.c_uint8), ("SystemStatusFlag", ctypes.c_uint8),
                ("BatteryLifeTime", ctypes.c_uint32), ("BatteryFullLifeTime", ctypes.c_uint32)]


def _power_ok_for_write() -> tuple[bool, str]:
    """Mpps.exe's pre-write power check (FUN_00432680): fine on mains power or if
    the status can't be read; on battery, refuse below 21% charge."""
    st = _SYSTEM_POWER_STATUS()
    try:
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st)):
            return True, "status unavailable"
    except (AttributeError, OSError):
        return True, "status unavailable"
    if st.ACLineStatus == 1:
        return True, "on mains power"
    if st.BatteryLifePercent == 255:
        return True, "battery level unknown"
    pct = st.BatteryLifePercent
    return pct >= 21, f"on battery, {pct}% charge"


def _load_driver_options(path: str) -> dict:
    """DataBase.json's per-driver option use ({'F011': {'options': {...}}}); {} if
    it is missing or unreadable (then every option stays enabled)."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f).get("drivers", {})
    except (OSError, ValueError):
        return {}
SECURITY_HELP = ("Use the driver's security-access bypass instead of the normal "
                 "login. Only used by the Bosch EDC15 (VAG) driver; all other "
                 "drivers ignore it.")


class ToolTip:
    """Hover help for a widget (tkinter has none built in): shown after a short
    delay while the pointer rests on the widget, hidden when it leaves or clicks."""
    DELAY_MS = 500

    def __init__(self, widget, text: str, wraplength: int = 340) -> None:
        self.widget, self.text, self.wraplength = widget, text, wraplength
        self._job: Optional[str] = None
        self._tip: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event=None) -> None:
        self._cancel()
        self._job = self.widget.after(self.DELAY_MS, self._show)

    def _cancel(self) -> None:
        if self._job is not None:
            self.widget.after_cancel(self._job)
            self._job = None

    def _show(self) -> None:
        self._job = None
        if self._tip is not None:
            return
        x = self.widget.winfo_rootx() + 16
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        self._tip = tk.Toplevel(self.widget)
        self._tip.wm_overrideredirect(True)          # no title bar / borders
        self._tip.wm_geometry(f"+{x}+{y}")
        tk.Label(self._tip, text=self.text, justify="left", wraplength=self.wraplength,
                 background="#ffffe0", relief="solid", borderwidth=1,
                 padx=6, pady=4).pack()

    def _hide(self, _event=None) -> None:
        self._cancel()
        if self._tip is not None:
            self._tip.destroy()
            self._tip = None

# MyMessageBox: Delphi TMsgDlgButtons bits in, ModalResult out.
MB_YES, MB_NO, MB_OK, MB_CANCEL, MB_ABORT, MB_RETRY, MB_IGNORE = (1 << i for i in range(7))
MODAL_RESULT = {"ok": 1, "cancel": 2, "abort": 3, "retry": 4, "ignore": 5, "yes": 6, "no": 7}


class ReadAborted(Exception):
    "Raised from the read progress callback when the user clicks Abort; drives clean teardown."

REPLUG_MESSAGE = ("The cable has stopped responding, usually after CAN frames went "
                  "unanswered (no ECU on the bus).\n\nUnplug the cable, plug it back "
                  "in, then try again.")

# ShowErrors text comes from MPPS's own language file ([Errors] / [Message]).
MPPS_LANG_FILE = r"C:\Program Files\MPPS V18\Language\English.Lang"
# Where SaveLastDir/GetLastDir persist (Mpps.exe uses the registry).
SETTINGS_PATH = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                             "OpenMPPS", "settings.json")
MAX_PATH = 260

# Trace level selector names -> TraceLevel threshold (each includes those above it).
TRACE_LEVELS = {
    "Errors": TraceLevel.ERROR,
    "Info": TraceLevel.INFO,
    "Frames": TraceLevel.FRAMES,
    "Decoded": TraceLevel.DECODED,
    "Debug": TraceLevel.DEBUG,
}
TRACE_FLUSH_MS = 100     # queued trace rows are added to the window in batches this often
TRACE_STATS_S = 1.0      # row count / memory readout refresh


class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [("cb", ctypes.c_uint32), ("PageFaultCount", ctypes.c_uint32),
                *((n, ctypes.c_size_t) for n in (
                    "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                    "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                    "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
                    "PrivateUsage"))]


def _process_memory_mb() -> Optional[float]:
    """This process's private memory in MB (what Task Manager shows), or None."""
    try:
        k32 = ctypes.windll.kernel32
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        pmc = _PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(pmc)
        if not k32.K32GetProcessMemoryInfo(ctypes.c_void_p(k32.GetCurrentProcess()),
                                           ctypes.byref(pmc), pmc.cb):
            return None
        return pmc.PrivateUsage / (1024 * 1024)
    except (AttributeError, OSError):
        return None

# Trace table columns (render_trace maps each list-of-strings positionally onto these).
TRACE_COL_SPEC = {
    "Time":         (60,  False, "center"),
    "ID":           (80,  False, "w"),
    "Data":         (200,  False, "w"),
    "Direction":    (80,  False, "center"),
    "Decode/Log":   (1000,  False, "w"),
}

_PKG_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


LOGS_DIR = os.path.join(_PKG_ROOT, "ecu", "logs")   # Clear & Log output
FIRMWARE_DIR = os.path.join(_PKG_ROOT, "ecu", "firmware")   # Read saves / Write opens here


def _firmware_dir() -> str:
    """Start folder for the Read save and Write open dialogs (created if needed)."""
    try:
        os.makedirs(FIRMWARE_DIR, exist_ok=True)
    except OSError:
        pass
    return FIRMWARE_DIR


def _file_part(text) -> str:
    """One '_'-separated part of a log file name: no spaces, '/' -> '-', and only
    filename-safe characters ('Multijet MJD8F2/3' -> 'MultijetMJD8F2-3')."""
    text = str(text or "Unknown").replace("/", "-").replace("\\", "-")
    return re.sub(r"[^A-Za-z0-9.+-]", "", text) or "Unknown"


def _wrap_px(line: str, px: int) -> list[str]:
    """Word-wrap one line to fit `px` pixels in the Treeview font (Tk thread only).
    A blank line stays one (empty) row; an over-long word is split by characters."""
    font = tkfont.nametofont("TkDefaultFont")
    if not line or font.measure(line) <= px:
        return [line]
    rows, cur = [], ""
    for word in line.split(" "):
        cand = f"{cur} {word}" if cur else word
        if font.measure(cand) <= px:
            cur = cand
            continue
        if cur:
            rows.append(cur)
        while font.measure(word) > px and len(word) > 1:     # split a long word
            n = len(word)
            while n > 1 and font.measure(word[:n]) > px:
                n -= 1
            rows.append(word[:n])
            word = word[n:]
        cur = word
    if cur:
        rows.append(cur)
    return rows


def _network_of(connection: str) -> str:
    """CAN or KLine from a database Connection string (UDS runs over CAN)."""
    key = _net_key(connection)
    return "CAN" if ("can" in key or "uds" in key) else "KLine"


def _net_key(connection: str) -> str:
    """Normalise a DataBase.ini Connection string for CAN/KLine matching
    ('K-Line/CAN' -> 'kline/can')."""
    return connection.lower().replace("-", "").replace("\\", "/").replace("_", "")


class HostUI:
    def __init__(self) -> None:
        self.ecu: Optional[LoadedDll] = None
        self._write_data: bytes = b""    # image loaded by GetWriteFileLen, handed over by OpenWriteFile
        self._write_path, self._write_size = "", 0   # the chosen write file, for the confirmation
        self.settings: dict = self._load_settings()      # persists SaveLastDir
        self.lang = self._load_language(MPPS_LANG_FILE)  # ShowErrors / [Message] texts
        self.update_count_value = 0      # last UpdateCount value
        # Read/Write availability decided by the last Identify (EcuData's return);
        # None = not identified yet, so both stay available.
        self._allowed_ops: Optional[dict] = None
        self.trace_level = TraceLevel.DECODED  # display threshold; _build sets it from settings
        self._trace_q: collections.deque = collections.deque()   # rows for _flush_trace
        self._stats_t = 0.0                    # last row/memory readout refresh
        # The cable owns its own tracer + CAN decoder (built from our render_trace
        # callback), so there is nothing to wire up here - see set_cable.
        self.cable: Optional[Cable] = None
        self.ecu_dll_dir = os.path.join(_PKG_ROOT, "ecu", "dll")
        self.db = MppsDatabase(os.path.join(_PKG_ROOT, "DataBase.ini"))
        self.driver_options = _load_driver_options(os.path.join(_PKG_ROOT, "DataBase.json"))
        # Driver source: the MPPS DLL set (self.db / DataBase.json) or the stand-alone
        # Python drivers (ecu/python, which carry their own rows + option support).
        # _py_cache holds the discovered {id: EcuDriver} while Python is selected.
        self._py_cache: Optional[dict] = None
        self._ecu_by_label: dict[str, dict] = {}
        self._timer_running = False
        self._timer_job: Optional[str] = None
        self._timer_t0 = 0.0
        self._io_lock = threading.RLock()  # the ONE primitive serializing cable USB access
        self._closing = False            # set by on_close; stops the voltage poll
        self._abort_read = threading.Event()  # set by the Abort button; checked in _py_progress
        self._reading = False                 # True only while a Python read() is in progress
        self._release_thread: Optional[threading.Thread] = None   # see _cable_wedged
        # The last Identify/Read/Write, for the Clear & Log file names.
        self._last_action: Optional[str] = None
        self._last_row: Optional[dict] = None
        self._last_network: Optional[str] = None   # channel the driver actually opened
        self._ecu_count = 0              # 'ECU n' numbering for WriteLine rows
        self.last_voltage = 0.0          # most recent supply voltage (V), updated by set_voltage
        self._loaded_driver: Optional[str] = None   # path of the currently-loaded ECU driver
        self._ioterminal: Optional[IOTerminalServer] = None  # the IOTerminal bridge, while active
        self._build()
        self._refresh_makes()
        self._start_volts_poll()         # start the periodic voltage refresh (daemon thread)
        self._flush_trace()              # start the batched trace-row loop (UI thread)

    def set_cable(self, cable_cls: type[Cable]) -> None:
        """Instantiate the chosen cable. It builds its own tracer (fed by our
        render_trace callback) and its own CAN decoder, so swapping the cable swaps
        the whole trace stack with nothing else to re-wire."""
        # A hung cable is released in the background (_cable_wedged). Loading
        # again before that finishes would share the same driver instance and
        # its half-closed handle, so wait for it briefly.
        t = self._release_thread
        if t is not None and t.is_alive():
            t.join(3.0)
            if t.is_alive():
                raise RuntimeError("the previous cable is still being released - "
                                   "unplug and replug the cable, then try again")
        self.cable = cable_cls(self.render_trace)
        self.cable.tracer.level = self.trace_level

    # ================================================================= UI
    def _build(self) -> None:
        self._option_widgets: list = []      # option controls, frozen during an op
        self._option_controls: dict = {}     # opt_* attr -> its widgets (greyed per driver)
        self.root = tk.Tk()
        self.root.title("OpenMPPS")
        self.root.geometry("1280x800")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        # ---- top band: selectors + identity panel --------------------
        top = ttk.Frame(self.root, padding=6)
        top.pack(side="top", fill="x")

        self.var_cable = tk.StringVar(value="MPPS Cable")
        self.var_source = tk.StringVar(value="MPPS (DLL)")
        self.var_make = tk.StringVar()
        self.var_model = tk.StringVar()
        self.var_ecumake = tk.StringVar()
        self.var_network = tk.StringVar(value="")
        self.var_protocol = tk.StringVar(value="")
        self.var_ecu = tk.StringVar()
        self.var_check_voltage = tk.BooleanVar(value=True)
        # Trace verbosity (TRACE_LEVELS name), remembered in settings.json.
        level = self.settings.get("trace_level", "Decoded")
        self.var_level = tk.StringVar(value=level if level in TRACE_LEVELS else "Decoded")
        self.trace_level = TRACE_LEVELS[self.var_level.get()]

        def add(parent, row, col, label, var, values, on_change, width=22, span=1):
            # fixed-width labels (fits "ECU Maker") keep the dropdowns aligned, also
            # across the separate Network/Protocol frame
            ttk.Label(parent, text=label, width=9, anchor="e")\
                .grid(row=row, column=col * 2, sticky="e", padx=(6, 2), pady=2)
            cb = ttk.Combobox(parent, textvariable=var, values=values, state="readonly", width=width)
            cb.grid(row=row, column=col * 2 + 1, columnspan=span, sticky="w", padx=(0, 6), pady=2)
            if on_change:
                cb.bind("<<ComboboxSelected>>", lambda _e: on_change())
            return cb

        # ---- left column: Cable group over Trace group ---------------
        left_col = ttk.Frame(top)
        left_col.pack(side="left", anchor="n")

        cable_grp = ttk.LabelFrame(left_col, text="Cable", padding=4)
        cable_grp.pack(side="top", fill="x")
        self.cb_cable = add(cable_grp, 0, 0, "Cable", self.var_cable, list(CABLES),
                            self._on_cable_change, width=16)
        ttk.Checkbutton(cable_grp, text="Check Voltage", variable=self.var_check_voltage)\
            .grid(row=1, column=0, columnspan=2, sticky="w", padx=6, pady=2)

        # ---- Driver source over Trace, below Cable -------------------
        driver_grp = ttk.LabelFrame(left_col, text="Driver", padding=4)
        driver_grp.pack(side="top", fill="x", pady=(6, 0))
        ttk.Label(driver_grp, text="Source").grid(row=0, column=0, sticky="w", padx=(6, 2), pady=2)
        self.cb_source = ttk.Combobox(driver_grp, textvariable=self.var_source,
                                      values=["MPPS (DLL)", "Python", "IOTerminal"],
                                      state="readonly", width=12)
        self.cb_source.grid(row=0, column=1, sticky="w", padx=2, pady=2)
        self.cb_source.bind("<<ComboboxSelected>>", lambda _e: self._on_source_change())
        ToolTip(self.cb_source,
                "Where ECU drivers come from. 'MPPS (DLL)' uses the unpacked MPPS "
                "driver DLLs and DataBase.ini. 'Python' uses the stand-alone "
                "reverse-engineered drivers in ecu/python (no database needed). "
                "'IOTerminal' disables the ECU/Programming controls and runs a "
                "localhost bridge (127.0.0.1:57000) that relays an external tool's "
                "CAN traffic straight to the configured cable.")

        trace_grp = ttk.LabelFrame(left_col, text="Trace", padding=4)
        trace_grp.pack(side="top", fill="x", pady=(6, 0))
        ttk.Label(trace_grp, text="Level").grid(row=0, column=0, sticky="w", padx=(6, 2), pady=2)
        cb_level = ttk.Combobox(trace_grp, textvariable=self.var_level, values=list(TRACE_LEVELS),
                                state="readonly", width=9)
        cb_level.grid(row=0, column=1, sticky="w", padx=2, pady=2)
        cb_level.bind("<<ComboboxSelected>>", lambda _e: self._on_level_change())
        ToolTip(cb_level, "Errors: failures only.  Info: plus host and ECU messages.  "
                          "Frames: plus CAN frames, not decoded.  Decoded: plus the "
                          "UDS decode.  Debug: everything, including driver callbacks "
                          "and cable commands.  Lower levels make reads and writes faster.")
        ttk.Button(trace_grp, text="Clear", width=8, command=self._clear_trace)\
            .grid(row=0, column=2, sticky="e", padx=6, pady=2)
        trace_grp.columnconfigure(1, weight=1)

        # ---- ECU group + Identify ------------------------------------
        #   Make       Model
        #   ECU Maker  Network  Protocol
        #   ECU (spans under ECU Maker..Model)        [Identify]
        ecu_grp = ttk.LabelFrame(top, text="ECU", padding=4)
        ecu_grp.pack(side="left", anchor="n", padx=(8, 0))
        self.cb_make = add(ecu_grp, 0, 0, "Make", self.var_make, [], self._on_make_change, width=20)
        self.cb_model = add(ecu_grp, 0, 1, "Model", self.var_model, [], self._on_model_change, width=20)
        self.cb_ecumake = add(ecu_grp, 1, 0, "ECU Maker", self.var_ecumake, [], self._on_filter_change, width=20)
        # Network and Protocol share one frame so Protocol sits tight against Network
        # instead of starting after Model's full column width.
        net_row = ttk.Frame(ecu_grp)
        net_row.grid(row=1, column=2, columnspan=4, sticky="w")
        # The frame is wider than the columns it spans; without a weight, grid spreads
        # the shortfall over all of them and shifts Model's dropdown. Put it in the
        # last column instead.
        ecu_grp.columnconfigure(5, weight=1)
        self.cb_network = add(net_row, 0, 0, "Network", self.var_network, NETWORK_TYPES, self._on_filter_change, width=10)
        self.cb_protocol = add(net_row, 0, 1, "Protocol", self.var_protocol, PROTOCOLS, self._on_filter_change, width=10)
        self.cb_ecu = add(ecu_grp, 2, 0, "ECU", self.var_ecu, [], self._on_ecu_change, width=50, span=3)
        self.btn_identify = ttk.Button(ecu_grp, text="Identify", command=self.on_identify)
        self.btn_identify.grid(row=2, column=4, columnspan=2, sticky="e", padx=6, pady=2)
        # ECU-group selectors, greyed as a set in IOTerminal mode (btn_identify too).
        self._ecu_group_combos = (self.cb_make, self.cb_model, self.cb_ecumake,
                                  self.cb_network, self.cb_protocol, self.cb_ecu)

        ident = ttk.LabelFrame(top, text="ECU Identity", padding=4)
        ident.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.identity = ttk.Treeview(ident, columns=("field", "value"), show="headings", height=14)
        self.identity.heading("field", text="Name")
        self.identity.heading("value", text="Value")
        self.identity.column("field", width=150, minwidth=150, stretch=False, anchor="w")
        self.identity.column("value", width=220, anchor="w")
        self._ecu_rows: list = []        # identity rows added by WriteLine ("ECU 1", ...)
        isb = ttk.Scrollbar(ident, orient="vertical", command=self.identity.yview)
        self.identity.configure(yscrollcommand=isb.set)
        self.identity.pack(side="left", fill="both", expand=True)
        isb.pack(side="right", fill="y")
        self._attach_tree_menu(self.identity, "Info", self._clear_identity)

        # ---- bottom bar: status | timer | voltage, with progress above --
        bottom = ttk.Frame(self.root, padding=(6, 2))
        bottom.pack(side="bottom", fill="x")
        self.status = ttk.Label(bottom, text="no ECU loaded", anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        # bottom-right: "Timer: hh:mm:ss   Voltage: xx.x V" (voltage in the corner)
        self.lbl_volts = ttk.Label(bottom, text="--.- V", width=9, anchor="e")
        self.lbl_volts.pack(side="right")
        ttk.Label(bottom, text="Voltage:").pack(side="right", padx=(12, 3))
        self.lbl_timer = ttk.Label(bottom, text="00:00:00", width=9, anchor="e")
        self.lbl_timer.pack(side="right")
        ttk.Label(bottom, text="Timer:").pack(side="right", padx=(12, 3))

        # progress bar with a percentage (ShowProgress / UpdateProgress), and above
        # it the info line (WriteInfo / ShowErrors - Mpps.exe's lblInfo)
        prog_row = ttk.Frame(self.root, padding=(6, 0))
        prog_row.pack(side="bottom", fill="x", pady=(0, 4))
        self.lbl_pct = ttk.Label(prog_row, text="", width=5, anchor="e")
        self.lbl_pct.pack(side="right")
        self.prog = ttk.Progressbar(prog_row, mode="determinate")
        self.prog.pack(side="left", fill="x", expand=True)
        self.lbl_info = ttk.Label(self.root, text="", anchor="w", padding=(6, 0))
        self.lbl_info.pack(side="bottom", fill="x")

        # ---- main split: fixed-width left tabs | trace fills the rest -----
        # A plain Frame (not a PanedWindow) so the left notebook keeps its natural content
        # width and the wide trace can't crush it - the trace gets all the stretch.
        main = ttk.Frame(self.root)
        main.pack(side="top", fill="both", expand=True, padx=6, pady=6)

        nb = self.nb = ttk.Notebook(main)
        prog_tab = self.prog_tab = ttk.Frame(nb, padding=8)
        nb.add(prog_tab, text="Programming")
        btns = ttk.Frame(prog_tab)
        btns.pack(side="top", anchor="w")
        self.btn_read = ttk.Button(btns, text="Read", width=14, command=self.on_read)
        self.btn_read.pack(side="left", padx=(0, 6), pady=4)
        self.btn_write = ttk.Button(btns, text="Write", width=14, command=self.on_write)
        self.btn_write.pack(side="left", pady=4)
        # Abort: enabled only while a read() runs (managed in _py_run). Deliberately NOT part of
        # set_controls_frozen so it stays clickable mid-read; read-only (no effect on write).
        self.btn_abort = ttk.Button(btns, text="Abort", width=10,
                                    command=self._on_abort_read, state="disabled")
        self.btn_abort.pack(side="left", padx=(12, 0), pady=4)

        # Options the driver queries (GetSpeed / AskReadLen / GetComms / GetSecurity).
        # Kept as plain ints (written on the UI thread by the variable traces) so the
        # op worker thread can read them without touching Tk.
        opts = ttk.LabelFrame(prog_tab, text="Options", padding=4)
        opts.pack(side="top", fill="x", pady=(4, 0))
        self.opt_speed = self._radio_group(opts, 0, 0, SPEED_OPTIONS, "opt_speed")
        self.opt_data = self._radio_group(opts, 0, 1, DATA_OPTIONS, "opt_data")
        self.opt_comms = self._radio_group(opts, 1, 0, COMMS_OPTIONS, "opt_comms")
        self.var_security = tk.BooleanVar(value=True)
        self.opt_security = True
        self.var_security.trace_add(
            "write", lambda *_: setattr(self, "opt_security", self.var_security.get()))
        self.chk_security = ttk.Checkbutton(opts, text=SECURITY_CAPTION, variable=self.var_security)
        self.chk_security.grid(row=1, column=1, sticky="w", padx=4, pady=(4, 0))
        ToolTip(self.chk_security, SECURITY_HELP)
        self._option_controls["opt_security"] = [self.chk_security]
        nb.pack(side="left", fill="y")              # natural content width; does not stretch

        # Title shows the row count and process memory: "Trace (12,345 rows, 30 MB)".
        trace_frame = self.trace_frame = ttk.LabelFrame(main, text="Trace (0 rows)", padding=4)
        self.trace = ttk.Treeview(
            trace_frame,
            columns=tuple(TRACE_COL_SPEC),
            show="headings",
            selectmode="extended",       # click / Ctrl-click / Shift-click multi-select
        )
        for label, (width, stretch, anchor) in TRACE_COL_SPEC.items():
            self.trace.heading(label, text=label, anchor=anchor)   # header aligns with its column
            self.trace.column(
                label,
                width=width,
                minwidth=40,
                stretch=stretch,
                anchor=anchor,
            )
        tsb = ttk.Scrollbar(trace_frame, orient="vertical", command=self.trace.yview)
        hsb = ttk.Scrollbar(trace_frame, orient="horizontal", command=self.trace.xview)
        self.trace.configure(yscrollcommand=tsb.set, xscrollcommand=hsb.set)
        # grid (not pack) so the vertical + horizontal scrollbars share the bottom-right corner;
        # the horizontal bar engages when the trace pane is narrower than the total column width.
        self.trace.grid(row=0, column=0, sticky="nsew")
        tsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        trace_frame.rowconfigure(0, weight=1)
        trace_frame.columnconfigure(0, weight=1)
        trace_frame.pack(side="left", fill="both", expand=True, padx=(6, 0))   # takes all the stretch

        # Copy support: Ctrl-C / Ctrl-A, plus a right-click menu (tab-separated cols).
        self._attach_tree_menu(self.trace, "Trace", self._clear_trace)

    def _radio_group(self, parent, row: int, column: int, spec: tuple, attr: str) -> int:
        """One Mpps.exe-style option group (RdSpeed / RdData / RdComms) at grid (row, column).
        Keeps self.<attr> as a plain int mirror of the selection; returns the default."""
        title, items, default, help_text = spec
        grp = ttk.LabelFrame(parent, text=title, padding=4)
        grp.grid(row=row, column=column, sticky="nw", padx=4, pady=(0, 4))
        var = tk.IntVar(value=default)
        var.trace_add("write", lambda *_: setattr(self, attr, var.get()))
        buttons = []
        for i, caption in enumerate(items):
            rb = ttk.Radiobutton(grp, text=caption, variable=var, value=i)
            rb.pack(anchor="w")
            ToolTip(rb, help_text)
            self._option_widgets.append(rb)
            buttons.append(rb)
        self._option_controls[attr] = buttons
        setattr(self, "var_" + attr, var)
        return default

    # ------------------------------------------------- driver source
    # These return the catalogue for the selected source (MPPS DLL set or the
    # stand-alone Python drivers), so the make/model/ECU pickers and the option
    # greying work the same for both. See ecu/python/base.py.
    def _py_mode(self) -> bool:
        return self.var_source.get().startswith("Python")

    def _ioterminal_mode(self) -> bool:
        return self.var_source.get() == "IOTerminal"

    def _py_registry(self) -> dict:
        "Discovered {id: EcuDriver}, cached; load errors are logged once."
        if self._py_cache is None:
            self._py_cache = py_drivers.discover()
            for name, err in py_drivers.load_errors.items():
                self._err(f"[host] python driver '{name}' failed to load: {err!r}")
        return self._py_cache

    def _rows(self) -> list[dict]:
        if self._py_mode():
            return [r for d in self._py_registry().values() for r in d.rows()]
        return self.db.rows

    def _makes(self):
        if self._py_mode():
            return {r["Make"] for r in self._rows()}
        return self.db.makes()

    def _models(self, make: str):
        if self._py_mode():
            return {r["Model"] for r in self._rows() if r["Make"] == make}
        return self.db.models(make)

    def _options_map(self) -> dict:
        if self._py_mode():
            return {d.id: {"options": dict(d.options)} for d in self._py_registry().values()}
        return self.driver_options

    def _on_source_change(self) -> None:
        self._log(f"[host] driver source: {self.var_source.get()}")
        if self._ioterminal_mode():
            self._enter_ioterminal()
            return
        self._exit_ioterminal()             # no-op unless we were in IOTerminal mode
        self._py_cache = None               # force re-discovery of the Python drivers
        self.var_make.set("")
        self.var_model.set("")
        self.cb_model["values"] = []
        self._refresh_makes()
        self._reset_filters()               # clears ECU-maker/network/protocol + ECU list

    # ------------------------------------------------------- IOTerminal mode
    def _enter_ioterminal(self) -> None:
        """Grey out the ECU/Programming controls and start the localhost bridge
        that relays an external tool's CAN traffic to the configured cable."""
        try:
            if self.cable is None:
                self.set_cable(CABLES[self.var_cable.get()])
        except Exception as e:              # noqa: BLE001 - bridge still runs for capture
            self._err(f"[host] IOTerminal: cable not ready ({e!r}); "
                      "bridge will log frames but can't reach the bus")
        self._set_ioterminal_controls(disabled=True)
        if self._ioterminal is None:
            self._ioterminal = IOTerminalServer(
                cable_provider=lambda: self.cable,
                io_lock=self._io_lock,
                log=lambda msg, level=TraceLevel.INFO: self.render_trace([msg], level))
        try:
            self._ioterminal.start()
            self._set_status("IOTerminal: bridge listening on 127.0.0.1:57000")
        except Exception as e:              # noqa: BLE001
            self._err(f"[host] IOTerminal: could not start bridge: {e!r}")
            self._set_status("IOTerminal: bridge failed to start")

    def _exit_ioterminal(self) -> None:
        "Stop the bridge (if running) and re-enable the ECU/Programming controls."
        if self._ioterminal is not None:
            try:
                self._ioterminal.stop()
            except Exception as e:          # noqa: BLE001
                self._err(f"[host] IOTerminal stop: {e!r}")
        self._set_ioterminal_controls(disabled=False)

    def _set_ioterminal_controls(self, disabled: bool) -> None:
        """Grey out (or restore) the ECU group and everything on the Programming tab
        for IOTerminal mode. The Cable, Driver source and Trace controls stay live.
        The tab itself is left selected (disabling the only notebook tab blanks the
        page to white); instead every control inside it is greyed."""
        combo_state = "disabled" if disabled else "readonly"
        btn_state = "disabled" if disabled else "normal"

        def _apply():
            for cb in self._ecu_group_combos:
                cb.configure(state=combo_state)
            self.btn_identify.configure(state=btn_state)
            self._set_tree_state(self.prog_tab, btn_state)   # Read/Write/Abort + options
            if not disabled:
                self.btn_abort.configure(state="disabled")   # only live during a read
                self._apply_allowed_ops()        # restore Read/Write per last Identify
                self._apply_option_support()
        self.root.after(0, _apply)

    @staticmethod
    def _set_tree_state(widget, state: str) -> None:
        "Set `state` on every descendant widget that supports it (skips the rest)."
        for child in widget.winfo_children():
            try:
                child.configure(state=state)
            except tk.TclError:
                pass
            HostUI._set_tree_state(child, state)

    # ------------------------------------------------------- filtering
    def _refresh_makes(self) -> None:
        self.cb_make["values"] = sorted(self._makes())

    def _on_cable_change(self) -> None:
        self._release_cable()        # re-instantiated lazily on the next operation

    def _on_level_change(self) -> None:
        """Trace level selector: the threshold for render_trace AND the cable's
        tracer, which then skips formatting/decoding anything quieter."""
        self.trace_level = TRACE_LEVELS[self.var_level.get()]
        cable = self.cable
        if cable is not None:
            cable.tracer.level = self.trace_level
        self.settings["trace_level"] = self.var_level.get()
        self._save_settings()

    def _on_make_change(self) -> None:
        self.cb_model["values"] = sorted(self._models(self.var_make.get()))
        self.var_model.set("")
        self._reset_filters()

    def _on_model_change(self) -> None:
        self._reset_filters()

    def _reset_filters(self) -> None:
        """Make or Model changed: blank the ECU Maker / Network / Protocol filters
        (and, via _on_filter_change, the ECU selection) and rebuild the ECU list."""
        self.var_ecumake.set("")
        self.var_network.set("")
        self.var_protocol.set("")
        self._on_filter_change()

    def _matching_rows(self) -> list[dict]:
        """DB rows matching the current make / model / ECU-maker / network /
        protocol selection; a blank selector doesn't filter. The database only has
        a Connection column: UDS ECUs (marked 'UDS') run over CAN, and UDS is the
        only protocol it marks. ECUs listed for both buses ('K-Line/CAN' etc.)
        match either Network choice."""
        rows = self._rows()
        if self.var_make.get():
            rows = [r for r in rows if r["Make"] == self.var_make.get()]
        if self.var_model.get():
            rows = [r for r in rows if r["Model"] == self.var_model.get()]
        if self.var_ecumake.get():
            rows = [r for r in rows if r["EcuMake"] == self.var_ecumake.get()]
        net = self.var_network.get()
        if net == "CAN":
            rows = [r for r in rows if any(k in _net_key(r["Connection"]) for k in ("can", "uds"))]
        elif net == "KLine":
            rows = [r for r in rows if "kline" in _net_key(r["Connection"])]
        if self.var_protocol.get() == "UDS":
            rows = [r for r in rows if "uds" in _net_key(r["Connection"])]
        return rows

    def _on_filter_change(self) -> None:
        # ECU-maker options follow make/model; ECU options follow all filters.
        # Both lists start with a blank entry (= no filter / no ECU selected).
        mm = self._rows()
        if self.var_make.get():
            mm = [r for r in mm if r["Make"] == self.var_make.get()]
        if self.var_model.get():
            mm = [r for r in mm if r["Model"] == self.var_model.get()]
        self.cb_ecumake["values"] = ["", *sorted({r["EcuMake"] for r in mm if r["EcuMake"]})]

        # Label = maker, ECU name, engine and connection, e.g.
        # "Bosch EDC15 - 1.9 TDI (K-Line)", so separate K-Line and CAN entries for
        # the same ECU each get their own line. Should two entries still share a
        # label but use different drivers, the driver is added to tell them apart.
        self._ecu_by_label = {}
        for r in self._matching_rows():
            name = " ".join(x for x in (r["EcuMake"], r["EcuType"]) if x) or "(unnamed)"
            label = name + (f" - {r['Engine']}" if r["Engine"] else "")
            label += f" ({r['Connection']})" if r["Connection"] else ""
            other = self._ecu_by_label.get(label)
            if other is not None and other["DrvFile"] != r["DrvFile"]:
                label += f" [{os.path.splitext(r['DrvFile'])[0]}]"
            self._ecu_by_label.setdefault(label, r)
        self.cb_ecu["values"] = ["", *self._ecu_by_label]
        self.var_ecu.set("")        # a filter changed -> force a fresh ECU selection
        self.ecu = None             # and drop any driver loaded for the old selection
        self._loaded_driver = None
        self._allowed_ops = None
        self._apply_allowed_ops()
        self._apply_option_support()     # no ECU selected: everything enabled

    def _on_ecu_change(self) -> None:
        self._set_status(f"selected {self.var_ecu.get()}")
        self._allowed_ops = None        # a new ECU has not been identified yet
        self._apply_allowed_ops()
        self._apply_option_support()
        self._log_option_support()

    def _selected_row(self) -> Optional[dict]:
        return self._ecu_by_label.get(self.var_ecu.get())

    # ------------------------------------------------------- identity
    def set_identity(self, pairs) -> None:
        """Fill the ECU Identity panel from (name, value) pairs or a dict."""
        items = pairs.items() if isinstance(pairs, dict) else pairs

        def _fill():
            self._clear_identity()       # the WriteLine rows go too
            for name, value in items:
                self.identity.insert("", "end", values=(name, "" if value is None else str(value)))
        self.root.after(0, _fill)

    # ------------------------------------------- identify / read / write
    # All three run on a worker thread via _start_op, which freezes the selector
    # dropdowns for the duration (set_controls_frozen) so the target can't change
    # mid-operation, and unfreezes them when it finishes.
    def on_identify(self) -> None:
        self._start_op("identify")

    def on_read(self) -> None:
        self._start_op("ReadEcu")

    def on_write(self) -> None:
        # No file prompt here: the driver's FileData export opens the dialog itself
        # (GetWriteFileLen) and checks the file; _prepare_write then confirms.
        self._start_op("WriteEcu")

    def _on_abort_read(self) -> None:
        """Request a clean stop of the running read(). Sets the flag _py_progress checks
        between blocks; the read then raises ReadAborted and its own finally runs the normal
        teardown (EcuReset + close_can). No effect on a write."""
        self._abort_read.set()
        self.btn_abort.configure(state="disabled")
        self._set_status("read abort requested - stopping at the next block...")

    def _start_op(self, op: str) -> None:
        row = self._selected_row()
        if not row:
            messagebox.showwarning("OpenMPPS", "Select an ECU first")
            return
        self.set_controls_frozen(True)          # on the UI thread, before the worker starts
        self._last_action = {"identify": "Identify", "ReadEcu": "Read",
                             "WriteEcu": "Write"}.get(op, op)
        self._last_row = row
        self._last_network = None
        threading.Thread(target=self._run_op, args=(row, op), daemon=True).start()

    def _driver_path(self, row: dict) -> str:
        stem = os.path.splitext(row["DrvFile"])[0]      # 'F001.Drv' -> 'F001'
        return os.path.join(self.ecu_dll_dir, stem + ".dll")

    def _load_selected(self, row: dict) -> bool:
        """Lazily instantiate the chosen cable and load the ECU's driver DLL.
        False (reason logged to the trace) if the driver can't be loaded."""
        if self.cable is None:
            self.set_cable(CABLES[self.var_cable.get()])
        path = self._driver_path(row)
        if not os.path.exists(path):
            self._err(f"[host] driver not found: {path}")
            return False
        if self.ecu is not None and self._loaded_driver == path:
            self._log(f"[host] {os.path.basename(path)} already loaded")
            return True
        self._log(f"[host] loading {os.path.basename(path)} for {row['EcuType']} ...")
        self.ecu = load_ecu_dll(path, self.cable, self, tracer=self.cable.tracer)
        self._loaded_driver = path
        self._set_status(f"loaded {os.path.basename(path)}")
        return True

    def _run_op(self, row: dict, op: str) -> None:
        """Worker body for Identify / Read / Write. Selectors are frozen by
        _start_op before we start and unfrozen here when we finish."""
        try:
            power_cycle_prompt = False
            # Bring up the cable and take a fresh voltage reading, then refuse to act
            # on an unpowered / low-voltage supply (needs > 10 V).
            if self.cable is None:
                self.set_cable(CABLES[self.var_cable.get()])
            # Hold the io lock for the WHOLE operation. The background voltage poll
            # also does cable USB I/O; without this a GetVolts read can land between
            # the op's write and its ack read on the shared pipe, steal the 'U' ack
            # (AM_OpenCan then returns False -> OpenCan callback 0 -> F011 bails
            # straight to teardown with no UDS sent). The poll takes the same lock
            # non-blocking and simply skips while we hold it - no extra bookkeeping.
            with self._io_lock:
                try:
                    self.set_voltage(self.cable.GetVolts() / 100.0)
                except Exception:        # noqa: BLE001 - fall back to the last known reading
                    pass
                if self.var_check_voltage.get() and self.last_voltage <= 10:
                    self._err(f"[host] {op} aborted: supply voltage {self.last_voltage:.1f} V "
                              f"(need > 10 V)")
                    return
                if op == "identify":
                    if self._py_mode():
                        self._py_identify(row)
                    else:
                        self._identify(row)
                elif self._py_mode():
                    power_cycle_prompt = self._py_run(row, op)
                else:
                    if not self._load_selected(row):
                        return
                    if op not in self.ecu.exports:
                        self._err(f"[host] {op} not exported by {row['DrvFile']}")
                        return
                    if op == "WriteEcu" and not self._prepare_write(row):
                        return
                    self._log(f"[host] {op}() ...")
                    rc = self.ecu.proc(op, ctypes.c_int)()
                    if op == "WriteEcu":
                        # Mpps.exe FUN_0042e8cc: 1 = written, 2 = failed, 0 = error.
                        meaning = {1: "written OK", 2: "write FAILED", 0: "write error"}.get(rc, "?")
                        (self._log if rc == 1 else self._err)(f"[host] WriteEcu() -> {rc}: {meaning}")
                        power_cycle_prompt = rc == 1
                    else:
                        self._log(f"[host] {op}() -> {rc}")
        except Exception as e:                           # noqa: BLE001 - surface to UI
            self._err(f"[host] {op} failed: {e!r}")
        finally:
            # Still under the io lock, so the voltage poll cannot slip a USB
            # request in between the op and the hung-cable check: a hung cable
            # never answers control requests (GetVolts) and the poll would block.
            with self._io_lock:
                if self.cable is not None:
                    self._last_network = getattr(self.cable, "last_channel", None)
                if self._cable_hung():
                    self._cable_wedged()
                else:
                    self._end_channel()
            if power_cycle_prompt and not self._cable_hung():
                # MPPS follows a good write with a key-off countdown (FrmTime); a
                # plain prompt is enough. Shown outside the io lock so the voltage
                # poll keeps running (handy for watching the power go off and on),
                # but before unfreezing so no new op starts until it is dismissed.
                self._ui_sync(lambda: messagebox.showinfo(
                    "Write complete",
                    "Programming completed.\n\nPower cycle the ECU (ignition/power "
                    "off, wait a few seconds, then on again) before doing anything "
                    "else with it.", parent=self.root))
            self.set_controls_frozen(False)

    def _prepare_write(self, row: dict) -> bool:
        """Before WriteEcu: let the driver load the image, then ask the user.

        WriteEcu does not ask for a file itself - it writes whatever the driver's
        FileData export left in its memory stream (F011 FileData @0x401708:
        GetWriteFileLen -> file dialog, OpenWriteFile -> the bytes, then its own
        File_CheckSize and File_ParseIdentAndChecksum). So call FileData first and
        stop if it rejects the file; then confirm before anything is erased.

        The whole sequence mirrors Mpps.exe's Write handler (FUN_0042e8cc):
        LoadDrvData() == 0 -> CleanBusy() -> FileData() -> OK/Cancel confirmation
        -> power check (FUN_00432680: mains, or battery > 20%) -> WriteEcu()."""
        self._write_path = ""
        if "LoadDrvData" in self.ecu.exports:        # Mpps.exe re-inits the driver first
            rc = self.ecu.proc("LoadDrvData", ctypes.c_int)()
            if rc != 0:
                self._err(f"[host] write aborted: LoadDrvData() -> {rc} (0 = ok)")
                return False
        if not self.cable.CleanBusy():
            self._err("[host] write aborted: the cable did not respond (CleanBusy)")
            return False
        if "FileData" in self.ecu.exports:
            self._log("[host] FileData() ...")
            rc = self.ecu.proc("FileData", ctypes.c_int)()
            self._log(f"[host] FileData() -> {rc}")
            if not rc:
                self._err("[host] write cancelled: no file chosen, or the driver rejected it")
                return False
        target = f"{row['Make']} {row['Model']} - {row['EcuMake']} {row['EcuType']} ({row['DrvFile']})"
        detail = (f"File:  {os.path.basename(self._write_path)} ({self._write_size:,} bytes)\n"
                  if self._write_path else "")
        ok = self._ui_sync(lambda: messagebox.askokcancel(
            "Confirm ECU write",
            f"{detail}ECU:   {target}\n\nThis erases and reprograms the ECU flash. Keep the "
            f"supply stable and do not unplug the cable until it finishes.\n\nWrite now?",
            icon=messagebox.WARNING, default=messagebox.CANCEL, parent=self.root))
        if not ok:
            self._log("[host] write cancelled by the user")
            return False
        power_ok, power_msg = _power_ok_for_write()
        self._log(f"[host] power: {power_msg}")
        if not power_ok:
            self._err("[host] write aborted: laptop battery too low - connect the charger")
            self._ui_sync(lambda: messagebox.showerror(
                "Battery too low", f"{power_msg}\n\nConnect the charger before writing.",
                parent=self.root))
            return False
        return True

    def _cable_hung(self) -> bool:
        return self.cable is not None and getattr(self.cable, "unresponsive", False)

    def _cable_wedged(self) -> None:
        """The cable stopped acking in-band commands. In AmtFlash 1.08.21 that is
        the CAN send wait (CanTx_WaitIdle @0x7000), whose timeout never fires: with
        nothing acking on the bus the firmware hangs for good and ignores every
        USB request, including resets. Only a replug recovers it, so ask for a
        replug and release the driver in the background: closing the handle of a
        hung device can block in the USB driver until it is unplugged, and must
        not hold up the op thread (or, via FreeLibrary's loader lock, the UI)."""
        cable, self.cable = self.cable, None
        self.ecu = None
        self._loaded_driver = None
        self._err("[host] cable not responding - unplug and replug it")
        self.root.after(0, lambda: self.lbl_volts.config(text="no cable", foreground="gray"))
        self.root.after(0, lambda: messagebox.showwarning("Cable not responding",
                                                          REPLUG_MESSAGE, parent=self.root))

        def _release() -> None:
            try:
                cable.unload()       # hung: no in-band traffic, just close + free
            except Exception as e:   # noqa: BLE001
                self._err(f"[host] cable release: {e!r}")
            self.render_trace(["[host] old cable released"], TraceLevel.DEBUG)
        self._release_thread = threading.Thread(target=_release, daemon=True,
                                                name="cable-release")
        self._release_thread.start()

    def _end_channel(self) -> None:
        """After an op, close any channel the ECU driver left open so the next op
        starts clean. CAN drivers normally send StopCan/Finish themselves (the
        cable then already reports closed); K-line drivers never close, and that
        close is bookkeeping only (no bus command)."""
        cable = self.cable
        if cable is None or not getattr(cable, "opened", False):
            return
        with self._io_lock:
            try:
                if cable.opened == "CAN":
                    self._log("[host] closing CAN channel left open by the driver")
                    cable.close_can()
                elif cable.opened == "KLine":
                    cable.close_kline()
            except Exception as e:                       # noqa: BLE001
                self._err(f"[host] channel close failed: {e!r}")

    def _identify(self, row: dict) -> None:
        # DB-derived identity of the selected ECU (always shown); then load the
        # driver so a live bus read can augment/overwrite it later.
        self.set_identity([
            ("Make", row["Make"]), ("Model", row["Model"]), ("Engine", row["Engine"]),
            ("ECU Maker", row["EcuMake"]), ("ECU Type", row["EcuType"]),
            ("Connection", row["Connection"]),
            ("Driver", f"{os.path.splitext(row['DrvFile'])[0]} (DLL)"),
            ("Read", "yes" if row["Read"] else "no"),
            ("Write", "yes" if row["Write"] else "no"),
            ("Auto Checksum", "yes" if row["AutoChecksum"] else "no"),
            ("Checksum Module", row.get("ChecksumModule")),
            ("Note", row["Note"]),
        ])
        self._log(f"[host] identify: {row['Make']} {row['Model']} {row['EcuType']} ({row['DrvFile']})")
        if not self._load_selected(row):
            return
        if "EcuData" not in self.ecu.exports:
            self._err(f"[host] EcuData not exported by {row['DrvFile']}")
            return
        # Mpps.exe's Ecu Id button (0x42d36c): clear the driver's previous output,
        # then call the driver's EcuData, which talks to the ECU and reports what it
        # finds (part numbers, software versions, ...) through WriteLine - shown in
        # the ECU Identity panel as ECU 1, ECU 2, ...
        self.write_line("")
        self._log("[host] EcuData() ...")
        rc = self.ecu.proc("EcuData", ctypes.c_uint32)()
        # EcuData's return is a capability mask: bit 0 enables Read, bit 1 Write.
        # 0 means no answer from the driver, so Mpps.exe falls back to the
        # database's Read/Write flags for the selected ECU.
        if rc:
            can_read, can_write = bool(rc & 1), bool(rc & 2)
            source = "ECU"
        else:
            can_read, can_write = bool(row["Read"]), bool(row["Write"])
            source = "database"
        self._allowed_ops = {"read": can_read, "write": can_write}
        self._log(f"[host] EcuData() -> {rc:#x}: Read {'enabled' if can_read else 'disabled'}, "
                  f"Write {'enabled' if can_write else 'disabled'} (from {source})")

    # ------------------------------------------------ python driver ops
    def _py_driver(self, row: dict):
        "The stand-alone Python driver for this row (by id), or None."
        return self._py_registry().get(os.path.splitext(row["DrvFile"])[0])

    def _py_progress(self, done: int, total: int) -> None:
        "Progress callback for the Python read/write (runs on the op worker thread)."
        if self._reading and self._abort_read.is_set():
            raise ReadAborted(f"read aborted by user at {done}/{total} bytes")
        pct = int(done * 100 / total) if total else 0
        self.root.after(0, lambda: (self.prog.configure(value=pct),
                                    self.lbl_pct.configure(text=f"{pct}%")))

    def _py_identify(self, row: dict) -> None:
        "Identify via the Python driver: DB-style panel, then a live ReadDID F1A0."
        # DB-derived identity, shown immediately; the live read appends to it below.
        db_pairs = [
            ("Make", row["Make"]), ("Model", row["Model"]), ("Engine", row["Engine"]),
            ("ECU Maker", row["EcuMake"]), ("ECU Type", row["EcuType"]),
            ("Connection", row["Connection"]),
            ("Driver", f"{os.path.splitext(row['DrvFile'])[0]} (python)"),
            ("Read", "yes" if row["Read"] else "no"),
            ("Write", "yes" if row["Write"] else "no"),
            ("Auto Checksum", "yes" if row["AutoChecksum"] else "no"),
            ("Note", row["Note"]),
        ]
        self.set_identity(db_pairs)
        drv = self._py_driver(row)
        if drv is None or drv.identify is None:
            self._err(f"[host] no python identify for {row['DrvFile']}")
            return
        self._log(f"[host] python identify: {row['Make']} {row['Model']} {row['EcuType']} ({drv.id})")
        try:
            info = drv.identify(self.cable, row["Make"])
        except Exception as e:                           # noqa: BLE001 - surface to UI
            self._err(f"[host] identify failed: {e!r}")
            return
        # Each live field is a (Name, Value) pair -> its own row in the Name/Value
        # panel (DIDs: field name + value; DTCs: code + description).
        fields = info.get("fields") or []
        self.set_identity(db_pairs + list(fields))
        self._log(f"[host] identify: {len(fields)} field(s) from {drv.id}")
        self._allowed_ops = {"read": bool(drv.can_read), "write": bool(drv.can_write)}
        self._apply_allowed_ops()

    def _py_run(self, row: dict, op: str) -> bool:
        """Read / Write via the Python driver. Returns True iff a Write succeeded
        (so _run_op shows the power-cycle prompt, as for the DLL path)."""
        drv = self._py_driver(row)
        if drv is None:
            self._err(f"[host] no python driver for {row['DrvFile']}")
            return False
        if op == "ReadEcu":
            if drv.read is None:
                self._err(f"[host] {drv.id}: python read not available")
                return False
            self._log(f"[host] python read() ...")
            self._abort_read.clear()
            self._reading = True
            self.root.after(0, lambda: self.btn_abort.configure(state="normal"))
            self.start_timer()
            try:
                image = drv.read(self.cable, progress=self._py_progress)
            except ReadAborted as e:
                self._log(f"[host] {e}")
                return False
            except Exception as e:                       # noqa: BLE001
                self._err(f"[host] read failed: {e!r}")
                return False
            finally:
                self.stop_timer()
                self._reading = False
                self.root.after(0, lambda: self.btn_abort.configure(state="disabled"))
            # Suggest a filename like the DLL: Make_EcuMaker_EcuType_<part>_org.Bin.
            part = drv.part_numbers[0] if drv.part_numbers else drv.id
            suggested = self._read_file_name(part + ".Bin")
            path = self._ui_sync(lambda: filedialog.asksaveasfilename(
                title="Save flash image", initialdir=_firmware_dir(), initialfile=suggested,
                defaultextension=".Bin", filetypes=[("Flash image", "*.Bin"), ("All", "*.*")]))
            if path:
                with open(path, "wb") as f:
                    f.write(image)
                self._log(f"[host] read OK: {len(image)} bytes -> {path}")
            else:
                self._log(f"[host] read OK: {len(image)} bytes (not saved)")
            return False
        if op == "WriteEcu":
            if drv.write is None:
                self._err(f"[host] {drv.id}: python write not available")
                return False
            path = self._ui_sync(lambda: filedialog.askopenfilename(
                title="Flash image to write", initialdir=_firmware_dir(),
                filetypes=[("Flash image", "*.Bin"), ("All", "*.*")]))
            if not path:
                self._log("[host] write cancelled (no file)")
                return False
            with open(path, "rb") as f:
                image = f.read()
            self._log(f"[host] python write() <- {path} ({len(image)} bytes) ...")
            self.start_timer()
            try:
                drv.write(self.cable, image, progress=self._py_progress)
            except Exception as e:                       # noqa: BLE001
                self._err(f"[host] write failed: {e!r}")
                return False
            finally:
                self.stop_timer()
            self._log("[host] write OK")
            return True
        self._err(f"[host] python driver has no op '{op}'")
        return False

    # ------------------------------------------------------- trace / status
    def render_trace(self, row: list, level: TraceLevel = TraceLevel.ERROR) -> None:
        """Tracer render callback: queue one list-of-strings as a trace table row,
        with the current time auto-filled into the first (Time) column. Safe from
        any thread; _flush_trace adds the queued rows in batches on the UI thread
        (one Tk update per row would flood the event loop during a flash read)."""
        if level > self.trace_level:
            return
        if len(row) == 1:
            # a plain message: shift the text into the decode column
            vals = ["", "", "", row[0]]
        else:
            vals = row
        self._trace_q.append((time.strftime("%H:%M:%S"), *(str(x) for x in vals)))

    def _flush_trace(self) -> None:
        """UI-thread loop: insert every queued trace row in one batch, keep
        following the bottom only if the view was already there (so scrolling up
        to read older rows isn't yanked back down), and refresh the row/memory
        readout."""
        q = self._trace_q
        if q:
            at_bottom = self.trace.yview()[1] >= 0.999
            iid = None
            insert = self.trace.insert
            for _ in range(len(q)):                  # only what's queued right now
                iid = insert("", "end", values=q.popleft())
            if at_bottom and iid is not None:
                self.trace.see(iid)
        now = time.monotonic()
        if now - self._stats_t >= TRACE_STATS_S:
            self._stats_t = now
            rows = len(self.trace.get_children(""))
            mem = _process_memory_mb()
            self.trace_frame.config(
                text=f"Trace ({rows:,} rows" + (f", {mem:,.0f} MB)" if mem is not None else ")"))
        self.root.after(TRACE_FLUSH_MS, self._flush_trace)

    def _log(self, msg: str, level: TraceLevel = TraceLevel.INFO) -> None:
        self.render_trace([msg], level)

    def _err(self, msg: str) -> None:
        self.render_trace([msg], TraceLevel.ERROR)

    # ---- shared right-click menu for the Trace and ECU Identity panes ----------
    def _attach_tree_menu(self, tree: ttk.Treeview, kind: str, clear: Callable) -> None:
        """Copy / Select All / Clear / Clear & Log on a pane (plus Ctrl+C, Ctrl+A).
        `kind` names the pane in the log file name ('Trace' or 'Info')."""
        menu = tk.Menu(tree, tearoff=0)
        menu.add_command(label="Copy", command=lambda: self._copy_rows(tree))
        menu.add_command(label="Select All", command=lambda: self._select_all(tree))
        menu.add_separator()
        menu.add_command(label="Clear", command=clear)
        menu.add_command(label="Clear & Log", command=lambda: self._clear_and_log(tree, kind, clear))
        for seq in ("<Control-c>", "<Control-C>"):
            tree.bind(seq, lambda e: self._copy_rows(tree))
        for seq in ("<Control-a>", "<Control-A>"):
            tree.bind(seq, lambda e: self._select_all(tree))

        def _popup(event) -> None:
            # Right-click: if the row under the cursor isn't selected, select it.
            iid = tree.identify_row(event.y)
            if iid and iid not in tree.selection():
                tree.selection_set(iid)
            menu.tk_popup(event.x_root, event.y_root)
        tree.bind("<Button-3>", _popup)

    @staticmethod
    def _rows_text(tree: ttk.Treeview, only=None) -> str:
        """Rows top-to-bottom (display order, whatever order they were selected
        in), one per line, columns tab-separated."""
        return "\n".join("\t".join(str(v) for v in tree.item(iid, "values"))
                         for iid in tree.get_children("") if only is None or iid in only)

    def _copy_rows(self, tree: ttk.Treeview) -> str:
        """Copy the selected rows to the clipboard (pastes cleanly into a
        spreadsheet or editor)."""
        selected = set(tree.selection())
        if selected:
            self.root.clipboard_clear()
            self.root.clipboard_append(self._rows_text(tree, selected))
        return "break"

    @staticmethod
    def _select_all(tree: ttk.Treeview) -> str:
        tree.selection_set(tree.get_children(""))
        return "break"

    def _clear_trace(self) -> None:
        """Remove every row from the trace window (UI thread; rows queued by
        render_trace after this still appear)."""
        self.trace.delete(*self.trace.get_children(""))

    def _clear_identity(self) -> None:
        self.identity.delete(*self.identity.get_children(""))
        self._ecu_rows = []
        self._ecu_count = 0

    def _clear_and_log(self, tree: ttk.Treeview, kind: str, clear: Callable) -> None:
        """Save the whole pane to ecu/logs/<name>.log, then clear it."""
        text = self._rows_text(tree)
        if not text:
            self._log(f"[host] {kind}: nothing to log")
            return
        path = os.path.join(LOGS_DIR, self._log_name(kind) + ".log")
        try:
            os.makedirs(LOGS_DIR, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text + "\n")
        except OSError as e:
            self._err(f"[host] could not save {kind} log: {e}")
            return                                   # keep the rows if the save failed
        clear()
        self._log(f"[host] {kind} saved to {path}")

    def _log_name(self, kind: str) -> str:
        """<Make>_<EcuMake>_<EcuType>_<CAN|KLine>_<kind>_<last action>_<yymmdd>_<hhmm>,
        e.g. Fiat_Marelli_MultijetMJD8F2-3_CAN_Trace_Identify_261110_1435, from the
        ECU the last Identify/Read/Write ran on (else the current selection)."""
        row = self._last_row or self._selected_row() or {}
        network = self._last_network or _network_of(row.get("Connection", ""))
        parts = [row.get("Make"), row.get("EcuMake"), row.get("EcuType"), network, kind]
        if kind != "Info":       # the Identity pane only ever shows Identify output
            parts.append(self._last_action or "None")
        return "_".join([*(_file_part(p) for p in parts), time.strftime("%y%m%d_%H%M")])

    def _set_status(self, msg: str) -> None:
        self.root.after(0, lambda: self.status.config(text=msg))

    def set_controls_frozen(self, frozen: bool) -> None:
        """Freeze (disable) or unfreeze all selector dropdowns and the operation
        buttons. Called around every operation so the target can't be changed and
        no second operation can be launched mid-read/write. Safe to call from a
        worker thread (marshalled onto the UI thread)."""
        combo_state = "disabled" if frozen else "readonly"
        btn_state = "disabled" if frozen else "normal"
        combos = (self.cb_cable, self.cb_make, self.cb_model, self.cb_ecumake,
                  self.cb_network, self.cb_protocol, self.cb_ecu)
        buttons = (self.btn_identify, self.btn_read, self.btn_write,
                   self.chk_security, *self._option_widgets)

        def _apply():
            for cb in combos:
                cb.configure(state=combo_state)
            for b in buttons:
                b.configure(state=btn_state)
            if not frozen:
                self._apply_allowed_ops()
                self._apply_option_support()
        self.root.after(0, _apply)

    def _apply_option_support(self) -> None:
        """Grey out the options the selected ECU's driver ignores (UI thread only),
        per DataBase.json from Setup.bat (utils/mpps_option_scan.py). An option is
        only disabled when the scan proved the driver never uses it; no ECU
        selected, a driver missing from the scan, or no DataBase.json at all
        leaves everything enabled."""
        row = self._selected_row()
        stem = os.path.splitext(row["DrvFile"])[0] if row else None
        support = self._options_map().get(stem, {}).get("options") if stem else None
        for attr, option in OPTION_KEYS.items():
            used = support is None or support.get(option, "used") == "used"
            for w in self._option_controls.get(attr, ()):
                w.configure(state="normal" if used else "disabled")

    def _log_option_support(self) -> None:
        """Note in the trace which options the selected driver ignores."""
        row = self._selected_row()
        stem = os.path.splitext(row["DrvFile"])[0] if row else None
        support = self._options_map().get(stem, {}).get("options") if stem else None
        if support:
            ignored = [OPTION_NAMES[o] for o in OPTION_KEYS.values() if support.get(o) != "used"]
            if ignored:
                self._log(f"[host] {stem} does not use: {', '.join(ignored)} (greyed out)")

    def _apply_allowed_ops(self) -> None:
        """Enable/disable Read and Write per the last Identify (UI thread only).
        Before any Identify both are available."""
        allowed = self._allowed_ops or {"read": True, "write": True}
        self.btn_read.configure(state="normal" if allowed["read"] else "disabled")
        self.btn_write.configure(state="normal" if allowed["write"] else "disabled")

    def set_voltage(self, volts: float) -> None:
        """Record the latest supply voltage and update the bottom-right readout.
        Called from the GetVolts host callback and the poll loop. Red below ~12 V,
        green at/above, mirroring MPPS. Thread-safe."""
        self.last_voltage = volts
        self.root.after(0, lambda: self.lbl_volts.config(
            text=f"{volts:.1f} V", foreground="red" if volts < 12 else "green"))

    def _start_volts_poll(self) -> None:
        """Start the background voltage readout: one daemon thread polling GetVolts
        every VOLTS_POLL_MS. GetVolts is a blocking USB round-trip, so it must never
        run on the UI thread (a wedged cable would freeze the whole app).

        No op-running / read-outstanding flags: _io_lock is the only coordination.
        One thread means exactly one outstanding read by construction (single-flight
        for free), and the non-blocking acquire skips the round while an operation
        owns the bus - the DLL's own GetVolts callback keeps the readout live then."""
        def _loop() -> None:
            while not self._closing:
                time.sleep(VOLTS_POLL_MS / 1000)
                cable = self.cable
                if self._closing:
                    break
                if cable is None or getattr(cable, "unresponsive", False):
                    continue                     # no cable, or hung: never touch it
                if not self._io_lock.acquire(blocking=False):
                    continue                     # an op owns the bus
                if cable is not self.cable or getattr(cable, "unresponsive", False):
                    self._io_lock.release()      # changed while we waited for the lock
                    continue
                try:
                    volts = cable.get_volts()    # raises if the cable didn't answer
                except Exception:                # noqa: BLE001 - a dead read = cable gone
                    self._invalidate_cable()
                    continue
                finally:
                    self._io_lock.release()      # release before the UI marshal
                self.set_voltage(volts)
        threading.Thread(target=_loop, daemon=True, name="volts-poll").start()

    def _invalidate_cable(self) -> None:
        """The cable stopped answering (unplugged / powered down) - drop it and the
        loaded driver so nothing touches a dead USB handle; a later operation
        re-creates the cable (set_cable) if it is reconnected. The poll then idles
        (cable is None) until then. Logged once, since the cable is cleared here."""
        if self.cable is None:
            return
        self._release_cable()
        self._err("[host] cable lost - disconnected or powered down")
        self.root.after(0, lambda: self.lbl_volts.config(text="no cable", foreground="gray"))

    def _release_cable(self, timeout: float = 3.0) -> None:
        """Drop the current cable AND release it: close any open channel, close the
        driver's exclusive USB handle (AM_CloseDev) and FreeLibrary it, via
        cable.unload(). Without this the handle stays open until process exit.
        Waits up to `timeout` s for a running operation to give up the bus; if it
        doesn't, the cable is still forgotten (the OS closes the handle at exit)."""
        cable, self.cable = self.cable, None
        self.ecu = None              # the ECU driver was wired to this cable
        self._loaded_driver = None
        if cable is None:
            return
        if not self._io_lock.acquire(timeout=timeout):
            self._err("[host] cable busy - not released cleanly")
            return
        try:
            cable.unload()
        except Exception as e:       # noqa: BLE001 - a dead cable may fail the close
            self._err(f"[host] cable release: {e}")
        finally:
            self._io_lock.release()

    def on_close(self) -> None:
        """Window close: stop the voltage poll and the op timer, release the cable,
        then destroy the window (mainloop returns)."""
        self._closing = True
        if self._ioterminal is not None:
            try:
                self._ioterminal.stop()
            except Exception:            # noqa: BLE001 - shutting down anyway
                pass
        if self._timer_job is not None:
            self.root.after_cancel(self._timer_job)
            self._timer_job = None
        self._release_cable()
        self.root.destroy()

    def mainloop(self) -> None:
        self.root.mainloop()

    # ======================================== host callback plumbing / persistence
    def _ui_sync(self, fn: Callable, *args):
        """Run fn on the Tk thread and wait for its result. Host callbacks arrive on
        the op worker thread, and Tk must only be touched from its own thread - so
        anything that needs a dialog or a user answer (message boxes, file pickers)
        goes through here. The Tk thread never waits on the worker, so this cannot
        deadlock."""
        if threading.current_thread() is threading.main_thread():
            return fn(*args)
        done = threading.Event()
        box: dict = {}

        def run():
            try:
                box["value"] = fn(*args)
            except Exception as e:                      # noqa: BLE001 - re-raised below
                box["error"] = e
            finally:
                done.set()
        self.root.after(0, run)
        done.wait()
        if "error" in box:
            raise box["error"]
        return box.get("value")

    @staticmethod
    def _load_settings() -> dict:
        try:
            with open(SETTINGS_PATH, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save_settings(self) -> None:
        try:
            os.makedirs(os.path.dirname(SETTINGS_PATH), exist_ok=True)
            with open(SETTINGS_PATH, "w", encoding="utf-8") as f:
                json.dump(self.settings, f, indent=2)
        except OSError as e:
            self._err(f"[host] could not save settings: {e}")

    @staticmethod
    def _load_language(path: str) -> configparser.ConfigParser:
        """MPPS's language file (an ini). Missing file -> empty parser, and
        ShowErrors falls back to showing the code."""
        lang = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            with open(path, encoding="latin1") as f:
                lang.read_file(f)
        except OSError:
            pass
        return lang

    @property
    def last_dir(self) -> str:
        return self.settings.get("last_dir", "")

    @staticmethod
    def _write_cstr(buf: int, text: str) -> None:
        "Copy text into a caller's MAX_PATH char buffer, NUL-terminated."
        raw = text.encode("latin1", "replace")[:MAX_PATH - 1] + b"\0"
        ctypes.memmove(buf, raw, len(raw))

    # ================================================= host callbacks: timing
    def start_timer(self) -> int:
        self.root.after(0, self._timer_start)       # marshal onto the UI thread
        return 0

    def stop_timer(self) -> int:
        self.root.after(0, self._timer_stop)
        return 0

    # --- elapsed-time clock behind start_timer / stop_timer ---
    def _timer_start(self) -> None:
        if self._timer_job is not None:
            self.root.after_cancel(self._timer_job)
        self._timer_t0 = time.monotonic()
        self._timer_running = True
        self._timer_tick()

    def _timer_tick(self) -> None:
        if not self._timer_running:
            return
        h, rem = divmod(int(time.monotonic() - self._timer_t0), 3600)
        m, s = divmod(rem, 60)
        self.lbl_timer.config(text=f"{h:02d}:{m:02d}:{s:02d}")
        self._timer_job = self.root.after(1000, self._timer_tick)

    def _timer_stop(self) -> None:
        self._timer_running = False
        if self._timer_job is not None:
            self.root.after_cancel(self._timer_job)
            self._timer_job = None

    # ===================================================== host callbacks: UI
    def write_line(self, text: str) -> int:
        """WriteLine: add the driver's text to the ECU Identity panel as the next
        'ECU n' entry. The text often holds several lines, and a Treeview row shows
        only one, so each line gets its own row (continuation rows unnamed), and a
        line wider than the Value column is wrapped onto further rows. An empty
        text (Mpps.exe's 'clear') removes only these rows and restarts the
        numbering - the database rows stay."""
        def _apply():
            if not text:
                self.identity.delete(*self._ecu_rows)
                self._ecu_rows = []
                self._ecu_count = 0
                return
            self._ecu_count += 1
            name = f"ECU {self._ecu_count}"
            width = int(self.identity.column("value", "width")) - 12
            iid = None
            for line in text.splitlines():
                for part in _wrap_px(line.rstrip(), width):
                    iid = self.identity.insert("", "end", values=(name, part))
                    self._ecu_rows.append(iid)
                    name = ""                        # continuation rows
            if iid is not None:
                self.identity.see(iid)
        self.root.after(0, _apply)
        if text:
            self._log(f"[ECU] {text}")
        return 0

    def write_info(self, text: str) -> int:
        """WriteInfo: set the info line."""
        self.root.after(0, lambda: self.lbl_info.config(text=text))
        self._log(f"[info] {text}")
        return 0

    def show_errors(self, flag: int, code: int) -> int:
        """ShowErrors: language-file text on the info line - flag 0 = [Errors]
        keyed by the code in hex (2 digits below 0x100, else 3), flag 1 =
        [Message] keyed by the code in decimal."""
        if flag == 0:
            section, key = "Errors", (f"{code:02X}" if code < 0x100 else f"{code:03X}")
        else:
            section, key = "Message", str(code)
        text = self.lang.get(section, key, fallback=f"{section} {key}")
        self.root.after(0, lambda: self.lbl_info.config(text=text))
        self._log(f"[info] {text}  ({section} {key})")
        return 0

    def message_box(self, text: str, buttons: int) -> int:
        """MyMessageBox: modal dialog with the requested TMsgDlgButtons; returns
        the pressed button's ModalResult. The op worker waits for the answer."""
        if buttons & MB_ABORT and buttons & MB_RETRY:
            kind = messagebox.ABORTRETRYIGNORE
        elif buttons & MB_YES and buttons & MB_NO:
            kind = messagebox.YESNOCANCEL if buttons & MB_CANCEL else messagebox.YESNO
        elif buttons & MB_RETRY:
            kind = messagebox.RETRYCANCEL
        elif buttons & MB_CANCEL:
            kind = messagebox.OKCANCEL
        else:
            kind = messagebox.OK
        self._log(f"[msgbox] {text}")
        answer = self._ui_sync(lambda: messagebox.askquestion(
            "OpenMPPS", text, icon=messagebox.INFO, type=kind, parent=self.root))
        result = MODAL_RESULT.get(str(answer), MODAL_RESULT["ok"])
        self._log(f"[msgbox] -> {answer} ({result})")
        return result

    def get_box(self, buf: int, length: int) -> int:
        """GetBox: show `length` bytes of text in a modal result window; returns
        the security flag, as Mpps.exe does."""
        text = ctypes.string_at(buf, length).decode("latin1", "replace") if buf else ""
        self._ui_sync(self._show_text_box, text)
        return self.get_security()

    def _show_text_box(self, text: str) -> None:
        win = tk.Toplevel(self.root)
        win.title("ECU result")
        win.transient(self.root)
        box = scrolledtext.ScrolledText(win, width=80, height=20, wrap="word")
        box.insert("1.0", text)
        box.configure(state="disabled")
        box.pack(fill="both", expand=True, padx=6, pady=6)
        ttk.Button(win, text="OK", command=win.destroy).pack(pady=(0, 6))
        win.grab_set()
        self.root.wait_window(win)

    def show_progress(self, total: int) -> int:
        self.root.after(0, lambda: (self.prog.config(maximum=max(total, 1), value=0),
                                    self.lbl_pct.config(text="0%")))
        return 0

    def update_progress(self, count: int) -> int:
        def _apply():
            self.prog.config(value=count)
            maximum = float(self.prog.cget("maximum")) or 1.0
            self.lbl_pct.config(text=f"{min(100, int(count * 100 / maximum))}%")
        self.root.after(0, _apply)
        return 0

    def update_count(self, n: int) -> int:
        self.update_count_value = n
        return 0

    def check_volts(self, ok: int) -> None:
        """CheckVolts result: refresh the readout, or report a cable that stopped
        answering (Mpps.exe treats a failed read as a lost cable)."""
        if not ok:
            self._err("[host] CheckVolts: cable did not answer")
            self.root.after(0, lambda: self.lbl_volts.config(text="no reply", foreground="gray"))
        elif self.cable is not None:
            try:
                self.set_voltage(self.cable.GetVolts() / 100.0)
            except Exception:                            # noqa: BLE001 - display only
                pass

    # ============================================== host callbacks: options
    def get_speed(self) -> int:
        return self.opt_speed

    def ask_read_len(self) -> int:
        # Not a length: the Data Options index (0 Full, 1 Data only).
        return self.opt_data

    def get_comms(self) -> int:
        return self.opt_comms

    def get_security(self) -> int:
        return 1 if self.opt_security else 0

    # ================================================== host callbacks: files
    def get_write_file_len(self) -> int:
        """GetWriteFileLen: pick the image to write (dialog starts in ecu/firmware),
        load it, remember the dir; returns its size, 0 if cancelled."""
        path = self._ui_sync(lambda: filedialog.askopenfilename(
            parent=self.root, title="Select file to write",
            initialdir=_firmware_dir()))
        if not path:
            self._log("[host] GetWriteFileLen: cancelled")
            return 0
        with open(path, "rb") as f:
            self._write_data = f.read()
        self._write_path, self._write_size = path, len(self._write_data)   # for the confirmation
        self.save_last_dir(os.path.dirname(path))
        self.write_line(f"File: {os.path.basename(path)} ({len(self._write_data)} bytes)")
        return len(self._write_data)

    def open_write_file(self, buf: int) -> int:
        """OpenWriteFile: hand the image loaded by GetWriteFileLen to the driver."""
        data, self._write_data = self._write_data, b""
        if data:
            ctypes.memmove(buf, data, len(data))
        self._log(f"[host] OpenWriteFile -> {len(data)} bytes")
        return len(data)

    def save_read_file(self, name: str, buf: int, length: int) -> int:
        """SaveReadFile: Save dialog (starts in ecu/firmware, driver's suggested
        name) for the read dump. Returns 0 when saved, 1 when cancelled (Mpps.exe's
        convention)."""
        data = ctypes.string_at(buf, length)
        suggested = self._read_file_name(name)
        path = self._ui_sync(lambda: filedialog.asksaveasfilename(
            parent=self.root, title="Save read file",
            initialdir=_firmware_dir(), initialfile=suggested))
        if not path:
            self._log("[host] SaveReadFile: cancelled")
            return 1
        with open(path, "wb") as f:
            f.write(data)
        self.save_last_dir(os.path.dirname(path))
        self._log(f"[host] SaveReadFile -> {len(data)} bytes to {path}")
        return 0

    def _read_file_name(self, driver_name: str) -> str:
        """Suggested name for a read dump: <Make>_<EcuMaker>_<EcuType>_<driver's
        name>_org<ext>, e.g. Fiat_Marelli_MultijetMJD8F2-3_55255948_org.Bin. The
        driver's part is kept (F011 suggests '<Fiat hardware number>.Bin', built in
        PrintEcuIdent @0x405ea0); the rest comes from the ECU the Read ran on, so
        dumps collected in ecu/firmware describe themselves. '_org' marks an
        original (unmodified) read."""
        stem, ext = os.path.splitext(os.path.basename(driver_name or ""))
        row = self._last_row or self._selected_row() or {}
        parts = [row.get("Make"), row.get("EcuMake"), row.get("EcuType")]
        prefix = "_".join(_file_part(p) for p in parts if p)
        name = "_".join(p for p in (prefix, _file_part(stem) if stem else "", "org") if p)
        return name + (ext or ".bin")

    def save_last_dir(self, path: str) -> int:
        if path:
            self.settings["last_dir"] = path
            self._save_settings()
        return 0

    def get_last_dir(self, buf: int) -> int:
        if buf:
            self._write_cstr(buf, self.last_dir)
        return 0

    def save_ini_name(self, name_ptr: int) -> int:
        """SaveIniName: Save dialog at <last dir>\\<name>; the chosen path goes back
        into the driver's MAX_PATH buffer. 1 if chosen, 0 if cancelled."""
        return self._ini_name_dialog(name_ptr, filedialog.asksaveasfilename)

    def get_ini_name(self, name_ptr: int) -> int:
        """GetIniName: as SaveIniName with an Open dialog."""
        return self._ini_name_dialog(name_ptr, filedialog.askopenfilename)

    def _ini_name_dialog(self, name_ptr: int, dialog: Callable) -> int:
        name = ctypes.string_at(name_ptr).decode("latin1", "replace") if name_ptr else ""
        path = self._ui_sync(lambda: dialog(
            parent=self.root, initialdir=self.last_dir or None,
            initialfile=os.path.basename(name) or None))
        if not path:
            return 0
        self._write_cstr(name_ptr, os.path.normpath(path))
        return 1


if __name__ == "__main__":
    ensure_mpps_host()
    HostUI().mainloop()
