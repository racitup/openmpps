# Project Context: Automotive ECU Firmware Analysis

## Authorization & Scope
- **Purpose:** Authorized static reverse engineering and interoperability research on vehicle ECU firmware owned by the user.
- **Goal:** Document memory layouts, data structures, lookup routines, and engine calibration maps (tables, axes, and scaling factors) to build diagnostic and tuning definitions.
- **Boundaries:** Focus strictly on static data-flow analysis, table structure identification, and documentation.

## Workspace & Ghidra Workflow
- `./firmware/` — Raw binary images (do not read directly with text tools).
- `./exports/` — Decompiled C functions, symbol tables, and cross-references exported from Ghidra.
- `./notes/MAPS.md` — Verified memory addresses, table dimensions, axis descriptors, and conversion formulas.

**Grouping** (settled with the user, backed by binary scans):
- `protocol/marelli.py` — the Marelli 6/8-series CAN boot WIRE PROTOCOL (class
  MarelliBoot: probe/connect/unlock/upload_stub/upload_loaders/read_memory/write_flag).
  F011.read() calls these as explicit steps (and diag.uds.* for 10 62 / 27 62).
- `programming/marelli.py` — the SecurityAccess seed/key CRYPTO (boot_calc_key,
  key_lvl62, ...). `boot_calc_key` and `key_lvl62` VERIFIED against real hardware.
- `programming/powerpc.py` — the MPC5565 (e200 VLE) loader BLOBS (per-ECU-variant;
  F011 set is byte-identical to F021, stub+loader1 shared with F022).
- Two axes: ECU-maker (Marelli → engine+keys) vs carmaker (Fiat → diagnostics/fiat.py
  DID layouts). The signature set (F007/9/10/11/12/18/21/22) is the Fiat-group
  MPC5565 platform; Suzuki/GM 602/603 (O006/7) is a different Marelli platform
  (key_603, UDS 0x36 loader).

## Token & Context Discipline
- **Never read large exports whole:** Always inspect files in `./exports/` using targeted line ranges (`head`, `tail`, `sed`, or `grep`) rather than loading entire dumps into context.
- **Summarize findings externally:** Record confirmed calibration map addresses, data types (e.g., `uint16_t`, `int8_t`), and scaling factors in `./notes/MAPS.md` immediately so conversation history can be cleared safely.
- **Keep responses concise:** Output findings as compact tables or structured bullet points. Omit boilerplate disclaimers and lengthy prose.
- **Batch analysis:** When inspecting table-lookup functions, trace the pointer arithmetic, row/column axis lookups, and interpolation logic in a single pass.

## Additional Context

- `./claude/architecture.md` - project layout
- `**/README.md` - additional module information
