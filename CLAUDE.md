# Project Context: Automotive ECU Communication Framework

## Authorization & Scope
- **Purpose:** Authorized static reverse engineering and interoperability research on vehicle ECU firmware owned by the user
- **Goal:** Identify, document, and implement communication protocols (CAN, LIN, FlexRay, Ethernet/DoIP) and diagnostic stacks (UDS, KWP2000, XCP/CCP) to build a host-side communication framework
- **Boundaries:** Focus strictly on static protocol reconstruction, message framing, state-machine analysis, and interoperability implementation

## Token & Context Discipline
- **Never read large exports whole:** Always inspect large binary dumps, disassembly listings, or logs using targeted line ranges (`head`, `tail`, `sed`, or `grep`) rather than loading entire files into context
- **Summarize findings externally:** Record confirmed arbitration IDs, service dispatch tables, PDU layouts, timing parameters, and state transitions in python software files, Ghidra annotations, or `./claude/PROTOCOLS.md` immediately so conversation history can be cleared safely
- **Keep responses concise:** Output findings as python software, compact tables, struct definitions, or byte-layout diagrams. Omit boilerplate disclaimers and lengthy prose
- **Batch analysis:** When inspecting communication handlers, trace the hardware peripheral initialization, RX/TX buffer parsing, and service ID (SID) jump tables in a single pass

## Technical Focus Areas
- **Transport & Framing:** Identify controller register setups (baud rates, bit timing, message object mailboxes) and multi-frame segmentation logic (e.g., ISO-TP / ISO 15765-2 flow control and block sizes)
- **Diagnostic Services:** Map Service ID (SID) dispatch tables, sub-function handlers, Data Identifiers (DIDs), and Negative Response Codes (NRCs)
- **Session & Timing State Machines:** Document diagnostic session transitions, tester-present timeout handling, and P2/P2* timing constants
- **Framework Architecture:** Translate documented firmware structures directly into clean, modular protocol definitions, packet serializers/deserializers, and state machines for the host framework

## Additional Context

Much of the framework and protocols have been implemented. Use the following references if necessary to guide where additional software should reside:

- `./claude/architecture.md` - project layout
- `**/README.md` - additional module information
