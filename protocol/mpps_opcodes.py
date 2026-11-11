"""
AMT (MPPS) cable in-band command opcodes - the leading byte(s) of each AM_Write
payload.

These are host->cable COMMANDS sent over USB, NOT vehicle-bus frames. The cable's
MCU parses the opcode and performs the bus action; the CAN arbitration id and the
ISO-TP framing are the firmware's job. This table is the single source of truth for
opcode identity - used by diagnostics/mpps_decode.py.

Source of truth: the cable's own application firmware, AmtFlash 1.08.21 (Ap02,
dev_type 0x55), reversed in Ghidra (cable/firmware/). Dispatcher Cmd_Dispatch_20to30
@0x59FE accepts 0x20-0x30 only; anything else, and the unused slots 0x2A/0x2E/0x2F,
replies the generic NAK 0xAA. CAN sub-commands: Cmd30_Can_Dispatch @0x32E2 (0x00-0x1D,
0x1A NAK). K-line sub-commands: @0x5FA3 (0x01-0x07).

Gating (firmware flag bits): almost everything needs the 0x21 handshake (done by
Ap02 AM_GetDevice); K-line 0x25, 0x2D and CAN 0x30 additionally need the 0x26
checksum unlock and the SetMode control code, and are silently dropped (NO reply)
without them. A 0x25 command arriving while a CAN channel is open tears CAN down.

`carries_data` marks opcodes whose payload is vehicle-bus data (so a trace row gets
an arbitration id + a Data column). Command layout = opcode(1 or 2 bytes)
[+ 16-bit BE length if `has_len16`] [+ `extra_header` bytes] [+ payload].

`reply` says what the cable sends back, so the decoder knows how to read it:
    "ack"       one byte: 'U' (0x55) success, 0xAA NAK
    "none"      no reply at all
    "response"  a framed bus response ([len][data], transport-mode dependent)
    "raw"       unframed bytes (K-line echo/ECU bytes, raw CAN dumps)
    "bytes:N"   exactly N bytes
    "ack+:N"    'U' followed by N bytes, or a lone 0xAA
    "status:N"  N bytes, preceded by 0xAA when the CAN controller is not running
    "lenstr"    a length byte n, then n bytes of ASCII
"""
from typing import NamedTuple, Optional


class CableOpcode(NamedTuple):
    name: str
    carries_data: bool      # True = payload is vehicle-bus data (id + Data columns apply)
    has_len16: bool         # True = the 2 bytes after the opcode are a 16-bit BE length
    extra_header: int       # bytes after the length field (or opcode) before the payload
    desc: str
    reply: str = "ack"      # see module docstring


CABLE_OPCODES: dict[bytes, CableOpcode] = {
    # ------------------------------------------------------------------ 0x20-0x2D
    # Single-byte opcodes: byte 0 alone is the command, the rest are arguments.
    b"\x20": CableOpcode("ReadSerialRom", False, False, 0,
        "1-Wire READ ROM (0x33) of the board's serial-number chip (DS2401-style, on "
        "P2.2). Reply 'U' + 8 ROM bytes (family, 48-bit serial, CRC8), or 0xAA if no "
        "chip answers. (amtflash guessed 'disable flash write' - it is not.)",
        "ack+:8"),
    b"\x21\x01": CableOpcode("HandshakeChallenge", False, False, 0,
        "Cable handshake step 1: the cable replies a 4-byte timer-derived challenge.",
        "bytes:4"),
    b"\x21\x02": CableOpcode("HandshakeResponse", False, False, 0,
        "Cable handshake step 2: 21 02 + 4 response bytes. 'U' and sets the "
        "authenticated flag (bit 0x11) on a match, else 0xAA. Done by Ap02 AM_GetDevice."),
    b"\x21": CableOpcode("Handshake", False, False, 0,
        "Handshake with an unknown sub-step: clears the authenticated flag, no reply.",
        "none"),
    b"\x22": CableOpcode("GetVersion", False, False, 0,
        "Firmware version string: reply 0x13 + 'Amt Flash. 1.08.21\\0'.", "lenstr"),
    b"\x23": CableOpcode("SetKw71", False, False, 0,
        "23 d: delay applied before each 25 04 single-byte K-line send (XDATA 0x0D95). "
        "Sent by the Mpps.exe host function SetKw71."),
    b"\x24": CableOpcode("SetDelay", False, False, 0,
        "24 t: TX timer for 30 03 / 30 0E / 30 11 sends (XDATA 0x0D93, default 200). "
        "Sent by the Mpps.exe host function SetDelay (amtflash: set_delay)."),
    b"\x26": CableOpcode("ChecksumUnlock", False, False, 0,
        "Checksum unlock: 26 [len16 BE][data * len][sum8(data)]. Cmd26_ChecksumUnlock "
        "@0x6A53 discards the data and, iff the checksum matches, sets the flag that "
        "gates K-line 0x25, 0x2D and CAN 0x30 (else clears it). Sent by OpenMPPS on "
        "load (26 00 01 00 00) and by each ECU driver's ActivateKey export."),
    b"\x27": CableOpcode("SetPin", False, False, 0,
        "27 pin level: pin 0 drives P1.0 (second K/L line), pin 1 drives P1.2."),
    b"\x28": CableOpcode("VerifyIdBlock", False, False, 0,
        "28 + 8 bytes: compared with an 8-byte block held at XDATA 0x0C5C; 'U' on a "
        "match, else 0xAA (and clears two session flags)."),
    b"\x29": CableOpcode("SetSerialDelay", False, False, 0,
        "29 hi lo: stores a 16-bit value (XDATA 0x0D85), read back by 0x2C. Sent by "
        "the Mpps.exe host function SetSerialDelay."),
    b"\x2a": CableOpcode("Unsupported2A", False, False, 0, "Not implemented: replies 0xAA."),
    b"\x2b": CableOpcode("SetKlineLevel", False, False, 0,
        "2B b: drive the K-line TX pin (P0.4) high (1) or low (0)."),
    b"\x2c": CableOpcode("GetSerialDelay", False, False, 0,
        "Read back the 16-bit value set by 0x29 (Mpps.exe GetSerialDelay).", "bytes:2"),
    b"\x2d": CableOpcode("SetKlineLevelGuarded", False, False, 0,
        "2D b: as 2B (P0.4 = b != 0) but gated like the bus commands."),

    # ------------------------------------------------------------------ 0x25 K-line
    # The firmware appends the KWP checksum (sum8) itself on 25 01 / 25 02 / 25 06.
    b"\x25\x01": CableOpcode("KlineFastInit", True, False, 2,
        "25 01 n t data[n]: KWP2000 fast init on the K-line (P0.4): TX low t ms, high "
        "t ms (t=0x19 = 25 ms), then send the n bytes spaced by t, plus sum8.", "raw"),
    b"\x25\x02": CableOpcode("KlineSend", True, True, 1,
        "25 02 len16 d data: K-line send with inter-byte delay d; the firmware appends "
        "sum8. (Not CAN: a 25 command closes any open CAN channel.)", "raw"),
    b"\x25\x03": CableOpcode("Kline5BaudInit", False, False, 0,
        "25 03 bit_time addr: 5-baud slow init on the K-line - bit-bangs a start bit + "
        "8 address bits at bit_time ms (0xC8 = 200 ms).", "raw"),
    b"\x25\x04": CableOpcode("KlineSendByte", False, False, 0,
        "25 04 b: send one byte on the K-line (after the 0x23 delay). Acked 'U'."),
    b"\x25\x05": CableOpcode("KlineSendRaw", True, True, 1,
        "25 05 len16 d data: K-line send with inter-byte delay d, NO checksum added. "
        "Acked 'U'."),
    b"\x25\x06": CableOpcode("LlineFastInit", True, False, 2,
        "25 06 n t data[n]: as 25 01 but on the second line (P1.0, L-line/K2).", "raw"),
    b"\x25\x07": CableOpcode("Lline5BaudInit", False, False, 0,
        "25 07 bit_time addr: as 25 03 but on the second line (P1.0).", "raw"),

    # ------------------------------------------------------------------ 0x30 CAN
    b"\x30\x00": CableOpcode("CanInit", False, False, 0,
        "Initialise the SJA1000 + acceptance filters, transceiver on (P1.4)."),
    b"\x30\x01": CableOpcode("StopCan", False, False, 0,
        "Stop the CAN channel: transceiver off, transport state cleared. Sent first in "
        "the teardown (before 30 0A) by every F011 op."),
    b"\x30\x02": CableOpcode("CanSendFrame", False, False, 0,
        "30 02 fmt id(2 or 4) dlc data: send one raw frame with the id given inline "
        "(fmt 0 = 11-bit, else 29-bit)."),
    b"\x30\x03": CableOpcode("CanSendFramePresetId", False, False, 0,
        "30 03 dlc data: send one raw frame to the id set by 30 0C, format from 30 0F; "
        "timed by 0x24.", "raw"),
    b"\x30\x04": CableOpcode("CanSetAcceptance", False, False, 0,
        "30 04 sel b0 b1 b2 b3: set the acceptance code (sel 1) or mask (sel 0), "
        "re-enter normal mode."),
    b"\x30\x05": CableOpcode("CanGetStatus", False, False, 0,
        "Controller status bytes (XDATA 0x0D9B, 0x0D9A).", "status:2"),
    b"\x30\x06": CableOpcode("CanGetCounters", False, False, 0,
        "Two counters (XDATA 0x0DA4, 0x0D9F).", "status:2"),
    b"\x30\x07": CableOpcode("CanActivateListenOnly", False, False, 0,
        "Start the controller in listen-only mode (SJA1000 MOD = 2)."),
    b"\x30\x08": CableOpcode("CanReadFrames", False, False, 0,
        "Forward received frames to the host (0xAA if the controller is not "
        "running).", "raw"),
    b"\x30\x09": CableOpcode("CanActivate", False, False, 0,
        "Activate CAN (SJA1000 normal mode, MOD = 0) - the 2-byte command AM_OpenCan "
        "sends after the 30 10 config. Emitted inside AM_OpenCan."),
    b"\x30\x0a": CableOpcode("Finish", False, False, 0,
        "Tear the channel down: transceiver off, SJA1000 reset pulse (P0.3), UART1 "
        "restored for K-line."),
    b"\x30\x0b": CableOpcode("CanSetIdA", False, False, 0,
        "30 0B + 4 bytes: 32-bit id stored at XDATA 0x0D88."),
    b"\x30\x0c": CableOpcode("CanSetTxId", False, False, 0,
        "30 0C + 4 bytes: 32-bit TX id used by 30 03 (XDATA 0x0D8C)."),
    b"\x30\x0d": CableOpcode("CanSetRawRxHeader", False, False, 0,
        "30 0D b: in transport mode 0, prefix forwarded RX frames with frame info + id."),
    b"\x30\x0e": CableOpcode("CanSendFrameTimed", False, False, 0,
        "30 0E fmt id ... dlc data: one raw frame with inline id, timed by 0x24.", "raw"),
    b"\x30\x0f": CableOpcode("CanSetFrameFormat", False, False, 0,
        "30 0F b: frame format for 30 03 (0 = 11-bit, else 29-bit)."),
    b"\x30\x10": CableOpcode("OpenCanConfig", False, False, 0,
        "Open/configure CAN channel (0x18-byte SJA1000 config, transport mode in byte "
        "23). Emitted inside AM_OpenCan, not via AM_Write."),
    b"\x30\x11": CableOpcode("SendCan", True, True, 0,
        "30 11 len16 [len][uds]: send using the channel's transport mode (see "
        "TRANSPORT_MODES); the firmware does the framing. The [len] byte doubles as "
        "the ISO-TP SF PCI / FF low length.", "response"),
    b"\x30\x12": CableOpcode("CanSetCfSeparation", False, False, 0,
        "30 12 b: pause between consecutive frames (XDATA 0x0D94, read only by the CF "
        "pacing routine @0x7201). Previously mislabeled 'SetMode'."),
    b"\x30\x13": CableOpcode("CanSetTp20ChannelTestReply", False, False, 0,
        "30 13 + 6 bytes -> XDATA 0x0C40: the VW TP 2.0 frame mode 1 sends in reply to "
        "a channel test (A3). A012 loads an A1 parameters response: A1 0F CA FF 0A FF."),
    b"\x30\x14": CableOpcode("CanSetExtAddress", False, False, 0,
        "30 14 b: ISO-TP extended-addressing byte for transport mode 4 (XDATA 0x0DB5)."),
    b"\x30\x15": CableOpcode("CanSetTp20ParamRequest", False, False, 0,
        "30 15 + 6 bytes -> XDATA 0x0C46: the VW TP 2.0 connection-parameters request "
        "mode 1 sends after a channel-setup response (D0). A012 loads A0 0F CA FF 0A FF."),
    b"\x30\x16": CableOpcode("CanSetFcTemplate", False, False, 0,
        "30 16 + 8 bytes: the flow-control frame the cable sends after receiving a "
        "first frame (modes 2/3/7/8/9; 3 or 8 bytes of it are sent)."),
    b"\x30\x17": CableOpcode("CanSetFcTemplateExt", False, False, 0,
        "30 17 + 8 bytes: flow-control template for mode 4 (byte 0 = ext address)."),
    b"\x30\x18": CableOpcode("CanSetTransportMode", False, False, 0,
        "30 18 m: set the transport mode (also set by byte 23 of the 30 10 config)."),
    b"\x30\x19": CableOpcode("CanStopKeepUart", False, False, 0,
        "Teardown like 30 0A but without restoring UART1."),
    b"\x30\x1b": CableOpcode("CanSetLastFramePad", False, False, 0,
        "30 1B b: non-zero = mode 9 sends its last consecutive frame unpadded "
        "(XDATA 0x0D7F). No reply.", "none"),
    b"\x30\x1c": CableOpcode("CanSendBytes", False, False, 0,
        "30 1C n data[n]: send n bytes as one raw frame. No reply. A012 uses it for the "
        "VW TP 2.0 channel setup (01 C0 00 10 00 03 01 to 0x200); in mode 1 the 'U' "
        "that follows comes from the firmware once the D0/A0/A1 exchange completes.",
        "none"),
    b"\x30\x1d": CableOpcode("CanSendStoredFrame", False, False, 0,
        "Send a stored frame and clear the transport state."),

    # Fallbacks for sub-commands the firmware does not implement.
    b"\x30": CableOpcode("CanUnknownSub", False, False, 0,
        "Unimplemented CAN sub-command (0x1A or >= 0x1E): replies 0xAA."),
    b"\x25": CableOpcode("KlineUnknownSub", False, False, 0,
        "Unimplemented K-line sub-command (0x00 or >= 0x08): no reply.", "none"),
}

# Transport modes (XDATA 0x0DA7; set by 30 10 byte 23 or 30 18). From the firmware's
# per-mode TX routines (table @0x69E0) and RX handlers (table @0x44A2). The CAN-id
# width is NOT part of the mode - it comes from the 30 10 config (idMode). In every
# ISO-TP mode the cable waits for one flow-control frame after its first frame and
# then ignores the ECU's BS/STmin, pacing consecutive frames with 30 12 instead.
TRANSPORT_MODES: dict[int, str] = {
    0: "none - received frames forwarded raw (header per 30 0D)",
    1: "VW TP 2.0 (not ISO-TP): op/sequence nibble, 16-bit message length, ACK per "
       "block; setup response (D0), A0/A1/A3/A8 channel control in firmware",
    2: "ISO-TP normal addressing, padded to 8; RX length 8-bit (top nibble dropped)",
    3: "ISO-TP normal addressing, UNpadded (exact DLC, 3-byte FC); RX length 8-bit",
    4: "ISO-TP extended addressing (byte from 30 14), padded; FF length 8-bit",
    5: "proprietary multi-frame (0x40|count, countdown, 0xA1), no flow control",
    6: "raw CAN: host data split into frames of up to 8 bytes",
    7: "ISO-TP normal addressing, padded; FF length 8-bit both ways",
    8: "as 7, plus a flow-control frame every 16 consecutive frames received",
    9: "ISO-TP normal addressing, padded; full 12-bit length, 16-bit length to host",
}

# RX side: a lone 0x55 byte is the cable's 'U' ack for control / raw commands - an
# internal status, not vehicle-bus data.
ACK_U = 0x55

# A lone 0xAA is the firmware's generic NAK: unknown command, or a rejected one
# (e.g. a 0x26 frame whose checksum does not match).
NAK_AA = 0xAA

# The two in-band CAN channel-teardown opcodes, in send order - what the ECU driver
# (F011) emits at end-of-op, and what the cable's own close_can sends. Each acked 'U'.
# This is the correct complement to AM_OpenCan's open (30 10 config + 30 09 activate);
# NOT AM_Reset/0x8000, which erases the application header. K-line has no teardown
# opcode (F010 sends none), so there is no K-line equivalent here.
STOP_CAN = b"\x30\x01"   # stop CAN transport
FINISH   = b"\x30\x0a"   # close / finish the channel

# Checksum unlock: 0x26 [len16 BE][data * len][sum8(data)]. The minimal valid frame
# (1 data byte 0x00, checksum 0x00) - also what the open-source amtflash driver
# sends. Genuine MPPS sends larger generated frames to the same effect.
CHECKSUM_UNLOCK = b"\x26\x00\x01\x00\x00"


def match(data: bytes) -> Optional[tuple[bytes, CableOpcode]]:
    """Return (opcode_key, CableOpcode) for a command payload, or None.
    Two-byte opcodes are tried first, then single-byte ones (e.g. 0x26)."""
    data = bytes(data)
    for key in (data[:2], data[:1]):
        if key and key in CABLE_OPCODES:
            return key, CABLE_OPCODES[key]
    return None


def lookup(data: bytes) -> Optional[CableOpcode]:
    """Return the CableOpcode for a command payload, or None if unrecognised."""
    m = match(data)
    return m[1] if m else None
