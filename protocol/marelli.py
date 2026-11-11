"""
marelli.py - the Marelli 6/8-series CAN boot protocol (proprietary), on the cable API.

The flash-programming boot protocol of the Marelli MJD 6xx/8xx (and IAW MM9) ECUs -
the one MPPS drivers F007/F010/F011/F012/F018/F021/F022 share. Reverse engineered from
F011.dll and verified byte-for-byte against a real read capture (mpps_shim/calls_read.log).

It runs directly on the cable: the caller opens the channel (cable.open_can) in RAW
mode for the 8-byte boot handshake frames and ISO-TP mode for the bulk flash transfer
(ReadMemoryByAddress 23 / WriteMemoryByAddress 3D / erase 31). Framing is fixed here;
the per-ECU data is supplied by the driver - the SecurityAccess seed->key function
(programming.marelli.boot_calc_key), the PPC loader blobs (programming.powerpc) and the
flash ranges.

NB: this is the CAN variant. The same boot protocol is very likely carried over K-Line
on the K-Line Marelli drivers (e.g. F010/F012); only the physical/transport layer under
the cable would differ, so the step logic here should be reusable there.

Raw reply framing: one fixed 8-byte frame `<len> <status> <data...>`. status (byte 1)
== 0x00 is an ack; a 32-bit value sits at bytes 2..6 (loader nonce) or 4..8 (unlock
seed). Each command kind checks the condition it actually uses.
"""
from __future__ import annotations

BLOCK = 0x60              # 23 read / 3D write block size
ERASE_SECTOR = 0x20000    # 31 erase step (128 KB)
CHUNK = 0x400             # loader upload chunk size
BOOT_MAGIC = 0xABBADEAD   # loader-upload obfuscation / exec magic
UNLOCK_REGIONS = (0x01, 0x02, 0x10, 0x40)
STUB_EXEC = bytes.fromhex("0200000040000c7c")      # run the uploaded stub
ECU_TYPE_CMD = bytes.fromhex("0723c3f900040004")   # final: read the ECU-type id
_M = 0xFFFFFFFF


def _be4(x: int) -> bytes:
    return (x & _M).to_bytes(4, "big")


def _be2(x: int) -> bytes:
    return (x & 0xFFFF).to_bytes(2, "big")


def _rotr(v: int, n: int) -> int:
    v &= _M
    return ((v >> n) | (v << (32 - n))) & _M


class BootError(Exception):
    "A Marelli boot step got the wrong (or no) response."


class MarelliBoot:
    """Marelli 6/8-series CAN boot protocol over a cable (see module docstring). The
    caller opens the right channel (cable.open_can - RAW for the handshake, ISO-TP for
    the bulk transfer) before each phase; nothing about the channel is held here."""

    def __init__(self, cable):
        self.cable = cable

    # -- raw 8-byte frame I/O (RAW boot channel) ---------------------------
    def _send(self, frame: bytes) -> None:
        "Send one raw boot frame (cable wraps/acks it); raise if the cable rejects it."
        if not self.cable.write(bytes(frame)):
            raise BootError(f"raw send not acked ({bytes(frame)[:4].hex()})")

    def _recv(self) -> bytes:
        reply = self.cable.read()                       # fixed 8-byte boot frame
        if not reply:
            raise BootError("no raw reply (ECU not answering)")
        return reply

    def _cmd(self, frame: bytes, check: str = "status") -> bytes:
        self._send(frame)
        reply = self._recv()
        if check == "status" and reply[1] != 0x00:
            raise BootError(f"{bytes(frame)[:2].hex()} rejected: {reply.hex()}")
        if check == "len1" and reply[0] != 0x01:
            raise BootError(f"loader init: unexpected {reply.hex()}")
        if check == "lenhi" and reply[0] != frame[0]:
            raise BootError(f"set-address echo mismatch: {reply.hex()}")
        return reply

    # -- handshake ---------------------------------------------------------
    def probe(self) -> None:
        "Raw07 probe: a best-effort wake-up; the ECU does not reply yet (DLL ignores it)."
        self.cable.write(b"\x07\x00\x00\x00\x00\x00\x00\x00")
        self.cable.empty_read_queue()

    def connect(self) -> None:
        self._cmd(b"\x01\x00\x00\x00\x00\x00\x00\x00")       # Raw01 connect
        self._cmd(b"\x17\x00\x10\xc1\x00\x00\x00\x00")       # 17 00 10 C1

    def _unlock_round(self, key_fn) -> None:
        for region in UNLOCK_REGIONS:                        # 01, 02, 10, 40
            seed = int.from_bytes(self._cmd(bytes([0x12, 0x00, region, 0, 0, 0, 0, 0]))[4:8], "big")
            self._cmd(b"\x13\x00" + _be4(key_fn(seed)) + b"\x00\x00")

    def unlock(self, key_fn) -> None:
        "Boot unlock: seed/key for 4 regions, 02/10/17, then the 4 regions again."
        self._unlock_round(key_fn)
        self._cmd(b"\x02\x00\x00\x00\x00\x00\x00\x00")
        self._cmd(b"\x10\x00\x00\x00\x00\x00\x00\x00")
        self._cmd(b"\x17\x00\x10\xc1\x00\x00\x00\x00")
        self._unlock_round(key_fn)

    def set_address(self, addr: int) -> None:
        self._cmd(b"\x02\x00\x00\x00" + _be4(addr))

    def upload_stub(self, stub: bytes) -> None:
        "Upload the PPC stub (03, <=5 bytes/frame), then jump to it."
        for off in range(0, len(stub), 5):
            chunk = stub[off:off + 5]
            self._cmd((bytes([0x03, 0x00, len(chunk)]) + chunk).ljust(8, b"\x00"))
        self._cmd(STUB_EXEC)

    # -- loader upload (0xABBADEAD per-session nonce) ----------------------
    @staticmethod
    def _xor(blob: bytes, nonce: int) -> bytes:
        key = _be4(nonce)
        return bytes(b ^ key[i & 3] for i, b in enumerate(blob))

    def _setaddr_frame(self, nonce: int, sram: int, length: int) -> bytes:
        return _be4(nonce ^ sram) + _be4(nonce ^ length)

    def _exec_frame(self, nonce: int) -> bytes:
        return _be4(_rotr(nonce, 4) ^ BOOT_MAGIC) + bytes([(nonce >> 8) & 0xFF, nonce & 0xFF, 0, 0])

    def _upload_chunks(self, data: bytes, length: int) -> None:
        off = 0
        while off < length:
            if off + CHUNK < length:
                self._send(data[off:off + CHUNK]); off += CHUNK
            else:                                            # last chunk + 01 FF marker
                rem = length - off
                self._send(data[off:off + rem] + b"\x01\xff\x00\x00\x00\x00")
                off += rem + 6
        self._recv()                                         # ECU ack after the loader

    def _upload_one(self, blob: bytes, sram: int, nonce: int) -> int:
        "set-address -> XOR upload -> exec; returns the next session nonce."
        self._cmd(self._setaddr_frame(nonce, sram, len(blob)), "lenhi")
        self._upload_chunks(self._xor(blob, nonce), len(blob))
        # The exec reply is the next nonce (01 FF <nonce>), not a status ack - the DLL
        # just reads cf6..cf9, so don't status-check it (reply[1] is 0xFF here).
        return int.from_bytes(self._cmd(self._exec_frame(nonce), check=None)[2:6], "big")

    def upload_loaders(self, loaders) -> int:
        "Upload each (blob, sram_addr) loader, then read back the ECU-type id."
        nonce = int.from_bytes(self._cmd(b"\x03\x00\x04\x40\x01\x00\x00\x00", "len1")[2:6], "big")
        for blob, sram in loaders:
            nonce = self._upload_one(blob, sram, nonce)
        self._send(self._exec_frame(nonce))                  # exec2 (U ack only, no reply)
        # ECU-type reply is data (g_EcuTypeId at cf6..cf9), not a status ack.
        return int.from_bytes(self._cmd(ECU_TYPE_CMD, check=None)[2:6], "big")

    # -- bulk flash transfer (ISO-TP mode) ---------------------------------
    def read_memory(self, start: int, end: int, block: int = BLOCK, progress=None) -> bytes:
        "ReadMemoryByAddress 23 over [start, end) in `block`-byte reads; returns the data."
        out = bytearray()
        addr = start
        while addr < end:
            n = min(block, end - addr)
            self.cable.write(b"\x23" + _be4(addr) + _be2(n))
            reply = self.cable.read()
            if not reply or reply[0] != 0x63:
                raise BootError(f"read {addr:#x} failed: {reply.hex() if reply else 'no reply'}")
            out += reply[1:]                                 # strip the 0x63 SID
            addr += n
            if progress:
                progress(addr - start, end - start)
        return bytes(out)

    def erase(self, start: int, end: int, sector: int = ERASE_SECTOR) -> None:
        """EraseFlash 31: erase each `sector` (128 KB) in [start, end). One frame per
        sector - `31 <addr4>` (the cable prepends the 0x05 ISO-TP length; the DLL's
        trailing FF FF buffer padding is past that length, so the on-wire frame is the
        same). Positive reply SID is 0x71 (0x31 + 0x40)."""
        addr = start
        while addr < end:
            self.cable.write(b"\x31" + _be4(addr))
            reply = self.cable.read()
            if not reply or reply[0] != 0x71:
                raise BootError(f"erase {addr:#x} failed: "
                                f"{reply.hex() if reply else 'no reply'}")
            addr += sector

    def write_memory(self, start: int, end: int, image: bytes,
                     block: int = BLOCK, progress=None) -> None:
        """WriteMemoryByAddress 3D over [start, end): image[addr] in `block`-byte
        blocks, `3D <addr4><len2><data>` (the cable prepends the 0x67 ISO-TP length =
        block+7, as the DLL builds). Positive reply SID is 0x7D (0x3D + 0x40)."""
        addr = start
        while addr < end:
            n = min(block, end - addr)
            self.cable.write(b"\x3d" + _be4(addr) + _be2(n) + image[addr:addr + n])
            reply = self.cable.read()
            if not reply or reply[0] != 0x7d:
                raise BootError(f"write {addr:#x} failed: "
                                f"{reply.hex() if reply else 'no reply'}")
            addr += n
            if progress:
                progress(addr - start, end - start)

    def end_transfer(self) -> None:
        "End-of-transfer marker (3D 02 00 00 B6 00 02 10 EF), sent after a read or write."
        self.cable.write(b"\x3d\x02\x00\x00\xb6\x00\x02\x10\xef")
        self.cable.read()

    def exit(self) -> None:
        """Raw0111 exit: leave the boot loader and hand the ECU back to its normal
        firmware. A RAW-channel frame (Boot_Raw0111_Exit in F011.dll), fire-and-forget
        like probe() - the ECU resets and does not reply. Skipping this leaves the ECU
        running the uploaded loaders, so the next session's TesterPresent times out."""
        self.cable.write(b"\x01\x11\x00\x00\x00\x00\x00\x00")
        self.cable.empty_read_queue()
