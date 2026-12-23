"""Byte-level helpers: CompactSize integers and a cursor-based reader."""

import struct


def encode_varint(n: int) -> bytes:
    """Bitcoin CompactSize."""
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_string(b: bytes) -> bytes:
    """Length-prefixed byte string (CompactSize length + bytes)."""
    return encode_varint(len(b)) + b


class ByteReader:
    """Reads a byte string from left to right. Raises ValueError when short."""

    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError(f"unexpected end of data (need {n} bytes at offset {self.pos})")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def varint(self) -> int:
        first = self.u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            v, minimum = struct.unpack("<H", self.read(2))[0], 0xFD
        elif first == 0xFE:
            v, minimum = struct.unpack("<I", self.read(4))[0], 0x10000
        else:
            v, minimum = struct.unpack("<Q", self.read(8))[0], 0x100000000
        if v < minimum:
            raise ValueError("non-canonical CompactSize")
        return v

    def varbytes(self) -> bytes:
        n = self.varint()
        if n > 0x02000000:
            raise ValueError("CompactSize too large")
        return self.read(n)
