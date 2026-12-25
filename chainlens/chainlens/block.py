"""Blocks: header and block parsing, merkle root, BIP34 height, witness commitment,
and Bitcoin Core's on-disk files (blk*.dat, rev*.dat undo data, xor.dat key).

blk*.dat record:  magic(4) size(4) block
rev*.dat record:  magic(4) size(4) CBlockUndo checksum(32)
Since Core 28 the files may be XORed with the 8-byte key stored in xor.dat.
"""

import struct
from dataclasses import dataclass, field
from typing import List

from keyforge.hashes import hash256
from keyforge.secp256k1 import Point

from .script import iter_ops, decode_num
from .serialize import ByteReader, encode_varint
from .tx import Tx, TxOut

MAINNET_MAGIC = bytes.fromhex("f9beb4d9")
WITNESS_COMMITMENT_HEADER = bytes.fromhex("6a24aa21a9ed")


@dataclass
class BlockHeader:
    version: int
    prev_hash: bytes  # internal order
    merkle_root: bytes  # internal order
    time: int
    bits: int
    nonce: int

    @classmethod
    def parse(cls, b: bytes) -> "BlockHeader":
        if len(b) != 80:
            raise ValueError("header must be 80 bytes")
        v, prev, mr, t, bits, nonce = struct.unpack("<i32s32sIII", b)
        return cls(v, prev, mr, t, bits, nonce)

    def serialize(self) -> bytes:
        return struct.pack("<i32s32sIII", self.version, self.prev_hash, self.merkle_root,
                           self.time, self.bits, self.nonce)

    def hash(self) -> str:
        return hash256(self.serialize())[::-1].hex()

    def target(self) -> int:
        exp, mant = self.bits >> 24, self.bits & 0x007FFFFF
        if self.bits & 0x00800000:
            raise ValueError("negative target")
        return mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))

    def check_pow(self) -> bool:
        return int(self.hash(), 16) <= self.target()


@dataclass
class Block:
    header: BlockHeader
    txs: List[Tx] = field(default_factory=list)

    @classmethod
    def parse(cls, b: bytes) -> "Block":
        r = ByteReader(b)
        header = BlockHeader.parse(r.read(80))
        txs = [Tx.read(r) for _ in range(r.varint())]
        if r.remaining():
            raise ValueError("trailing bytes after block")
        return cls(header, txs)

    def hash(self) -> str:
        return self.header.hash()


def merkle_root(hashes: List[bytes]) -> bytes:
    """Bitcoin merkle root over internal-order hashes (odd levels duplicate the last)."""
    if not hashes:
        raise ValueError("no hashes")
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def bip34_height(coinbase: Tx):
    """Block height pushed first in the coinbase scriptSig (BIP34), or None."""
    try:
        op, data, _ = next(iter_ops(coinbase.inputs[0].script_sig))
    except (StopIteration, ValueError):
        return None
    if 0x51 <= op <= 0x60:
        return op - 0x50
    if op == 0:
        return 0
    try:
        return decode_num(data, False, 8)
    except ValueError:
        return None


def check_block(block: Block) -> dict:
    """Structural checks. Returns a dict of results (does not need the UTXO set)."""
    txids = [bytes.fromhex(t.txid())[::-1] for t in block.txs]
    res = {
        "hash": block.hash(),
        "tx_count": len(block.txs),
        "pow_valid": block.header.check_pow(),
        "merkle_valid": merkle_root(txids) == block.header.merkle_root,
        "first_tx_coinbase": bool(block.txs) and block.txs[0].is_coinbase(),
        "other_coinbase": any(t.is_coinbase() for t in block.txs[1:]),
        "bip34_height": bip34_height(block.txs[0]) if block.txs else None,
        "weight": 4 * (80 + len(encode_varint(len(block.txs)))) + sum(t.weight() for t in block.txs),
    }
    res["witness_commitment"] = witness_commitment_status(block)
    return res


def witness_commitment_status(block: Block) -> str:
    """BIP141: the coinbase must commit to the merkle root of wtxids if any tx has witness."""
    cb = block.txs[0]
    idx = None
    for i, o in enumerate(cb.outputs):  # the last matching output counts
        if len(o.script_pubkey) >= 38 and o.script_pubkey[:6] == WITNESS_COMMITMENT_HEADER:
            idx = i
    has_witness = any(t.has_witness for t in block.txs)
    if idx is None:
        return "missing" if has_witness else "not_needed"
    if len(cb.inputs[0].witness) != 1 or len(cb.inputs[0].witness[0]) != 32:
        return "bad_reserved_value"
    wtxids = [b"\x00" * 32] + [bytes.fromhex(t.wtxid())[::-1] for t in block.txs[1:]]
    commit = hash256(merkle_root(wtxids) + cb.inputs[0].witness[0])
    return "valid" if commit == cb.outputs[idx].script_pubkey[6:38] else "invalid"


# ---------------- on-disk files ----------------

def xor_bytes(data: bytes, key: bytes, offset: int = 0) -> bytes:
    if not key or key == b"\x00" * len(key):
        return data
    k = len(key)
    return bytes(b ^ key[(offset + i) % k] for i, b in enumerate(data))


def iter_blk_file(data: bytes, xor_key: bytes = b"", magic: bytes = MAINNET_MAGIC):
    """Yield (offset, raw_block) from a blk*.dat file's bytes."""
    data = xor_bytes(data, xor_key)
    pos = 0
    while pos + 8 <= len(data):
        if data[pos:pos + 4] == b"\x00\x00\x00\x00":
            break  # preallocated zero padding at the end of the file
        if data[pos:pos + 4] != magic:
            raise ValueError(f"bad magic at offset {pos}")
        size = struct.unpack_from("<I", data, pos + 4)[0]
        yield pos, data[pos + 8:pos + 8 + size]
        pos += 8 + size


# ---------------- undo data (rev*.dat) ----------------

def read_core_varint(r: ByteReader) -> int:
    """Core's VARINT (serialize.h): MSB base-128 where each continuation adds one."""
    n = 0
    while True:
        ch = r.u8()
        n = (n << 7) | (ch & 0x7F)
        if ch & 0x80:
            n += 1
        else:
            return n


def write_core_varint(n: int) -> bytes:
    out = bytearray()
    first = True
    while True:
        out.append((n & 0x7F) | (0x00 if first else 0x80))
        if n <= 0x7F:
            break
        n = (n >> 7) - 1
        first = False
    return bytes(reversed(out))


def compress_amount(n: int) -> int:
    if n == 0:
        return 0
    e = 0
    while n % 10 == 0 and e < 9:
        n //= 10
        e += 1
    if e < 9:
        d = n % 10
        n //= 10
        return 1 + (n * 9 + d - 1) * 10 + e
    return 1 + (n - 1) * 10 + 9


def decompress_amount(x: int) -> int:
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = x % 9 + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    return n * 10 ** e


def decompress_script(r: ByteReader) -> bytes:
    size = read_core_varint(r)
    if size in (0, 1):
        h = r.read(20)
        if size == 0:
            return b"\x76\xa9\x14" + h + b"\x88\xac"
        return b"\xa9\x14" + h + b"\x87"
    if size in (2, 3):
        return b"\x21" + bytes([size]) + r.read(32) + b"\xac"
    if size in (4, 5):
        x = r.read(32)
        pt = Point.parse(bytes([size - 2]) + x)
        return b"\x41" + pt.sec(False) + b"\xac"
    size -= 6
    script = r.read(size)
    return script if size <= 10000 else b"\x6a"


def parse_block_undo(data: bytes):
    """CBlockUndo -> list (per non-coinbase tx) of lists of (TxOut, height, is_coinbase)."""
    r = ByteReader(data)
    txundos = []
    for _ in range(r.varint()):
        coins = []
        for _ in range(r.varint()):
            code = read_core_varint(r)
            height, is_cb = code >> 1, bool(code & 1)
            if height > 0:
                read_core_varint(r)  # legacy version dummy
            value = decompress_amount(read_core_varint(r))
            coins.append((TxOut(value, decompress_script(r)), height, is_cb))
        txundos.append(coins)
    if r.remaining():
        raise ValueError("trailing bytes in undo data")
    return txundos


def iter_rev_file(data: bytes, xor_key: bytes = b"", magic: bytes = MAINNET_MAGIC):
    """Yield (offset, undo_bytes, checksum) from a rev*.dat file's bytes."""
    data = xor_bytes(data, xor_key)
    pos = 0
    while pos + 8 <= len(data):
        if data[pos:pos + 4] == b"\x00\x00\x00\x00":
            break
        if data[pos:pos + 4] != magic:
            raise ValueError(f"bad magic at offset {pos}")
        size = struct.unpack_from("<I", data, pos + 4)[0]
        body = data[pos + 8:pos + 8 + size]
        yield pos, body, data[pos + 8 + size:pos + 8 + size + 32]
        pos += 8 + size + 32


def undo_checksum_ok(undo: bytes, checksum: bytes, prev_block_hash_internal: bytes) -> bool:
    return hash256(prev_block_hash_internal + undo) == checksum


def spent_outputs_from_undo(block: Block, txundos):
    """Map each non-coinbase tx to its spent outputs (undo order = input order)."""
    if len(txundos) != len(block.txs) - 1:
        raise ValueError("undo data does not match the block")
    out = {}
    for tx, coins in zip(block.txs[1:], txundos):
        if len(coins) != len(tx.inputs):
            raise ValueError("undo coin count does not match inputs")
        out[tx.txid()] = [c[0] for c in coins]
    return out
