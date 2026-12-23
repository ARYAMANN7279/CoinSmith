"""Transactions: parse, serialize, txid/wtxid, weight, basic consensus checks.

Wire format (BIP144 when witness data is present):
  version(4) [marker 0x00, flag 0x01] vin_count inputs vout_count outputs
  [witness stacks, one per input] locktime(4)
"""

import struct
from dataclasses import dataclass, field
from typing import List

from keyforge.hashes import hash256

from .serialize import ByteReader, encode_varint, ser_string

MAX_MONEY = 21_000_000 * 100_000_000
MAX_BLOCK_WEIGHT = 4_000_000
WITNESS_SCALE = 4


@dataclass
class TxIn:
    prev_txid: bytes  # 32 bytes, internal (little endian) order
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF
    witness: List[bytes] = field(default_factory=list)

    @property
    def prev_txid_hex(self) -> str:
        return self.prev_txid[::-1].hex()

    def outpoint(self) -> bytes:
        return self.prev_txid + struct.pack("<I", self.vout)

    def is_null_prevout(self) -> bool:
        return self.prev_txid == b"\x00" * 32 and self.vout == 0xFFFFFFFF


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + ser_string(self.script_pubkey)


@dataclass
class Tx:
    version: int = 2
    inputs: List[TxIn] = field(default_factory=list)
    outputs: List[TxOut] = field(default_factory=list)
    locktime: int = 0

    # ---------- parsing ----------

    @classmethod
    def parse(cls, data: bytes, strict: bool = True, allow_witness: bool = True) -> "Tx":
        """allow_witness=False reads the legacy format only (as PSBT unsigned txs require),
        so a 0-input transaction is not mistaken for a segwit marker."""
        r = ByteReader(data)
        tx = cls.read(r, allow_witness)
        if strict and r.remaining():
            raise ValueError("trailing bytes after transaction")
        return tx

    @classmethod
    def from_hex(cls, h: str) -> "Tx":
        return cls.parse(bytes.fromhex(h))

    @classmethod
    def read(cls, r: ByteReader, allow_witness: bool = True) -> "Tx":
        version = r.i32()
        n_in = r.varint()
        flags = 0
        if n_in == 0 and allow_witness:
            # Either a segwit marker, or a genuinely empty input list.
            flags = r.u8()
            if flags != 0:
                n_in = r.varint()
        inputs = []
        for _ in range(n_in):
            txid = r.read(32)
            vout = r.u32()
            script = r.varbytes()
            seq = r.u32()
            inputs.append(TxIn(txid, vout, script, seq))
        outputs = []
        if n_in or flags or not allow_witness:
            n_out = r.varint()
            for _ in range(n_out):
                outputs.append(TxOut(r.i64(), r.varbytes()))
        if flags & 1:
            flags ^= 1
            for txin in inputs:
                txin.witness = [r.varbytes() for _ in range(r.varint())]
            if not any(txin.witness for txin in inputs):
                raise ValueError("superfluous witness record")
        if flags:
            raise ValueError("unknown transaction optional data")
        locktime = r.u32()
        return cls(version, inputs, outputs, locktime)

    # ---------- serialization ----------

    @property
    def has_witness(self) -> bool:
        return any(txin.witness for txin in self.inputs)

    def serialize(self, include_witness: bool = True) -> bytes:
        wit = include_witness and self.has_witness
        out = [struct.pack("<i", self.version)]
        if wit:
            out.append(b"\x00\x01")
        out.append(encode_varint(len(self.inputs)))
        for i in self.inputs:
            out.append(i.prev_txid + struct.pack("<I", i.vout) + ser_string(i.script_sig) + struct.pack("<I", i.sequence))
        out.append(encode_varint(len(self.outputs)))
        for o in self.outputs:
            out.append(o.serialize())
        if wit:
            for i in self.inputs:
                out.append(encode_varint(len(i.witness)))
                out.extend(ser_string(item) for item in i.witness)
        out.append(struct.pack("<I", self.locktime))
        return b"".join(out)

    def hex(self) -> str:
        return self.serialize().hex()

    # ---------- identifiers and size ----------

    def txid(self) -> str:
        return hash256(self.serialize(False))[::-1].hex()

    def wtxid(self) -> str:
        return hash256(self.serialize(True))[::-1].hex()

    def base_size(self) -> int:
        return len(self.serialize(False))

    def total_size(self) -> int:
        return len(self.serialize(True))

    def weight(self) -> int:
        return self.base_size() * (WITNESS_SCALE - 1) + self.total_size()

    def vsize(self) -> int:
        return (self.weight() + 3) // 4

    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].is_null_prevout()


def check_transaction(tx: Tx) -> None:
    """Context-free checks (Bitcoin Core CheckTransaction). Raises ValueError."""
    if not tx.inputs:
        raise ValueError("bad-txns-vin-empty")
    if not tx.outputs:
        raise ValueError("bad-txns-vout-empty")
    if tx.base_size() * WITNESS_SCALE > MAX_BLOCK_WEIGHT:
        raise ValueError("bad-txns-oversize")
    total = 0
    for o in tx.outputs:
        if o.value < 0:
            raise ValueError("bad-txns-vout-negative")
        if o.value > MAX_MONEY:
            raise ValueError("bad-txns-vout-toolarge")
        total += o.value
        if total > MAX_MONEY:
            raise ValueError("bad-txns-txouttotal-toolarge")
    seen = set()
    for i in tx.inputs:
        op = i.outpoint()
        if op in seen:
            raise ValueError("bad-txns-inputs-duplicate")
        seen.add(op)
    if tx.is_coinbase():
        if not 2 <= len(tx.inputs[0].script_sig) <= 100:
            raise ValueError("bad-cb-length")
    else:
        for i in tx.inputs:
            if i.is_null_prevout():
                raise ValueError("bad-txns-prevout-null")
