"""Signature hashes: legacy, BIP143 (segwit v0) and BIP341/342 (taproot).

The sighash is the message a signature commits to. Each scheme picks which
parts of the transaction are covered, depending on the hash type:
  ALL (1) every input and output, NONE (2) no outputs, SINGLE (3) the output
  with the same index; ANYONECANPAY (0x80) only this input.
"""

import struct

from keyforge.hashes import hash256, sha256, tagged_hash

from .script import OP_CODESEPARATOR, get_op
from .serialize import encode_varint, ser_string

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

ONE = (1).to_bytes(32, "little")  # what legacy SIGHASH_SINGLE returns out of range


# ---------------- legacy ----------------

def _script_code_without_codeseparators(script: bytes) -> bytes:
    """Core's CTransactionSignatureSerializer::SerializeScriptCode, byte for byte."""
    out = bytearray()
    it_begin = 0
    pc = 0
    while True:
        ok, op, _, new_pc = get_op(script, pc)
        if not ok:
            pc = new_pc
            break
        pc = new_pc
        if op == OP_CODESEPARATOR:
            out += script[it_begin:pc - 1]
            it_begin = pc
    if it_begin != len(script):
        out += script[it_begin:pc]
    return bytes(out)


def legacy_sighash(tx, n_in: int, script_code: bytes, hash_type: int) -> bytes:
    """Original (pre-segwit) signature hash. Returns 32 bytes (internal order)."""
    if n_in >= len(tx.inputs):
        return ONE
    base = hash_type & 0x1F
    anyone = hash_type & SIGHASH_ANYONECANPAY
    if base == SIGHASH_SINGLE and n_in >= len(tx.outputs):
        return ONE
    sc = _script_code_without_codeseparators(script_code)
    parts = [struct.pack("<i", tx.version)]
    ins = [n_in] if anyone else range(len(tx.inputs))
    parts.append(encode_varint(len(ins)))
    for i in ins:
        txin = tx.inputs[i]
        parts.append(txin.outpoint())
        parts.append(ser_string(sc) if i == n_in else b"\x00")
        if i != n_in and base in (SIGHASH_NONE, SIGHASH_SINGLE):
            parts.append(b"\x00\x00\x00\x00")
        else:
            parts.append(struct.pack("<I", txin.sequence))
    if base == SIGHASH_NONE:
        parts.append(b"\x00")
    elif base == SIGHASH_SINGLE:
        parts.append(encode_varint(n_in + 1))
        for i in range(n_in):
            parts.append(struct.pack("<q", -1) + b"\x00")
        parts.append(tx.outputs[n_in].serialize())
    else:
        parts.append(encode_varint(len(tx.outputs)))
        parts.extend(o.serialize() for o in tx.outputs)
    parts.append(struct.pack("<I", tx.locktime))
    parts.append(struct.pack("<I", hash_type & 0xFFFFFFFF))
    return hash256(b"".join(parts))


# ---------------- cached per-transaction hashes ----------------

class PrecomputedData:
    """Hashes shared by all inputs (BIP143 double SHA256, BIP341 single SHA256)."""

    def __init__(self, tx, spent_outputs=None):
        self.tx = tx
        self.spent_outputs = spent_outputs  # list of TxOut or None
        prevouts = b"".join(i.outpoint() for i in tx.inputs)
        sequences = b"".join(struct.pack("<I", i.sequence) for i in tx.inputs)
        outputs = b"".join(o.serialize() for o in tx.outputs)
        self.sha_prevouts = sha256(prevouts)
        self.sha_sequences = sha256(sequences)
        self.sha_outputs = sha256(outputs)
        self.hash_prevouts = sha256(self.sha_prevouts)
        self.hash_sequences = sha256(self.sha_sequences)
        self.hash_outputs = sha256(self.sha_outputs)
        if spent_outputs is not None:
            self.sha_amounts = sha256(b"".join(struct.pack("<q", o.value) for o in spent_outputs))
            self.sha_scriptpubkeys = sha256(b"".join(ser_string(o.script_pubkey) for o in spent_outputs))


# ---------------- BIP143 ----------------

def segwit_v0_sighash(tx, n_in: int, script_code: bytes, amount: int, hash_type: int, pre=None) -> bytes:
    pre = pre or PrecomputedData(tx)
    base = hash_type & 0x1F
    anyone = hash_type & SIGHASH_ANYONECANPAY
    zero = b"\x00" * 32
    hash_prevouts = zero if anyone else pre.hash_prevouts
    hash_sequence = pre.hash_sequences if not anyone and base not in (SIGHASH_SINGLE, SIGHASH_NONE) else zero
    if base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = pre.hash_outputs
    elif base == SIGHASH_SINGLE and n_in < len(tx.outputs):
        hash_outputs = hash256(tx.outputs[n_in].serialize())
    else:
        hash_outputs = zero
    txin = tx.inputs[n_in]
    preimage = b"".join([
        struct.pack("<i", tx.version), hash_prevouts, hash_sequence, txin.outpoint(),
        ser_string(script_code), struct.pack("<q", amount), struct.pack("<I", txin.sequence),
        hash_outputs, struct.pack("<I", tx.locktime), struct.pack("<I", hash_type & 0xFFFFFFFF),
    ])
    return hash256(preimage)


# ---------------- BIP341 / BIP342 ----------------

def taproot_sigmsg(tx, n_in: int, hash_type: int, pre: PrecomputedData,
                   annex: bytes = None, leaf_hash: bytes = None, codesep_pos: int = 0xFFFFFFFF):
    """The BIP341 SigMsg (before the TapSighash tagged hash). None if hash_type is invalid."""
    if not (hash_type <= 0x03 or 0x81 <= hash_type <= 0x83):
        return None
    output_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    anyone = hash_type & SIGHASH_ANYONECANPAY
    ext_flag = 1 if leaf_hash is not None else 0
    parts = [b"\x00", bytes([hash_type]), struct.pack("<i", tx.version), struct.pack("<I", tx.locktime)]
    if not anyone:
        parts += [pre.sha_prevouts, pre.sha_amounts, pre.sha_scriptpubkeys, pre.sha_sequences]
    if output_type == SIGHASH_ALL:
        parts.append(pre.sha_outputs)
    parts.append(bytes([(ext_flag << 1) + (1 if annex is not None else 0)]))
    if anyone:
        txin = tx.inputs[n_in]
        spent = pre.spent_outputs[n_in]
        parts += [txin.outpoint(), struct.pack("<q", spent.value), ser_string(spent.script_pubkey),
                  struct.pack("<I", txin.sequence)]
    else:
        parts.append(struct.pack("<I", n_in))
    if annex is not None:
        parts.append(sha256(ser_string(annex)))
    if output_type == SIGHASH_SINGLE:
        if n_in >= len(tx.outputs):
            return None
        parts.append(sha256(tx.outputs[n_in].serialize()))
    if ext_flag:
        parts += [leaf_hash, b"\x00", struct.pack("<I", codesep_pos)]
    return b"".join(parts)


def taproot_sighash(tx, n_in, hash_type, pre, annex=None, leaf_hash=None, codesep_pos=0xFFFFFFFF):
    msg = taproot_sigmsg(tx, n_in, hash_type, pre, annex, leaf_hash, codesep_pos)
    return None if msg is None else tagged_hash("TapSighash", msg)
