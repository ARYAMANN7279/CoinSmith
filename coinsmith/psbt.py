"""Partially Signed Bitcoin Transactions, version 0 (BIP174) with taproot key-path
fields (BIP371).

Layout: magic "psbt\\xff", a global map, one map per input, one map per output.
Each map is a list of key-value pairs ending in a 0x00 byte; the first byte of
a key is its type. Roles implemented: creator, updater, signer, combiner,
finalizer, extractor, plus the BIP174 signer safety checks.
"""

import base64
import struct
from typing import Dict, List

from keyforge import ecdsa, schnorr
from keyforge.hashes import hash160, sha256
from keyforge.secp256k1 import Point, g_mul

from chainlens.interpreter import witness_program, is_p2sh
from chainlens.script import iter_ops, push_data
from chainlens.serialize import ByteReader, encode_varint, ser_string
from chainlens.sighash import (PrecomputedData, SIGHASH_ALL, SIGHASH_DEFAULT, legacy_sighash,
                               segwit_v0_sighash, taproot_sighash)
from chainlens.taproot import tweak_seckey
from chainlens.tx import Tx, TxOut

MAGIC = b"psbt\xff"

# global
PSBT_GLOBAL_UNSIGNED_TX = 0x00
PSBT_GLOBAL_XPUB = 0x01
PSBT_GLOBAL_VERSION = 0xFB
# input
PSBT_IN_NON_WITNESS_UTXO = 0x00
PSBT_IN_WITNESS_UTXO = 0x01
PSBT_IN_PARTIAL_SIG = 0x02
PSBT_IN_SIGHASH_TYPE = 0x03
PSBT_IN_REDEEM_SCRIPT = 0x04
PSBT_IN_WITNESS_SCRIPT = 0x05
PSBT_IN_BIP32_DERIVATION = 0x06
PSBT_IN_FINAL_SCRIPTSIG = 0x07
PSBT_IN_FINAL_SCRIPTWITNESS = 0x08
PSBT_IN_TAP_KEY_SIG = 0x13
PSBT_IN_TAP_BIP32_DERIVATION = 0x16
PSBT_IN_TAP_INTERNAL_KEY = 0x17
PSBT_IN_TAP_MERKLE_ROOT = 0x18
# output
PSBT_OUT_REDEEM_SCRIPT = 0x00
PSBT_OUT_WITNESS_SCRIPT = 0x01
PSBT_OUT_BIP32_DERIVATION = 0x02
PSBT_OUT_TAP_INTERNAL_KEY = 0x05

# Key types whose key must be exactly one byte (no key data).
_IN_SINGLE = {0x00, 0x01, 0x03, 0x04, 0x05, 0x07, 0x08, 0x13, 0x17, 0x18}
_OUT_SINGLE = {0x00, 0x01, 0x05}
_IN_PUBKEY = {0x02, 0x06}
_OUT_PUBKEY = {0x02}
_FINALIZER_CLEARS = {0x02, 0x03, 0x04, 0x05, 0x06, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18}


class PSBTError(ValueError):
    pass


def _read_map(r: ByteReader) -> Dict[bytes, bytes]:
    m = {}
    while True:
        klen = r.varint()
        if klen == 0:
            return m
        key = r.read(klen)
        val = r.varbytes()
        if key in m:
            raise PSBTError("duplicate key in map")
        m[key] = val


_KNOWN = {
    "global": set(range(0x00, 0x07)) | {0xFB},
    "input": set(range(0x00, 0x09)) | set(range(0x0A, 0x1C)),
    "output": set(range(0x00, 0x08)),
}


def _sort_key(kind: str, key: bytes):
    """Bitcoin Core's field order: known types by type number, partial signatures by
    the hash160 of their public key (Core keys that map by CKeyID), then unknown keys."""
    if key[0] not in _KNOWN[kind]:
        return (1, key)
    if kind == "input" and key[0] == PSBT_IN_PARTIAL_SIG:
        return (0, bytes([key[0]]) + hash160(key[1:]))
    return (0, key)


def _write_map(m: Dict[bytes, bytes], kind: str = "input") -> bytes:
    items = sorted(m.items(), key=lambda kv: _sort_key(kind, kv[0]))
    return b"".join(ser_string(k) + ser_string(v) for k, v in items) + b"\x00"


def _check_pubkey_key(key: bytes):
    pub = key[1:]
    if len(pub) not in (33, 65):
        raise PSBTError("bad public key length in key")
    try:
        Point.parse(pub)
    except ValueError:
        raise PSBTError("invalid public key in key") from None


def _decode_path(val: bytes):
    if len(val) < 4 or len(val) % 4:
        raise PSBTError("bad BIP32 derivation value")
    return val[:4], list(struct.unpack(f"<{(len(val) - 4) // 4}I", val[4:]))


def _encode_path(fp: bytes, path) -> bytes:
    return fp + b"".join(struct.pack("<I", p) for p in path)


class PSBT:
    def __init__(self, tx: Tx, glob=None, inputs=None, outputs=None):
        self.tx = tx
        self.glob = glob if glob is not None else {}
        self.inputs: List[Dict[bytes, bytes]] = inputs if inputs is not None else [{} for _ in tx.inputs]
        self.outputs: List[Dict[bytes, bytes]] = outputs if outputs is not None else [{} for _ in tx.outputs]

    # ---------------- creator ----------------

    @classmethod
    def from_unsigned_tx(cls, tx: Tx) -> "PSBT":
        if any(i.script_sig or i.witness for i in tx.inputs):
            raise PSBTError("unsigned tx must have empty scriptSigs and witnesses")
        return cls(tx)

    # ---------------- (de)serialization ----------------

    @classmethod
    def parse(cls, data: bytes) -> "PSBT":
        if not data.startswith(MAGIC):
            raise PSBTError("missing PSBT magic")
        r = ByteReader(data, len(MAGIC))
        try:
            glob = _read_map(r)
            raw_tx = glob.get(bytes([PSBT_GLOBAL_UNSIGNED_TX]))
            for k in glob:
                if k[0] == PSBT_GLOBAL_UNSIGNED_TX and len(k) != 1:
                    raise PSBTError("global unsigned tx key must be one byte")
                if k[0] == PSBT_GLOBAL_XPUB and len(k) != 79:
                    raise PSBTError("global xpub key must hold a 78-byte extended key")
            if raw_tx is None:
                raise PSBTError("missing unsigned transaction")
            tx = Tx.parse(raw_tx, allow_witness=False)
            if any(i.script_sig or i.witness for i in tx.inputs):
                raise PSBTError("unsigned tx must have empty scriptSigs and witnesses")
            inputs = [_read_map(r) for _ in tx.inputs]
            outputs = [_read_map(r) for _ in tx.outputs]
        except PSBTError:
            raise
        except ValueError as e:
            raise PSBTError(f"malformed PSBT: {e}") from None
        if r.remaining():
            raise PSBTError("trailing data after PSBT")
        p = cls(tx, glob, inputs, outputs)
        p._validate()
        return p

    def _validate(self):
        for i, m in enumerate(self.inputs):
            for k, v in m.items():
                t = k[0]
                if t in _IN_SINGLE and len(k) != 1:
                    raise PSBTError(f"input {i}: key type {t:#x} takes no key data")
                if t in _IN_PUBKEY:
                    _check_pubkey_key(k)
                if t == PSBT_IN_NON_WITNESS_UTXO:
                    Tx.parse(v)
                elif t == PSBT_IN_WITNESS_UTXO:
                    rr = ByteReader(v)
                    TxOut(rr.i64(), rr.varbytes())
                    if rr.remaining():
                        raise PSBTError("bad witness utxo")
                elif t == PSBT_IN_SIGHASH_TYPE and len(v) != 4:
                    raise PSBTError("sighash type must be 4 bytes")
                elif t == PSBT_IN_BIP32_DERIVATION:
                    _decode_path(v)
            utxo = m.get(bytes([PSBT_IN_NON_WITNESS_UTXO]))
            if utxo is not None and Tx.parse(utxo).txid() != self.tx.inputs[i].prev_txid_hex:
                raise PSBTError(f"input {i}: non-witness utxo does not match the prevout txid")
        for i, m in enumerate(self.outputs):
            for k, v in m.items():
                t = k[0]
                if t in _OUT_SINGLE and len(k) != 1:
                    raise PSBTError(f"output {i}: key type {t:#x} takes no key data")
                if t in _OUT_PUBKEY:
                    _check_pubkey_key(k)
                    _decode_path(v)

    def serialize(self) -> bytes:
        glob = dict(self.glob)
        glob[bytes([PSBT_GLOBAL_UNSIGNED_TX])] = self.tx.serialize(include_witness=False)
        return MAGIC + _write_map(glob, "global") + b"".join(_write_map(m, "input") for m in self.inputs) + \
            b"".join(_write_map(m, "output") for m in self.outputs)

    @classmethod
    def from_base64(cls, s: str) -> "PSBT":
        try:
            raw = base64.b64decode(s, validate=True)
        except ValueError:
            raise PSBTError("invalid base64") from None
        return cls.parse(raw)

    def to_base64(self) -> str:
        return base64.b64encode(self.serialize()).decode()

    # ---------------- accessors ----------------

    def spent_output(self, i: int) -> TxOut:
        m = self.inputs[i]
        w = m.get(bytes([PSBT_IN_WITNESS_UTXO]))
        if w is not None:
            rr = ByteReader(w)
            return TxOut(rr.i64(), rr.varbytes())
        n = m.get(bytes([PSBT_IN_NON_WITNESS_UTXO]))
        if n is not None:
            return Tx.parse(n).outputs[self.tx.inputs[i].vout]
        raise PSBTError(f"input {i} has no UTXO information")

    def fee(self) -> int:
        return sum(self.spent_output(i).value for i in range(len(self.inputs))) - sum(o.value for o in self.tx.outputs)

    # ---------------- updater ----------------

    def set_witness_utxo(self, i: int, out: TxOut):
        self.inputs[i][bytes([PSBT_IN_WITNESS_UTXO])] = out.serialize()

    def set_non_witness_utxo(self, i: int, prev_tx: Tx):
        if prev_tx.txid() != self.tx.inputs[i].prev_txid_hex:
            raise PSBTError("previous transaction does not match the input")
        self.inputs[i][bytes([PSBT_IN_NON_WITNESS_UTXO])] = prev_tx.serialize()

    def set_redeem_script(self, i: int, script: bytes):
        self.inputs[i][bytes([PSBT_IN_REDEEM_SCRIPT])] = script

    def set_witness_script(self, i: int, script: bytes):
        self.inputs[i][bytes([PSBT_IN_WITNESS_SCRIPT])] = script

    def set_sighash(self, i: int, hash_type: int):
        self.inputs[i][bytes([PSBT_IN_SIGHASH_TYPE])] = struct.pack("<I", hash_type)

    def add_input_derivation(self, i: int, pubkey: bytes, fp: bytes, path):
        self.inputs[i][bytes([PSBT_IN_BIP32_DERIVATION]) + pubkey] = _encode_path(fp, path)

    def add_output_derivation(self, i: int, pubkey: bytes, fp: bytes, path):
        self.outputs[i][bytes([PSBT_OUT_BIP32_DERIVATION]) + pubkey] = _encode_path(fp, path)

    def set_tap_internal_key(self, i: int, xonly: bytes, merkle_root: bytes = b""):
        self.inputs[i][bytes([PSBT_IN_TAP_INTERNAL_KEY])] = xonly
        if merkle_root:
            self.inputs[i][bytes([PSBT_IN_TAP_MERKLE_ROOT])] = merkle_root

    def update(self, prev_txs=(), redeem_scripts=(), witness_scripts=(), key_paths=None, fingerprint=None):
        """BIP174 updater: attach UTXOs, scripts and BIP32 paths wherever they fit.

        prev_txs: full previous transactions. Segwit spends get a witness UTXO,
        others the full previous transaction. key_paths: {pubkey: path list}.
        """
        by_txid = {t.txid(): t for t in prev_txs}
        rs_by_hash = {hash160(s): s for s in redeem_scripts}
        ws_by_hash = {sha256(s): s for s in witness_scripts}
        for i, txin in enumerate(self.tx.inputs):
            prev = by_txid.get(txin.prev_txid_hex)
            if prev is None:
                continue
            spk = prev.outputs[txin.vout].script_pubkey
            redeem = rs_by_hash.get(spk[2:22]) if is_p2sh(spk) else None
            program = witness_program(redeem if redeem else spk)
            if redeem:
                self.set_redeem_script(i, redeem)
            if program and program[0] == 0 and len(program[1]) == 32 and program[1] in ws_by_hash:
                self.set_witness_script(i, ws_by_hash[program[1]])
            if program:
                self.set_witness_utxo(i, prev.outputs[txin.vout])
            else:
                self.set_non_witness_utxo(i, prev)
        if key_paths and fingerprint:
            for i, m in enumerate(self.inputs):
                scripts = [m.get(bytes([PSBT_IN_REDEEM_SCRIPT]), b""), m.get(bytes([PSBT_IN_WITNESS_SCRIPT]), b"")]
                for pub, path in key_paths.items():
                    if any(pub in s for s in scripts):
                        self.add_input_derivation(i, pub, fingerprint, path)
            for i, out in enumerate(self.tx.outputs):
                for pub, path in key_paths.items():
                    if out.script_pubkey[2:22] == hash160(pub) and out.script_pubkey[:2] == b"\x00\x14":
                        self.add_output_derivation(i, pub, fingerprint, path)

    # ---------------- signer ----------------

    def _input_scripts(self, i: int):
        """Return (kind, script_code) after the BIP174 signer consistency checks."""
        m = self.inputs[i]
        utxo = self.spent_output(i)
        spk = utxo.script_pubkey
        has_witness_utxo = bytes([PSBT_IN_WITNESS_UTXO]) in m
        redeem = m.get(bytes([PSBT_IN_REDEEM_SCRIPT]))
        wscript = m.get(bytes([PSBT_IN_WITNESS_SCRIPT]))
        if is_p2sh(spk):
            if redeem is None:
                raise PSBTError(f"input {i}: P2SH input without a redeem script")
            if hash160(redeem) != spk[2:22]:
                raise PSBTError(f"input {i}: redeem script does not match the scriptPubKey")
            inner = redeem
        else:
            inner = spk
        wp = witness_program(inner)
        if wp is None:
            if has_witness_utxo and bytes([PSBT_IN_NON_WITNESS_UTXO]) not in m:
                raise PSBTError(f"input {i}: witness UTXO given for a non-witness input")
            return "legacy", inner
        ver, prog = wp
        if ver == 0 and len(prog) == 20:
            return "p2wpkh", b"\x76\xa9\x14" + prog + b"\x88\xac"
        if ver == 0 and len(prog) == 32:
            if wscript is None:
                raise PSBTError(f"input {i}: P2WSH input without a witness script")
            if sha256(wscript) != prog:
                raise PSBTError(f"input {i}: witness script does not match")
            return "p2wsh", wscript
        if ver == 1 and len(prog) == 32:
            return "p2tr", None
        raise PSBTError(f"input {i}: unsupported witness program")

    def sign(self, keys: Dict[bytes, int]) -> int:
        """Sign every input we can with the given {pubkey: seckey}. Returns signatures added."""
        added = 0
        spent = None
        for i in range(len(self.inputs)):
            m = self.inputs[i]
            if bytes([PSBT_IN_FINAL_SCRIPTSIG]) in m or bytes([PSBT_IN_FINAL_SCRIPTWITNESS]) in m:
                continue
            kind, script_code = self._input_scripts(i)
            ht_raw = m.get(bytes([PSBT_IN_SIGHASH_TYPE]))
            if kind == "p2tr":
                ht = struct.unpack("<I", ht_raw)[0] if ht_raw else SIGHASH_DEFAULT
                added += self._sign_taproot(i, keys, ht)
                continue
            ht = struct.unpack("<I", ht_raw)[0] if ht_raw else SIGHASH_ALL
            for pub, sk in keys.items():
                if pub not in script_code and hash160(pub) not in script_code:
                    continue
                if kind == "legacy":
                    msg = legacy_sighash(self.tx, i, script_code, ht)
                else:
                    msg = segwit_v0_sighash(self.tx, i, script_code, self.spent_output(i).value, ht)
                r, s = ecdsa.sign(sk, msg)
                m[bytes([PSBT_IN_PARTIAL_SIG]) + pub] = ecdsa.der_encode(r, s) + bytes([ht & 0xFF])
                added += 1
        return added

    def _sign_taproot(self, i, keys, ht) -> int:
        m = self.inputs[i]
        internal = m.get(bytes([PSBT_IN_TAP_INTERNAL_KEY]))
        root = m.get(bytes([PSBT_IN_TAP_MERKLE_ROOT]), b"")
        if internal is None:
            return 0
        for pub, sk in keys.items():
            if g_mul(sk).xonly() != internal:
                continue
            spent = [self.spent_output(j) for j in range(len(self.inputs))]
            msg = taproot_sighash(self.tx, i, ht, PrecomputedData(self.tx, spent))
            if msg is None:
                raise PSBTError("invalid taproot sighash type")
            sig = schnorr.sign(tweak_seckey(sk, root).to_bytes(32, "big"), msg, sha256(msg + bytes([i])))
            m[bytes([PSBT_IN_TAP_KEY_SIG])] = sig + (bytes([ht]) if ht else b"")
            return 1
        return 0

    # ---------------- combiner ----------------

    @staticmethod
    def combine(psbts: List["PSBT"]) -> "PSBT":
        base = psbts[0]
        txid = base.tx.txid()
        out = PSBT(base.tx, dict(base.glob), [dict(m) for m in base.inputs], [dict(m) for m in base.outputs])
        for p in psbts[1:]:
            if p.tx.txid() != txid:
                raise PSBTError("cannot combine PSBTs for different transactions")
            out.glob.update(p.glob)
            for a, b in zip(out.inputs, p.inputs):
                a.update(b)
            for a, b in zip(out.outputs, p.outputs):
                a.update(b)
        return out

    # ---------------- finalizer ----------------

    def _partial_sigs(self, i):
        m = self.inputs[i]
        return {k[1:]: v for k, v in m.items() if k[0] == PSBT_IN_PARTIAL_SIG}

    @staticmethod
    def _multisig_sigs(script: bytes, sigs: Dict[bytes, bytes]):
        """For a k-of-n CHECKMULTISIG script, the first k signatures in key order, or None."""
        ops = list(iter_ops(script))
        if len(ops) < 4 or ops[-1][0] != 0xAE:
            return None
        k = ops[0][0] - 0x50
        keys = [d for _, d, _ in ops[1:-2]]
        chosen = [sigs[p] for p in keys if p in sigs][:k]
        return chosen if len(chosen) == k else None

    def _single_key_sig(self, script: bytes, sigs):
        """P2PK or P2PKH style script: return (sig, pubkey) or None."""
        for pub, sig in sigs.items():
            if script == push_data(pub) + b"\xac":
                return sig, None
            if hash160(pub) in script and script.endswith(b"\x88\xac"):
                return sig, pub
        return None

    def finalize_input(self, i: int) -> bool:
        m = self.inputs[i]
        if bytes([PSBT_IN_FINAL_SCRIPTSIG]) in m or bytes([PSBT_IN_FINAL_SCRIPTWITNESS]) in m:
            return True
        kind, script_code = self._input_scripts(i)
        redeem = m.get(bytes([PSBT_IN_REDEEM_SCRIPT]))
        sigs = self._partial_sigs(i)
        script_sig, witness = b"", None
        if kind == "p2tr":
            sig = m.get(bytes([PSBT_IN_TAP_KEY_SIG]))
            if sig is None:
                return False
            witness = [sig]
        elif kind == "p2wpkh":
            if not sigs:
                return False
            pub, sig = next(iter(sigs.items()))
            witness = [sig, pub]
        elif kind == "p2wsh":
            ms = self._multisig_sigs(script_code, sigs)
            if ms is not None:
                witness = [b""] + ms + [script_code]
            else:
                one = self._single_key_sig(script_code, sigs)
                if one is None:
                    return False
                witness = [one[0]] + ([one[1]] if one[1] else []) + [script_code]
        else:  # legacy: P2PKH, P2PK, bare or P2SH multisig
            ms = self._multisig_sigs(script_code, sigs)
            if ms is not None:
                script_sig = b"\x00" + b"".join(push_data(s) for s in ms)
            else:
                one = self._single_key_sig(script_code, sigs)
                if one is None:
                    return False
                script_sig = push_data(one[0]) + (push_data(one[1]) if one[1] else b"")
        if redeem is not None:
            script_sig += push_data(redeem)
        # BIP174: clear everything except the UTXO fields and unknown fields.
        for k in list(m):
            if k[0] in _FINALIZER_CLEARS:
                del m[k]
        if script_sig:
            m[bytes([PSBT_IN_FINAL_SCRIPTSIG])] = script_sig
        if witness is not None:
            m[bytes([PSBT_IN_FINAL_SCRIPTWITNESS])] = encode_varint(len(witness)) + b"".join(ser_string(w) for w in witness)
        return True

    def finalize(self) -> bool:
        return all([self.finalize_input(i) for i in range(len(self.inputs))])

    # ---------------- extractor ----------------

    def extract(self) -> Tx:
        tx = Tx.parse(self.tx.serialize(include_witness=False))
        for i, m in enumerate(self.inputs):
            ss = m.get(bytes([PSBT_IN_FINAL_SCRIPTSIG]))
            ws = m.get(bytes([PSBT_IN_FINAL_SCRIPTWITNESS]))
            if ss is None and ws is None:
                raise PSBTError(f"input {i} is not finalized")
            tx.inputs[i].script_sig = ss or b""
            if ws is not None:
                rr = ByteReader(ws)
                tx.inputs[i].witness = [rr.varbytes() for _ in range(rr.varint())]
        return tx

    # ---------------- inspection ----------------

    def summary(self) -> dict:
        ins = []
        for i, txin in enumerate(self.tx.inputs):
            m = self.inputs[i]
            item = {"prevout": f"{txin.prev_txid_hex}:{txin.vout}", "sequence": txin.sequence,
                    "partial_sigs": len(self._partial_sigs(i)),
                    "finalized": bytes([PSBT_IN_FINAL_SCRIPTSIG]) in m or bytes([PSBT_IN_FINAL_SCRIPTWITNESS]) in m}
            try:
                item["value"] = self.spent_output(i).value
            except PSBTError:
                item["value"] = None
            ins.append(item)
        res = {"txid": self.tx.txid(), "inputs": ins,
               "outputs": [{"value": o.value, "script_pubkey": o.script_pubkey.hex()} for o in self.tx.outputs]}
        try:
            res["fee"] = self.fee()
        except PSBTError:
            res["fee"] = None
        return res
