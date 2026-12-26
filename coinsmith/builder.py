"""Safe PSBT builder.

Input: a spend request (coins the wallet owns, payments, where change goes, a fee
rate, and optional replaceable / lock / tip_height / max_coins). Output: a spend
plan with the chosen coins, the outputs, the amounts, sizes, RBF and locktime, notes,
and an unsigned PSBT (base64). The format is documented in README.md.

The rules it enforces:
  * balance: sum(coins spent) == sum(outputs) + fee
  * fee >= ceil(vsize * feerate), and no extra fee when there is change
  * no dust outputs (546 sats); at most one change output
  * the change/fee loop is exact: adding change makes the transaction bigger,
    so the fee is recomputed for each shape before deciding
  * nSequence / nLockTime follow BIP125 RBF and Core's anti-fee-sniping rule
"""

from dataclasses import dataclass
from typing import List, Optional

from keyforge import address as addr_mod

from chainlens.analyze import output_type
from chainlens.tx import MAX_MONEY, Tx, TxIn, TxOut

from .coinselect import (DUST_LIMIT, Utxo, candidates, fee_for, input_weight, is_segwit_kind,
                         output_weight, vbytes, _varint_len)
from .psbt import PSBT

CHAINS = {"main": "main", "test": "test", "testnet4": "test", "signet": "test", "regtest": "regtest"}
INPUT_KINDS = {"p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr", "p2wsh", "p2sh-p2wsh", "p2sh"}
SEQ_RBF, SEQ_LOCKTIME, SEQ_FINAL = 0xFFFFFFFD, 0xFFFFFFFE, 0xFFFFFFFF
HIGH_FEE_SATS, HIGH_FEE_RATE = 1_000_000, 200


class BuildError(Exception):
    """A request the builder refuses. `reason` is a short kebab-case tag, `detail` says why."""

    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason, self.detail = reason, detail

    def to_json(self):
        return {"status": "error", "reason": self.reason, "detail": self.detail}


# ---------------- request validation ----------------

def _hex(v, what, length=None):
    if not isinstance(v, str) or len(v) % 2:
        raise BuildError("bad-request", f"{what} must be a hex string")
    try:
        raw = bytes.fromhex(v)
    except ValueError:
        raise BuildError("bad-request", f"{what} is not valid hex") from None
    if length is not None and len(raw) != length:
        raise BuildError("bad-request", f"{what} must be {length} bytes")
    return raw


def _int(v, what, lo=0, hi=2**63):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise BuildError("bad-request", f"{what} must be an integer in [{lo}, {hi}]")
    return v


def classify_spk(spk: bytes) -> str:
    """Script type from the scriptPubKey itself (a coin's declared kind is only a hint).
    Uses chainlens' classifier: p2pkh, p2sh, p2wpkh, p2wsh, p2tr, p2pk, multisig, op_return, ..."""
    return output_type(spk)


def _parse_multisig(script: bytes):
    """(m, n) for an m-of-n CHECKMULTISIG script, else None."""
    if len(script) >= 3 and script[-1] == 0xAE and 0x51 <= script[0] <= 0x60 and 0x51 <= script[-2] <= 0x60:
        return script[0] - 0x50, script[-2] - 0x50
    return None


@dataclass
class Request:
    chain: str
    utxos: List[Utxo]
    payments: List[TxOut]
    change_spk: bytes
    fee_rate: float
    rbf: bool
    locktime: Optional[int]
    current_height: Optional[int]
    max_inputs: Optional[int]
    raw: dict
    change_origins: dict


def _outpoint(v, what):
    if not isinstance(v, str) or v.count(":") != 1:
        raise BuildError("bad-request", f"{what} outpoint must look like <txid>:<vout>")
    txid, vout = v.split(":")
    _hex(txid, f"{what} txid", 32)
    if not vout.isdigit():
        raise BuildError("bad-request", f"{what} vout must be a number")
    return txid.lower(), _int(int(vout), f"{what} vout", 0, 0xFFFFFFFF)


def parse_request(rq) -> Request:
    if not isinstance(rq, dict):
        raise BuildError("bad-request", "the request must be a JSON object")
    chain = rq.get("chain", "regtest")
    if chain not in CHAINS:
        raise BuildError("bad-request", f"unknown chain {chain!r} (use one of {', '.join(CHAINS)})")
    coins_in = rq.get("coins")
    if not isinstance(coins_in, list) or not coins_in:
        raise BuildError("bad-request", "coins must be a non-empty list")
    seen, utxos = set(), []
    for j, c in enumerate(coins_in):
        if not isinstance(c, dict):
            raise BuildError("bad-request", f"coin {j} must be an object")
        txid, vout = _outpoint(c.get("outpoint"), f"coin {j}")
        amount = _int(c.get("amount"), f"coin {j} amount", 1, MAX_MONEY)
        spk = _script(c, chain, f"coin {j}")
        if (txid, vout) in seen:
            raise BuildError("bad-request", f"coin {txid}:{vout} is listed twice")
        seen.add((txid, vout))
        kind, m, n, meta = _input_kind(c, spk, j)
        utxos.append(Utxo(txid, vout, amount, kind, spk, m, n, meta))
    send_in = rq.get("send")
    if not isinstance(send_in, list) or not send_in:
        raise BuildError("bad-request", "send must be a non-empty list")
    payments = []
    for j, p in enumerate(send_in):
        if not isinstance(p, dict):
            raise BuildError("bad-request", f"send {j} must be an object")
        amount = _int(p.get("amount"), f"send {j} amount", 0, MAX_MONEY)
        spk = _script(p, chain, f"send {j}")
        if amount < DUST_LIMIT and not spk.startswith(b"\x6a"):
            raise BuildError("dust-payment", f"send {j} of {amount} sats is below the {DUST_LIMIT} sat dust limit")
        payments.append(TxOut(amount, spk))
    if sum(p.value for p in payments) > MAX_MONEY:
        raise BuildError("bad-request", "payments exceed the money supply")
    change = rq.get("change_to")
    if not isinstance(change, dict):
        raise BuildError("bad-request", "change_to is required")
    change_spk = _script(change, chain, "change_to")
    rate = rq.get("feerate")
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate < 1_000_000:
        raise BuildError("bad-request", "feerate (sat/vB) must be a positive number")
    rbf = rq.get("replaceable", True)
    if not isinstance(rbf, bool):
        raise BuildError("bad-request", "replaceable must be true or false")
    locktime = _lock(rq.get("lock"))
    height = rq.get("tip_height")
    if height is not None:
        _int(height, "tip_height", 0, 499_999_999)
    max_inputs = rq.get("max_coins")
    if max_inputs is not None:
        _int(max_inputs, "max_coins", 1, 100_000)
    return Request(chain, utxos, payments, change_spk, float(rate), rbf, locktime, height, max_inputs, rq,
                   _origins(change, "change_to"))


def _lock(lock) -> Optional[int]:
    """{"height": h} (h < 500,000,000) or {"time": unix} (>= 500,000,000) -> nLockTime."""
    if lock is None:
        return None
    if not isinstance(lock, dict) or len(lock) != 1 or not ({"height", "time"} & set(lock)):
        raise BuildError("bad-request", 'lock must be {"height": n} or {"time": unix_seconds}')
    if "height" in lock:
        return _int(lock["height"], "lock.height", 0, 499_999_999)
    return _int(lock["time"], "lock.time", 500_000_000, 0xFFFFFFFF)


def _origins(obj, what) -> dict:
    """Optional "key_origins": [{"pubkey", "fingerprint", "path"}] -> {pubkey: (fp, [ints])}."""
    from keyforge.bip32 import parse_path
    out = {}
    for d in obj.get("key_origins") or []:
        try:
            pub = bytes.fromhex(d["pubkey"])
            fp = bytes.fromhex(d["fingerprint"])
            path = parse_path(d["path"])
        except (KeyError, ValueError, TypeError):
            raise BuildError("bad-request", f"{what}: bad key_origins entry") from None
        if len(pub) not in (33, 65) or len(fp) != 4:
            raise BuildError("bad-request", f"{what}: bad key_origins key or fingerprint")
        out[pub] = (fp, path)
    return out


def _script(p, chain, what) -> bytes:
    """Output script from "script" (hex) or, if absent, from the address in "to"."""
    if p.get("script") is not None:
        spk = _hex(p["script"], f"{what} script")
    elif p.get("to"):
        try:
            spk = addr_mod.address_to_script(p["to"], CHAINS[chain])
        except ValueError as e:
            raise BuildError("bad-address", f"{what}: {e}") from None
    else:
        raise BuildError("bad-request", f"{what} needs an address in \"to\" or a hex \"script\"")
    if not spk or len(spk) > 10_000:
        raise BuildError("bad-script", f"{what} script is empty or too long")
    return spk


def _input_kind(c, spk, j):
    """Pick the input type used for size estimates. The scriptPubKey decides; the
    declared kind only separates the P2SH flavours, which look alike on chain."""
    declared = str(c.get("kind", "")).lower().replace("_", "-")
    actual = classify_spk(spk)
    meta = {"declared_kind": declared, "address": c.get("to"), "origins": _origins(c, f"coin {j}")}
    if actual == "p2tr" and c.get("taproot_internal_key"):
        meta["tap_internal_key"] = _hex(c["taproot_internal_key"], f"coin {j} taproot_internal_key", 32)
        if c.get("taproot_merkle_root"):
            meta["tap_merkle_root"] = _hex(c["taproot_merkle_root"], f"coin {j} taproot_merkle_root", 32)
    if actual in ("p2pkh", "p2wpkh", "p2tr"):
        return actual, 1, 1, meta
    ws = _hex(c["witness_script"], f"coin {j} witness_script") if c.get("witness_script") else None
    rs = _hex(c["redeem_script"], f"coin {j} redeem_script") if c.get("redeem_script") else None
    if ws:
        meta["witness_script"] = ws
    if rs:
        meta["redeem_script"] = rs
    if actual == "p2wsh":
        mn = _parse_multisig(ws) if ws else None
        if not mn:
            meta["estimated"] = True
            mn = (2, 3)
        return "p2wsh-multi", mn[0], mn[1], meta
    if actual == "p2sh":
        if declared == "p2sh-p2wpkh" or (rs and len(rs) == 22 and rs[:2] == b"\x00\x14"):
            return "p2sh-p2wpkh", 1, 1, meta
        if declared == "p2sh-p2wsh" or (rs and len(rs) == 34 and rs[:2] == b"\x00\x20"):
            mn = _parse_multisig(ws) if ws else None
            if not mn:
                meta["estimated"] = True
                mn = (2, 3)
            return "p2sh-p2wsh-multi", mn[0], mn[1], meta
        mn = _parse_multisig(rs) if rs else None
        if not mn:
            meta["estimated"] = True
            mn = (2, 3)
        return "p2sh-multi", mn[0], mn[1], meta
    raise BuildError("unsupported-coin", f"coin {j}: cannot spend a {actual} output")


# ---------------- exact shape evaluation ----------------

def tx_weight(inputs: List[Utxo], output_scripts: List[bytes]) -> int:
    segwit = any(is_segwit_kind(u.kind) for u in inputs)
    w = 4 * (4 + 4 + _varint_len(len(inputs)) + _varint_len(len(output_scripts)))
    w += sum(u.weight for u in inputs) + sum(output_weight(len(s)) for s in output_scripts)
    return w + (2 if segwit else 0)


@dataclass
class Shape:
    inputs: List[Utxo]
    change: int  # 0 = no change output
    fee: int
    weight: int
    strategy: str
    rate: float

    @property
    def score(self):
        # Fee now plus what spending the change later will cost (a p2wpkh input at the same rate).
        return self.fee + (fee_for(272, self.rate) if self.change else 0)


def finalize_shape(inputs, payments, change_spk, fee_rate, dust=DUST_LIMIT):
    """Decide change vs no change for a fixed input set. Returns (change, fee, weight) or None."""
    total_in = sum(u.value for u in inputs)
    pay = sum(p.value for p in payments)
    scripts = [p.script_pubkey for p in payments]
    w_change = tx_weight(inputs, scripts + [change_spk])
    fee_change = fee_for(w_change, fee_rate)
    change = total_in - pay - fee_change
    if change >= dust:
        return change, fee_change, w_change
    w_plain = tx_weight(inputs, scripts)
    fee_plain = fee_for(w_plain, fee_rate)
    if total_in - pay >= fee_plain:
        return 0, total_in - pay, w_plain  # leftover goes to the fee (send-all / no change)
    return None


def _top_up(sel, pool, payments, change_spk, fee_rate, max_inputs):
    """If rounding left a candidate short, add the largest unused coins until it fits."""
    chosen = list(sel)
    used = {id(u) for u in chosen}
    rest = sorted((u for u in pool if id(u) not in used), key=lambda u: u.effective_value(fee_rate), reverse=True)
    while True:
        res = finalize_shape(chosen, payments, change_spk, fee_rate)
        if res:
            return chosen, res
        if not rest or (max_inputs and len(chosen) >= max_inputs):
            return None
        chosen.append(rest.pop(0))


def choose(req: Request):
    pool = req.utxos
    pay = sum(p.value for p in req.payments)
    segwit_pool = any(is_segwit_kind(u.kind) for u in pool)
    fixed_w = 4 * (4 + 4 + 1 + _varint_len(len(req.payments) + 1)) + (2 if segwit_pool else 0) + \
        sum(output_weight(len(p.script_pubkey)) for p in req.payments)
    target = pay + fee_for(fixed_w, req.fee_rate)
    change_w = output_weight(len(req.change_spk))
    found = candidates(pool, target, req.fee_rate, change_w, max_inputs=req.max_inputs)
    shapes = []
    for sel in found:
        fitted = _top_up(sel.utxos, pool, req.payments, req.change_spk, req.fee_rate, req.max_inputs)
        if fitted:
            chosen, (change, fee, w) = fitted
            shapes.append(Shape(chosen, change, fee, w, sel.algorithm, req.fee_rate))
    if not shapes:
        total = sum(u.value for u in pool)
        if req.max_inputs and len(pool) > req.max_inputs and \
                finalize_shape(pool, req.payments, req.change_spk, req.fee_rate):
            raise BuildError("too-many-coins",
                             f"the payments need more than max_coins={req.max_inputs} coins")
        raise BuildError("insufficient-funds",
                         f"coins total {total} sats, payments need {pay} sats plus fees at {req.fee_rate} sat/vB")
    shapes.sort(key=lambda s: (s.score, len(s.inputs), s.strategy))
    return shapes[0]


# ---------------- RBF and locktime ----------------

def sequence_and_locktime(rbf: bool, locktime: Optional[int], current_height: Optional[int]):
    if locktime is not None:
        lt = locktime
    elif rbf and current_height is not None:
        lt = current_height  # anti-fee-sniping, like Bitcoin Core
    else:
        lt = 0
    if rbf:
        seq = SEQ_RBF
    elif lt != 0:
        seq = SEQ_LOCKTIME
    else:
        seq = SEQ_FINAL
    return seq, lt


def locktime_kind(lt: int) -> str:
    return "none" if lt == 0 else "height" if lt < 500_000_000 else "time"


# ---------------- build ----------------

def _address(spk, chain):
    try:
        return addr_mod.script_to_address(spk, CHAINS[chain])
    except ValueError:
        return None


def build(request: dict) -> dict:
    """Spend request -> spend plan. Raises BuildError for requests it refuses."""
    req = parse_request(request)
    shape = choose(req)
    seq, lt = sequence_and_locktime(req.rbf, req.locktime, req.current_height)
    tx_inputs = [TxIn(bytes.fromhex(u.txid)[::-1], u.vout, b"", seq) for u in shape.inputs]
    outs = list(req.payments)
    change_index = None
    if shape.change:
        change_index = len(outs)
        outs.append(TxOut(shape.change, req.change_spk))
    tx = Tx(2, tx_inputs, outs, lt)
    psbt = PSBT.from_unsigned_tx(tx)
    for i, u in enumerate(shape.inputs):
        psbt.set_witness_utxo(i, TxOut(u.value, u.script_pubkey))
        if u.meta.get("redeem_script"):
            psbt.set_redeem_script(i, u.meta["redeem_script"])
        if u.meta.get("witness_script"):
            psbt.set_witness_script(i, u.meta["witness_script"])
        if u.meta.get("tap_internal_key"):
            psbt.set_tap_internal_key(i, u.meta["tap_internal_key"], u.meta.get("tap_merkle_root", b""))
        elif u.kind != "p2tr":  # BIP32 paths for ECDSA keys; taproot keys use the BIP371 fields
            for pub, (fp, path) in u.meta.get("origins", {}).items():
                psbt.add_input_derivation(i, pub, fp, path)
    if change_index is not None:
        for pub, (fp, path) in req.change_origins.items():
            psbt.add_output_derivation(change_index, pub, fp, path)
    vb = vbytes(shape.weight)
    rate = round(shape.fee / vb, 2)
    replaceable = any(i.sequence <= SEQ_RBF for i in tx_inputs)

    total_in = sum(u.value for u in shape.inputs)
    assert total_in == sum(o.value for o in outs) + shape.fee  # balance, always
    assert shape.fee >= fee_for(shape.weight, req.fee_rate)

    notes = []
    if shape.fee > HIGH_FEE_SATS or rate > HIGH_FEE_RATE:
        notes.append({"id": "high-fee", "text": f"fee {shape.fee} sats at {rate} sat/vB"})
    if change_index is None:
        extra = shape.fee - fee_for(shape.weight, req.fee_rate)
        notes.append({"id": "no-change", "text": f"no change output; {extra} sats of leftover go to the fee"})
    if replaceable:
        notes.append({"id": "replaceable", "text": "opts in to replace-by-fee (BIP125)"})
    if any(u.kind == "p2pkh" for u in shape.inputs):
        notes.append({"id": "legacy-input-needs-prev-tx",
                      "text": "legacy coins carry only their amount and script; a signer should also get the full previous transaction"})
    if any(u.meta.get("estimated") for u in shape.inputs):
        notes.append({"id": "input-size-estimated",
                      "text": "script-hash coin without its script: size estimated as 2-of-3 multisig"})
    if len({u.kind for u in shape.inputs}) > 1:
        notes.append({"id": "mixed-input-kinds", "text": "mixing script types links the coins to one wallet more clearly"})
    if req.change_spk in {p.script_pubkey for p in req.payments} | {u.script_pubkey for u in req.utxos}:
        notes.append({"id": "change-script-reused", "text": "change goes to a script that is already used"})

    return {
        "status": "ok",
        "chain": req.chain,
        "algorithm": shape.strategy,
        "spend": [{
            "outpoint": f"{u.txid}:{u.vout}", "amount": u.value, "kind": u.kind,
            "address": u.meta.get("address") or _address(u.script_pubkey, req.chain), "nsequence": seq,
        } for u in shape.inputs],
        "outputs": [{
            "index": n, "amount": o.value, "kind": classify_spk(o.script_pubkey),
            "address": _address(o.script_pubkey, req.chain), "script": o.script_pubkey.hex(),
            "role": "change" if n == change_index else "payment",
        } for n, o in enumerate(outs)],
        "amounts": {"in": total_in, "out": total_in - shape.fee, "fee": shape.fee,
                    "change": shape.change if change_index is not None else 0},
        "size": {"weight": shape.weight, "vsize": vb},
        "feerate": {"target": req.fee_rate, "actual": rate},
        "replaceable": replaceable,
        "locktime": {"value": lt, "kind": locktime_kind(lt)},
        "psbt": psbt.to_base64(),
        "notes": notes,
        "compare": _alternatives(req, shape),
    }


def _alternatives(req, shape):
    """For the UI: what the same inputs would cost with and without a change output."""
    scripts = [p.script_pubkey for p in req.payments]
    w_with = tx_weight(shape.inputs, scripts + [req.change_spk])
    w_without = tx_weight(shape.inputs, scripts)
    total_in = sum(u.value for u in shape.inputs)
    pay = sum(p.value for p in req.payments)
    f_with = fee_for(w_with, req.fee_rate)
    return {
        "with_change": {"vsize": vbytes(w_with), "fee": f_with, "change": total_in - pay - f_with},
        "without_change": {"vsize": vbytes(w_without), "min_fee": fee_for(w_without, req.fee_rate),
                           "fee": total_in - pay},
    }


def build_safe(request) -> dict:
    """build() that never raises: errors come back as {"status": "error", "reason", "detail"}."""
    try:
        return build(request)
    except BuildError as e:
        return e.to_json()
