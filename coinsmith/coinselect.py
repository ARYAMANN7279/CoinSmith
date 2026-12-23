"""Coin selection with exact size and fee math.

Sizes are in weight units (WU); vbytes = ceil(weight / 4). Each input type has a
worst-case weight (up to 71-byte DER signatures plus the sighash byte, 64-byte
Schnorr signatures). Algorithms:
  bnb            Branch and Bound (Murch): exact match without change, least waste
  srd            Single Random Draw: random order until the target is reached
  largest_first  biggest coins first (simple, deterministic fallback)
select() runs all of them and keeps the result with the lowest waste, like
Bitcoin Core does.
"""

import random
from dataclasses import dataclass, field
from typing import List, Optional

DUST_LIMIT = 546
TX_OVERHEAD_WU = 4 * (4 + 4 + 1 + 1)  # version, locktime, input count, output count
SEGWIT_MARKER_WU = 2


def _varint_len(n: int) -> int:
    return 1 if n < 0xFD else 3 if n <= 0xFFFF else 5


def multisig_script_len(n: int) -> int:
    return 1 + 34 * n + 1 + 1  # OP_m, n pushes of 33-byte keys, OP_n, CHECKMULTISIG


def input_weight(kind: str, m: int = 1, n: int = 1) -> int:
    """Worst-case weight of one input of this type (outpoint 36 + sequence 4 + scriptSig)."""
    base_no_ss = 36 + 4
    sig = 1 + 72  # length byte + up to 71 bytes DER (low S, high R) + 1 sighash byte
    if kind == "p2pkh":
        ss = sig + 1 + 33
        return 4 * (base_no_ss + _varint_len(ss) + ss)
    if kind == "p2wpkh":
        return 4 * (base_no_ss + 1) + (1 + sig + 1 + 33)
    if kind == "p2sh-p2wpkh":
        ss = 1 + 22
        return 4 * (base_no_ss + 1 + ss) + (1 + sig + 1 + 33)
    if kind == "p2tr":
        return 4 * (base_no_ss + 1) + (1 + 1 + 64)
    if kind in ("p2wsh-multi", "p2sh-p2wsh-multi"):
        ws = multisig_script_len(n)
        witness = 1 + 1 + m * sig + _varint_len(ws) + ws  # count, empty dummy, sigs, script
        ss = 1 + 34 if kind == "p2sh-p2wsh-multi" else 0
        return 4 * (base_no_ss + _varint_len(ss) + ss) + witness
    if kind == "p2sh-multi":
        rs = multisig_script_len(n)
        ss = 1 + m * sig + (2 if rs > 75 else 1) + rs
        return 4 * (base_no_ss + _varint_len(ss) + ss)
    raise ValueError(f"unknown input type {kind}")


def is_segwit_kind(kind: str) -> bool:
    return kind not in ("p2pkh", "p2sh-multi")


def output_weight(script_len: int) -> int:
    return 4 * (8 + _varint_len(script_len) + script_len)


SPK_LEN = {"p2pkh": 25, "p2sh": 23, "p2wpkh": 22, "p2wsh": 34, "p2tr": 34}


def vbytes(weight: int) -> int:
    return (weight + 3) // 4


def fee_for(weight: int, fee_rate: float) -> int:
    """Fee in sats for a weight at fee_rate sat/vB, rounded up."""
    v = vbytes(weight)
    fee = v * fee_rate
    return int(fee) + (0 if fee == int(fee) else 1)


@dataclass
class Utxo:
    txid: str
    vout: int
    value: int
    kind: str  # p2pkh, p2wpkh, p2sh-p2wpkh, p2tr, p2wsh-multi, p2sh-p2wsh-multi, p2sh-multi
    script_pubkey: bytes = b""
    m: int = 1
    n: int = 1
    meta: dict = field(default_factory=dict)  # descriptor index, scripts, keys...

    @property
    def weight(self) -> int:
        return input_weight(self.kind, self.m, self.n)

    def effective_value(self, fee_rate: float) -> int:
        return self.value - fee_for(self.weight, fee_rate)


@dataclass
class Selection:
    algorithm: str
    utxos: List[Utxo]
    waste: float
    change: bool


def _waste(selected, fee_rate, long_term_rate, excess, change_cost):
    w = sum(fee_for(u.weight, fee_rate) - fee_for(u.weight, long_term_rate) for u in selected)
    return w + (change_cost if change_cost is not None else excess)


def bnb(utxos: List[Utxo], target: int, fee_rate: float, cost_of_change: int,
        long_term_rate: float = 10, max_tries: int = 100_000,
        max_inputs: Optional[int] = None) -> Optional[List[Utxo]]:
    """Branch and Bound: depth-first search over include/exclude decisions for a set
    whose effective value lands in [target, target + cost_of_change], so no change
    output is needed. Among matches it keeps the lowest waste. Coins are tried
    largest first so bad branches are cut early."""
    pool = sorted((u for u in utxos if u.effective_value(fee_rate) > 0),
                  key=lambda u: u.effective_value(fee_rate), reverse=True)
    eff = [u.effective_value(fee_rate) for u in pool]
    waste_per = [fee_for(u.weight, fee_rate) - fee_for(u.weight, long_term_rate) for u in pool]
    suffix = [0] * (len(pool) + 1)  # suffix[i] = value still available from pool[i:]
    for i in range(len(pool) - 1, -1, -1):
        suffix[i] = suffix[i + 1] + eff[i]
    best = {"set": None, "waste": None}
    tries = [0]

    def dfs(i, value, waste, chosen):
        tries[0] += 1
        if tries[0] > max_tries or value > target + cost_of_change:
            return
        if value >= target:  # a match: no change output, the excess goes to fees
            total_waste = waste + (value - target)
            if best["waste"] is None or total_waste < best["waste"]:
                best["set"], best["waste"] = list(chosen), total_waste
            return
        if i == len(pool) or value + suffix[i] < target:
            return  # cannot reach the target from here
        if max_inputs is not None and len(chosen) >= max_inputs:
            return
        if best["waste"] is not None and waste > best["waste"] and fee_rate > long_term_rate:
            return  # adding inputs only adds waste at high fee rates
        chosen.append(i)
        dfs(i + 1, value + eff[i], waste + waste_per[i], chosen)
        chosen.pop()
        dfs(i + 1, value, waste, chosen)

    import sys
    sys.setrecursionlimit(max(sys.getrecursionlimit(), len(pool) + 200))
    dfs(0, 0, 0, [])
    if best["set"] is None:
        return None
    return [pool[j] for j in best["set"]]


def srd(utxos: List[Utxo], target: int, fee_rate: float, change_buffer: int, seed: int = 0,
        max_inputs: Optional[int] = None):
    """Single Random Draw: shuffle, then add coins until target plus a change buffer is met."""
    order = [u for u in utxos if u.effective_value(fee_rate) > 0]
    random.Random(seed).shuffle(order)
    got, total = [], 0
    for u in order:
        if max_inputs is not None and len(got) >= max_inputs:
            # Too many small coins drawn: drop the smallest and keep going.
            got.sort(key=lambda x: x.effective_value(fee_rate))
            if got[0].effective_value(fee_rate) >= u.effective_value(fee_rate):
                continue
            total -= got.pop(0).effective_value(fee_rate)
        got.append(u)
        total += u.effective_value(fee_rate)
        if total >= target + change_buffer:
            return got
    return None


def largest_first(utxos: List[Utxo], target: int, fee_rate: float, change_buffer: int,
                  max_inputs: Optional[int] = None):
    """Largest effective value first. With a max_inputs cap this is the set most likely to fit."""
    got, total = [], 0
    for u in sorted(utxos, key=lambda u: u.effective_value(fee_rate), reverse=True):
        if u.effective_value(fee_rate) <= 0 or (max_inputs is not None and len(got) >= max_inputs):
            break
        got.append(u)
        total += u.effective_value(fee_rate)
        if total >= target + change_buffer:
            return got
    return None


def smallest_single(utxos: List[Utxo], target: int, fee_rate: float, change_buffer: int):
    """The smallest single coin that pays for everything (one input is cheap and private)."""
    ok = [u for u in utxos if u.effective_value(fee_rate) >= target + change_buffer]
    return [min(ok, key=lambda u: u.value)] if ok else None


def candidates(utxos: List[Utxo], target: int, fee_rate: float, change_output_weight: int,
               change_spend_weight: int = 272, long_term_rate: float = 10, dust: int = DUST_LIMIT,
               max_inputs: Optional[int] = None, srd_rounds: int = 8) -> List[Selection]:
    """Every algorithm's answer. target = payments + fee of the fixed part of the transaction."""
    cost_of_change = fee_for(change_output_weight, fee_rate) + fee_for(change_spend_weight, long_term_rate)
    change_buffer = fee_for(change_output_weight, fee_rate) + dust
    out = []
    picked = bnb(utxos, target, fee_rate, cost_of_change, long_term_rate, max_inputs=max_inputs)
    if picked:
        excess = sum(u.effective_value(fee_rate) for u in picked) - target
        out.append(Selection("bnb", picked, _waste(picked, fee_rate, long_term_rate, excess, None), False))
    tries = [("largest_first", lambda: largest_first(utxos, target, fee_rate, change_buffer, max_inputs)),
             ("smallest_single", lambda: smallest_single(utxos, target, fee_rate, change_buffer))]
    tries += [("srd", (lambda k: lambda: srd(utxos, target, fee_rate, change_buffer, k, max_inputs))(k))
              for k in range(srd_rounds)]
    for name, fn in tries:
        picked = fn()
        if picked:
            out.append(Selection(name, picked, _waste(picked, fee_rate, long_term_rate, 0, cost_of_change), True))
    return out


def select(utxos: List[Utxo], target: int, fee_rate: float, change_output_weight: int,
           change_spend_weight: int = 272, long_term_rate: float = 10, dust: int = DUST_LIMIT,
           max_inputs: Optional[int] = None) -> Selection:
    """The candidate with the least waste. Raises ValueError("INSUFFICIENT_FUNDS")."""
    found = candidates(utxos, target, fee_rate, change_output_weight, change_spend_weight,
                       long_term_rate, dust, max_inputs)
    if not found:
        raise ValueError("INSUFFICIENT_FUNDS")
    found.sort(key=lambda s: (s.waste, len(s.utxos)))
    return found[0]
