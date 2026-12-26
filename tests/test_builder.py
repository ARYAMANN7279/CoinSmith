"""Safe PSBT builder: spend request -> spend plan.

Every plan goes through check_plan, which states the builder's rules as asserts:
balance, fee floor, fee rate accuracy, no dust, at most one change output, the
RBF / locktime matrix, and a PSBT that matches the plan. The scenarios below cover
change vs no change at the dust boundary, fractional fee rates, locks, many
payments, mixed script types, insufficient funds, dust payments and large coin sets.
"""

import copy
import glob
import json
import math
import os
import random
import time

import pytest

from keyforge.address import address_to_script, script_to_address
from keyforge.secp256k1 import g_mul

from coinsmith.builder import BuildError, build, build_safe, sequence_and_locktime, tx_weight
from coinsmith.coinselect import Utxo, fee_for
from coinsmith.psbt import (PSBT, PSBT_IN_REDEEM_SCRIPT, PSBT_IN_TAP_INTERNAL_KEY, PSBT_IN_WITNESS_SCRIPT,
                            PSBT_IN_WITNESS_UTXO, PSBT_OUT_BIP32_DERIVATION)

EXAMPLES = sorted(glob.glob(os.path.join(os.path.dirname(__file__), "..", "examples", "*.json")))
DUST = 546


# ---------------- request helpers ----------------

def spk(kind, i):
    """A made-up output script of the given kind; i makes it unique."""
    b = bytes([i % 256]) * 20
    return {"p2wpkh": b"\x00\x14" + b,
            "p2pkh": b"\x76\xa9\x14" + b + b"\x88\xac",
            "p2sh": b"\xa9\x14" + b + b"\x87",
            "p2tr": b"\x51\x20" + bytes([i % 256]) * 32,
            "p2wsh": b"\x00\x20" + bytes([i % 256]) * 32}[kind]


def coin(i, amount, stype="p2wpkh", **kw):
    d = {"outpoint": f"{i:064x}:{i % 3}", "amount": amount, "script": spk(stype, i).hex()}
    if stype == "p2sh":  # treat as nested segwit unless told otherwise
        d["kind"] = "p2sh-p2wpkh"
    d.update(kw)
    return d


def request(coins, send, feerate=1, change_kind="p2wpkh", **kw):
    rq = {"chain": "regtest",
          "coins": [c if isinstance(c, dict) else coin(10 + k, *c) if isinstance(c, tuple) else coin(10 + k, c)
                    for k, c in enumerate(coins)],
          "send": [p if isinstance(p, dict) else {"script": spk("p2wpkh", 200 + k).hex(), "amount": p}
                   for k, p in enumerate(send)],
          "change_to": {"script": spk(change_kind, 250).hex()},
          "feerate": feerate, "replaceable": False}
    rq.update(kw)
    return rq


def one_coin(value, pay, rate=1, **kw):
    return request([value], [pay], rate, **kw)


def _payment_script(p, chain):
    if p.get("script") is not None:
        return p["script"]
    return address_to_script(p["to"], {"regtest": "regtest", "main": "main"}.get(chain, "test")).hex()


def check_plan(rq, plan):
    """The builder's promises, checked on one plan."""
    assert plan["status"] == "ok", plan
    chain = rq.get("chain", "regtest")
    rate = rq["feerate"]
    spend, outs, amt = plan["spend"], plan["outputs"], plan["amounts"]
    # coins spent are coins of the request, each once, with their real amounts
    pool = {c["outpoint"].lower(): c["amount"] for c in rq["coins"]}
    keys = [s["outpoint"] for s in spend]
    assert len(set(keys)) == len(keys) and all(pool[k] == s["amount"] for k, s in zip(keys, spend))
    assert rq.get("max_coins") is None or len(spend) <= rq["max_coins"]
    # balance
    assert amt["in"] == sum(s["amount"] for s in spend)
    assert amt["out"] == sum(o["amount"] for o in outs)
    assert amt["in"] == amt["out"] + amt["fee"]
    # fee floor and accuracy
    vsize, weight = plan["size"]["vsize"], plan["size"]["weight"]
    assert vsize == math.ceil(weight / 4)
    assert amt["fee"] >= fee_for(weight, rate)
    assert plan["feerate"]["target"] == rate and plan["feerate"]["actual"] == round(amt["fee"] / vsize, 2)
    # payments in order, change last, at most one, no dust
    pays = [(_payment_script(p, chain), p["amount"]) for p in rq["send"]]
    assert [(o["script"], o["amount"]) for o in outs if o["role"] == "payment"] == pays
    assert [o["index"] for o in outs] == list(range(len(outs)))
    changes = [o for o in outs if o["role"] == "change"]
    assert len(changes) <= 1
    assert all(o["amount"] >= DUST for o in outs if not o["script"].startswith("6a"))
    if changes:
        assert changes[0]["index"] == len(outs) - 1 and changes[0]["amount"] == amt["change"]
        assert changes[0]["script"] == _payment_script(rq["change_to"], chain)
        assert amt["fee"] == fee_for(weight, rate)                 # nothing burned when there is change
        assert abs(plan["feerate"]["actual"] - rate) <= 1 / vsize + 0.005
    else:
        assert amt["change"] == 0
        assert plan["compare"]["with_change"]["change"] < DUST      # change was not affordable
    # RBF and locktime
    lock = rq.get("lock")
    lt_in = None if lock is None else lock.get("height", lock.get("time"))
    seq, lt = sequence_and_locktime(rq.get("replaceable", True), lt_in, rq.get("tip_height"))
    assert plan["replaceable"] == (seq <= 0xFFFFFFFD)
    assert all(s["nsequence"] == seq for s in spend)
    assert plan["locktime"] == {"value": lt, "kind": "none" if lt == 0 else "height" if lt < 500_000_000 else "time"}
    # the PSBT says the same thing
    p = PSBT.from_base64(plan["psbt"])
    assert [f"{t.prev_txid_hex}:{t.vout}" for t in p.tx.inputs] == keys
    assert all(t.sequence == seq for t in p.tx.inputs) and p.tx.locktime == lt and p.tx.version == 2
    assert [(o.script_pubkey.hex(), o.value) for o in p.tx.outputs] == [(o["script"], o["amount"]) for o in outs]
    assert all(bytes([PSBT_IN_WITNESS_UTXO]) in m for m in p.inputs)
    assert p.fee() == amt["fee"]
    # notes
    ids = {n["id"] for n in plan["notes"]}
    assert ("no-change" in ids) == (not changes)
    assert ("replaceable" in ids) == plan["replaceable"]
    assert ("high-fee" in ids) == (amt["fee"] > 1_000_000 or plan["feerate"]["actual"] > 200)
    return plan


def notes(plan):
    return {n["id"] for n in plan["notes"]}


# ---------------- bundled examples ----------------

@pytest.mark.parametrize("path", EXAMPLES, ids=[os.path.basename(p)[:-5] for p in EXAMPLES])
def test_example_requests(path):
    with open(path) as f:
        rq = json.load(f)
    check_plan(rq, build(rq))


def test_examples_exist():
    assert len(EXAMPLES) >= 6


# ---------------- change vs no change ----------------

def test_change_appears_exactly_at_the_dust_boundary():
    """1 in, 1 out p2wpkh at 1 sat/vB: 110 vB without change, 141 vB with change.
    Leftover 141 + 546 makes the smallest allowed change; one sat less drops it."""
    plan = check_plan(rq := one_coin(50_000 + 141 + 546, 50_000), build(rq))
    assert plan["amounts"]["change"] == 546 and plan["amounts"]["fee"] == 141 and plan["size"]["vsize"] == 141
    plan = check_plan(rq := one_coin(50_000 + 141 + 545, 50_000), build(rq))
    assert plan["amounts"]["change"] == 0 and plan["amounts"]["fee"] == 686 and plan["size"]["vsize"] == 110
    assert "no-change" in notes(plan)


@pytest.mark.parametrize("rate", [2, 3, 7.5, 20])
def test_dust_boundary_at_other_feerates(rate):
    fee_change = fee_for(562, rate)  # 1 in (p2wpkh), 2 out (p2wpkh): 562 WU = 141 vB
    plan = check_plan(rq := one_coin(80_000 + fee_change + DUST, 80_000, rate), build(rq))
    assert plan["amounts"]["change"] == DUST
    plan = check_plan(rq := one_coin(80_000 + fee_change + DUST - 1, 80_000, rate), build(rq))
    assert plan["amounts"]["change"] == 0 and plan["amounts"]["fee"] == fee_change + DUST - 1


def test_leftover_that_pays_only_the_smaller_transaction():
    # enough for the 110 vB shape but not for the 141 vB one: no change, still valid
    plan = check_plan(rq := one_coin(50_120, 50_000), build(rq))
    assert plan["amounts"] == {"in": 50_120, "out": 50_000, "fee": 120, "change": 0}
    assert plan["size"]["vsize"] == 110


def test_compare_block_prices_both_shapes():
    plan = build(one_coin(100_000, 60_000, 2))
    c = plan["compare"]
    assert c["with_change"]["vsize"] == 141 and c["without_change"]["vsize"] == 110
    assert c["with_change"]["fee"] == 282 and c["without_change"]["min_fee"] == 220
    assert c["with_change"]["change"] == 100_000 - 60_000 - 282 == plan["amounts"]["change"]


def test_exact_coin_needs_no_change_and_burns_nothing():
    exact = 70_000 + 110 * 3  # one coin that pays the 110 vB shape at 3 sat/vB exactly
    rq = request([500_000, exact, 300_000], [70_000], 3)
    plan = check_plan(rq, build(rq))
    assert [s["amount"] for s in plan["spend"]] == [exact]
    assert plan["amounts"]["change"] == 0 and plan["amounts"]["fee"] == fee_for(plan["size"]["weight"], 3)


# ---------------- fee floor and accuracy ----------------

@pytest.mark.parametrize("rate", [1, 1.1, 2.5, 3.7, 10.01, 55.5, 120])
@pytest.mark.parametrize("ncoins", [1, 3, 8])
def test_fee_floor_and_rate_accuracy(rate, ncoins):
    rq = request([40_000] * ncoins, [30_000 * ncoins - 25_000], rate)
    plan = check_plan(rq, build(rq))
    vsize = plan["size"]["vsize"]
    assert plan["amounts"]["fee"] == math.ceil(vsize * rate - 1e-9) or plan["amounts"]["change"] == 0
    if plan["amounts"]["change"] and vsize >= 100:
        assert 0 <= plan["amounts"]["fee"] / vsize - rate < 0.01   # rounding up costs under 1 sat in total


def test_high_fee_note():
    plan = check_plan(rq := one_coin(1_000_000, 100_000, 250), build(rq))
    assert "high-fee" in notes(plan)
    plan = check_plan(rq := one_coin(1_000_000, 100_000, 150), build(rq))
    assert "high-fee" not in notes(plan)


# ---------------- RBF and locktime ----------------

@pytest.mark.parametrize("rbf,lock,tip,seq,lt,kind", [
    (False, None, None, 0xFFFFFFFF, 0, "none"),
    (False, {"height": 850_000}, None, 0xFFFFFFFE, 850_000, "height"),
    (True, None, 860_000, 0xFFFFFFFD, 860_000, "height"),               # anti-fee-sniping
    (True, {"height": 870_000}, 860_000, 0xFFFFFFFD, 870_000, "height"),  # explicit lock wins
    (True, None, None, 0xFFFFFFFD, 0, "none"),
    (False, None, 860_000, 0xFFFFFFFF, 0, "none"),                       # tip alone sets nothing without RBF
    (True, {"height": 0}, 860_000, 0xFFFFFFFD, 0, "none"),               # explicit zero turns anti-sniping off
    (False, {"time": 1_700_000_000}, None, 0xFFFFFFFE, 1_700_000_000, "time"),
    (True, {"time": 1_700_000_000}, 860_000, 0xFFFFFFFD, 1_700_000_000, "time"),
    (False, {"height": 499_999_999}, None, 0xFFFFFFFE, 499_999_999, "height"),
    (False, {"time": 500_000_000}, None, 0xFFFFFFFE, 500_000_000, "time"),
])
def test_rbf_and_lock_matrix(rbf, lock, tip, seq, lt, kind):
    kw = {"replaceable": rbf}
    if lock is not None:
        kw["lock"] = lock
    if tip is not None:
        kw["tip_height"] = tip
    plan = check_plan(rq := request([100_000, 50_000], [120_000], 2, **kw), build(rq))
    assert {s["nsequence"] for s in plan["spend"]} == {seq}
    assert plan["locktime"] == {"value": lt, "kind": kind}


def test_replaceable_is_the_default():
    rq = one_coin(100_000, 50_000)
    del rq["replaceable"]
    plan = check_plan(rq, build(rq))
    assert plan["replaceable"] and plan["spend"][0]["nsequence"] == 0xFFFFFFFD


@pytest.mark.parametrize("lock", [{"height": 500_000_000}, {"time": 499_999_999}, {"height": 1, "time": 600_000_000},
                                  {"block": 5}, 850_000, {"height": -1}])
def test_bad_locks_rejected(lock):
    r = build_safe(one_coin(100_000, 50_000, lock=lock))
    assert r == {"status": "error", "reason": "bad-request", "detail": r["detail"]} and r["detail"]


# ---------------- payments ----------------

def test_many_payments_keep_their_order():
    amounts = [12_000, 600, 95_000, 3_333, 40_000, 7_777, 546, 21_000, 18_000, 9_999]
    rq = request([150_000, 90_000, 60_000], amounts, 4)
    plan = check_plan(rq, build(rq))
    assert [o["amount"] for o in plan["outputs"]][:len(amounts)] == amounts


def test_op_return_payment_may_be_zero():
    rq = one_coin(100_000, 70_000)
    rq["send"].append({"script": "6a0b6d616465206279206d65", "amount": 0})
    plan = check_plan(rq, build(rq))
    assert plan["outputs"][1]["kind"] == "op_return" and plan["outputs"][1]["amount"] == 0


def test_dust_payment_rejected_but_dust_limit_allowed():
    assert build_safe(one_coin(100_000, 545))["reason"] == "dust-payment"
    check_plan(rq := one_coin(100_000, 546), build(rq))


def test_addresses_and_scripts():
    a = script_to_address(spk("p2tr", 7), "regtest")
    rq = one_coin(100_000, 0)
    rq["send"] = [{"to": a, "amount": 40_000}, {"to": a, "script": spk("p2pkh", 8).hex(), "amount": 10_000}]
    rq["change_to"] = {"to": script_to_address(spk("p2wsh", 9), "regtest")}
    plan = check_plan(rq, build(rq))
    assert [o["kind"] for o in plan["outputs"]] == ["p2tr", "p2pkh", "p2wsh"]   # script wins over "to"
    assert plan["outputs"][0]["address"] == a


def test_change_script_reuse_note():
    rq = one_coin(100_000, 50_000)
    rq["change_to"] = {"script": rq["coins"][0]["script"]}
    assert "change-script-reused" in notes(check_plan(rq, build(rq)))


# ---------------- coin kinds ----------------

def test_mixed_script_types():
    kinds = ["p2pkh", "p2sh", "p2wpkh", "p2tr"]
    rq = request([(50_000, k) for k in kinds], [190_000], 5)
    plan = check_plan(rq, build(rq))
    assert sorted(s["kind"] for s in plan["spend"]) == sorted(["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"])
    assert {"legacy-input-needs-prev-tx", "mixed-input-kinds"} <= notes(plan)
    chosen = [Utxo("00" * 32, 0, 1, s["kind"]) for s in plan["spend"]]
    scripts = [o["script"] for o in plan["outputs"]]
    assert plan["size"]["weight"] == tx_weight(chosen, [bytes.fromhex(x) for x in scripts])


def test_prefers_cheaper_taproot_coin():
    rq = request([(80_000, "p2pkh"), (80_000, "p2tr")], [50_000], 10)
    plan = check_plan(rq, build(rq))
    assert [s["kind"] for s in plan["spend"]] == ["p2tr"]


def test_psbt_carries_scripts_keys_and_origins():
    redeem = spk("p2wpkh", 61)
    ws = "52" + "".join("21" + g_mul(k).sec().hex() for k in (11, 22, 33)) + "53ae"
    rq = request([coin(1, 30_000, "p2sh", redeem_script=redeem.hex()),
                  coin(2, 30_000, "p2wsh", witness_script=ws),
                  coin(3, 30_000, "p2tr", taproot_internal_key=g_mul(44).xonly().hex())], [80_000], 2)
    rq["change_to"]["key_origins"] = [{"pubkey": g_mul(55).sec().hex(), "fingerprint": "deadbeef", "path": "m/84h/1h/0h/1/5"}]
    plan = check_plan(rq, build(rq))
    p = PSBT.from_base64(plan["psbt"])
    by_kind = {s["kind"]: m for s, m in zip(plan["spend"], p.inputs)}
    assert bytes([PSBT_IN_REDEEM_SCRIPT]) in by_kind["p2sh-p2wpkh"]
    assert bytes([PSBT_IN_WITNESS_SCRIPT]) in by_kind["p2wsh-multi"]
    assert bytes([PSBT_IN_TAP_INTERNAL_KEY]) in by_kind["p2tr"]
    assert any(k[0] == PSBT_OUT_BIP32_DERIVATION for k in p.outputs[-1])


def test_p2sh_without_script_is_estimated():
    rq = request([coin(1, 100_000, "p2sh", kind="")], [50_000], 2)
    assert "input-size-estimated" in notes(check_plan(rq, build(rq)))


# ---------------- not enough money, too many coins ----------------

def test_insufficient_funds():
    with pytest.raises(BuildError) as e:
        build(one_coin(50_100, 50_000))
    assert e.value.reason == "insufficient-funds" and "50100" in e.value.detail
    assert build_safe(request([10_000] * 5, [60_000]))["reason"] == "insufficient-funds"


def test_too_many_coins():
    rq = request([20_000] * 4, [50_000], 1, max_coins=2)
    assert build_safe(rq)["reason"] == "too-many-coins"
    rq["max_coins"] = 3
    assert len(check_plan(rq, build(rq))["spend"]) == 3


# ---------------- large coin sets ----------------

@pytest.mark.parametrize("seed", [1, 2, 3])
def test_large_coin_set(seed):
    rnd = random.Random(seed)
    coins = [(rnd.randrange(1_000, 200_000), rnd.choice(["p2wpkh", "p2tr", "p2pkh", "p2sh"])) for _ in range(400)]
    rq = request(coins, [rnd.randrange(500_000, 3_000_000) for _ in range(3)], rnd.choice([1, 3, 12.5]), max_coins=60)
    t0 = time.time()
    plan = check_plan(rq, build(rq))
    assert time.time() - t0 < 20
    assert 1 <= len(plan["spend"]) <= 60


def test_many_small_coins_consolidate():
    rq = request([3_000] * 200, [250_000], 1)
    plan = check_plan(rq, build(rq))
    assert len(plan["spend"]) >= 84   # each 3,000-sat p2wpkh coin is worth about 2,932 after its own fee


# ---------------- request validation ----------------

@pytest.mark.parametrize("mutate,reason", [
    (lambda r: r.update(coins="x"), "bad-request"),
    (lambda r: r.update(coins=[]), "bad-request"),
    (lambda r: r["coins"][0].update(outpoint="zz:0"), "bad-request"),
    (lambda r: r["coins"][0].update(outpoint="00" * 32), "bad-request"),
    (lambda r: r["coins"][0].update(amount=-5), "bad-request"),
    (lambda r: r["coins"][0].update(amount=True), "bad-request"),
    (lambda r: r["coins"].append(dict(r["coins"][0])), "bad-request"),
    (lambda r: r.update(feerate=0), "bad-request"),
    (lambda r: r.update(feerate="5"), "bad-request"),
    (lambda r: r.update(replaceable="yes"), "bad-request"),
    (lambda r: r.update(chain="mainnet"), "bad-request"),
    (lambda r: r.update(tip_height=500_000_000), "bad-request"),
    (lambda r: r.update(max_coins=0), "bad-request"),
    (lambda r: r.pop("change_to"), "bad-request"),
    (lambda r: r.update(send=[{"amount": 1000}]), "bad-request"),
    (lambda r: r["send"][0].update(script=""), "bad-script"),
    (lambda r: r["send"][0].pop("script") and r["send"][0].update(to="bcrt1qnotanaddress"), "bad-address"),
    (lambda r: r["send"][0].pop("script") and r["send"][0].update(to="bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), "bad-address"),
    (lambda r: r["coins"][0].update(script="6a00"), "unsupported-coin"),
    (lambda r: r["change_to"].update(key_origins=[{"pubkey": "02", "fingerprint": "00", "path": "m"}]), "bad-request"),
])
def test_structured_errors(mutate, reason):
    rq = one_coin(100_000, 70_000)
    mutate(rq)
    r = build_safe(rq)
    assert r["status"] == "error" and r["reason"] == reason and r["detail"]


def test_does_not_mutate_request():
    rq = request([100_000, 40_000], [90_000, 20_000], 3, tip_height=900)
    snapshot = copy.deepcopy(rq)
    build(rq)
    assert rq == snapshot


# ---------------- pieces ----------------

@pytest.mark.parametrize("rbf,locktime,height,seq,lt", [
    (False, None, None, 0xFFFFFFFF, 0),
    (False, 850_000, None, 0xFFFFFFFE, 850_000),
    (True, None, 860_000, 0xFFFFFFFD, 860_000),
    (True, 870_000, 860_000, 0xFFFFFFFD, 870_000),
    (True, None, None, 0xFFFFFFFD, 0),
    (False, None, 860_000, 0xFFFFFFFF, 0),
])
def test_sequence_and_locktime(rbf, locktime, height, seq, lt):
    assert sequence_and_locktime(rbf, locktime, height) == (seq, lt)


def test_weight_counts_segwit_marker_once():
    a = Utxo("00" * 32, 0, 1, "p2wpkh")
    b = Utxo("11" * 32, 0, 1, "p2pkh")
    out = bytes(22)
    assert tx_weight([b], [out]) == 40 + 592 + 124            # legacy only: no marker
    assert tx_weight([a, b], [out]) == 40 + 272 + 592 + 124 + 2
