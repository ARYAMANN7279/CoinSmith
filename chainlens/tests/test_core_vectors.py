"""chainlens against Bitcoin Core's consensus test vectors.

Sources (bitcoin/bitcoin b391b5ce5bf1c019654acbb9e1c0074e82cebad2, src/test/data/):
  script_tests.json  1284 scriptSig/scriptPubKey/witness cases with flags and expected error
  tx_valid.json      transactions that must verify (flags field = flags to EXCLUDE)
  tx_invalid.json    transactions that must fail with the listed flags
  sighash.json       500 legacy signature hashes over random transactions and scripts
The harness rebuilds Core's test transactions the same way script_tests.cpp and
transaction_tests.cpp do.
"""

import json
import os
from decimal import Decimal

import pytest

from keyforge.secp256k1 import G
from chainlens import interpreter as itp
from chainlens.interpreter import ALL_FLAGS, F, ScriptError, TxChecker, parse_flags, verify_script
from chainlens.script import parse_asm, push_data
from chainlens.sighash import PrecomputedData, legacy_sighash
from chainlens.taproot import LEAF_TAPSCRIPT, control_block, tapleaf_hash, taproot_output_key
from chainlens.tx import Tx, TxIn, TxOut, check_transaction

V = os.path.join(os.path.dirname(__file__), "..", "vectors")


def _load(name):
    with open(os.path.join(V, name)) as f:
        return json.load(f)


# ---------------- script_tests.json ----------------

def _credit_spend(script_pubkey, script_sig, witness, amount):
    credit = Tx(1, [TxIn(b"\x00" * 32, 0xFFFFFFFF, b"\x00\x00", 0xFFFFFFFF)],
                [TxOut(amount, script_pubkey)], 0)
    spend = Tx(1, [TxIn(bytes.fromhex(credit.txid())[::-1], 0, script_sig, 0xFFFFFFFF, witness)],
               [TxOut(amount, b"")], 0)
    return credit, spend


def _script_cases():
    cases = []
    for i, t in enumerate(_load("script_tests.json")):
        if len(t) == 1:
            continue  # comment line
        cases.append((i, t))
    return cases


SCRIPT_CASES = _script_cases()
INTERNAL_KEY = G.xonly()  # Core uses key0 = private key 1 for #CONTROLBLOCK#


def _build_script_case(t):
    pos = 0
    witness, amount = [], 0
    leaf_script = None
    if isinstance(t[0], list):
        for el in t[0][:-1]:
            if el.startswith("#SCRIPT#"):
                leaf_script = parse_asm(el[len("#SCRIPT#"):])
                witness.append(leaf_script)
            elif el == "#CONTROLBLOCK#":
                root = tapleaf_hash(leaf_script)
                witness.append(control_block(INTERNAL_KEY, root, LEAF_TAPSCRIPT, []))
            else:
                witness.append(bytes.fromhex(el))
        amount = int(Decimal(str(t[0][-1])) * 100_000_000)
        pos = 1
    sig = parse_asm(t[pos])
    if t[pos + 1] == "0x51 0x20 #TAPROOTOUTPUT#":
        spk = bytes([0x51, 0x20]) + taproot_output_key(INTERNAL_KEY, tapleaf_hash(leaf_script))
    else:
        spk = parse_asm(t[pos + 1])
    flags = parse_flags(t[pos + 2])
    expected = t[pos + 3]
    return sig, spk, witness, amount, flags, expected


def _run_script(sig, spk, witness, amount, flags):
    credit, spend = _credit_spend(spk, sig, witness, amount)
    pre = PrecomputedData(spend, [credit.outputs[0]])
    try:
        verify_script(sig, spk, witness, flags, TxChecker(spend, 0, amount, pre))
        return "OK"
    except ScriptError as e:
        return e.code


ERROR_ALIASES = {"SIG_NULLFAIL": "NULLFAIL"}


@pytest.mark.parametrize("idx,t", SCRIPT_CASES, ids=[f"script{i}" for i, _ in SCRIPT_CASES])
def test_script_json(idx, t):
    sig, spk, witness, amount, flags, expected = _build_script_case(t)
    got = _run_script(sig, spk, witness, amount, flags)
    assert (got == "OK") == (expected == "OK"), f"expected {expected}, got {got}"
    assert ERROR_ALIASES.get(got, got) == expected


# ---------------- tx_valid.json / tx_invalid.json ----------------

def _tx_cases(name):
    out = []
    for i, t in enumerate(_load(name)):
        if isinstance(t[0], list):
            out.append((i, t))
    return out


def _prevouts(t, tx):
    spk, amt = {}, {}
    for inp in t[0]:
        n = inp[1] & 0xFFFFFFFF
        key = (bytes.fromhex(inp[0])[::-1], n)
        spk[key] = parse_asm(inp[2])
        if len(inp) == 4:
            amt[key] = inp[3]
    spent = [TxOut(amt.get((i.prev_txid, i.vout), 0), spk[(i.prev_txid, i.vout)]) for i in tx.inputs]
    return spent


def _trim(flags):
    if not flags & F["P2SH"]:
        flags &= ~F["WITNESS"]
    if not flags & F["WITNESS"]:
        flags &= ~F["CLEANSTACK"]
    return flags


def _tx_ok(tx, spent, flags):
    pre = PrecomputedData(tx, spent)
    for i in range(len(tx.inputs)):
        try:
            verify_script(tx.inputs[i].script_sig, spent[i].script_pubkey, tx.inputs[i].witness,
                          flags, TxChecker(tx, i, spent[i].value, pre))
        except ScriptError:
            return False
    return True


TX_VALID = _tx_cases("tx_valid.json")
TX_INVALID = _tx_cases("tx_invalid.json")


@pytest.mark.parametrize("idx,t", TX_VALID, ids=[f"txvalid{i}" for i, _ in TX_VALID])
def test_tx_valid(idx, t):
    tx = Tx.from_hex(t[1])
    check_transaction(tx)
    spent = _prevouts(t, tx)
    excluded = parse_flags(t[2])
    assert _tx_ok(tx, spent, ALL_FLAGS & ~excluded)
    # Removing any single flag must not make it fail.
    for f in F.values():
        assert _tx_ok(tx, spent, _trim(ALL_FLAGS & ~(excluded | f)))
    # The excluded set is minimal: putting back any one excluded flag must make it fail.
    for f in F.values():
        fewer = _trim(excluded & ~f)
        if fewer != excluded:
            assert not _tx_ok(tx, spent, ALL_FLAGS & ~fewer)


@pytest.mark.parametrize("idx,t", TX_INVALID, ids=[f"txinvalid{i}" for i, _ in TX_INVALID])
def test_tx_invalid(idx, t):
    try:
        tx = Tx.from_hex(t[1])
        check_transaction(tx)
    except ValueError:
        assert t[2] == "BADTX"
        return
    assert t[2] != "BADTX", "expected CheckTransaction to fail"
    spent = _prevouts(t, tx)
    flags = parse_flags(t[2])
    assert not _tx_ok(tx, spent, flags)
    # Removing any one of the listed flags must make it pass (the list is minimal).
    for f in F.values():
        fewer = _trim(flags & ~f)
        if fewer != flags:
            assert _tx_ok(tx, spent, fewer)


# ---------------- sighash.json ----------------

SIGHASH = [t for t in _load("sighash.json") if len(t) == 5]


@pytest.mark.parametrize("raw,script,n_in,hash_type,expected", SIGHASH)
def test_legacy_sighash(raw, script, n_in, hash_type, expected):
    tx = Tx.parse(bytes.fromhex(raw))
    got = legacy_sighash(tx, n_in, bytes.fromhex(script), hash_type)
    assert got[::-1].hex() == expected  # Core prints uint256 reversed


def test_counts():
    assert len(SCRIPT_CASES) == 1284
    assert (len(TX_VALID), len(TX_INVALID), len(SIGHASH)) == (122, 98, 500)
