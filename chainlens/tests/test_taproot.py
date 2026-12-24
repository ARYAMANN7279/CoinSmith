"""Taproot against the BIP341 wallet vectors, plus tapscript spends signed here.

Source: bitcoin/bips 0920e60638546bbb982dd5f2b7ad21a9f4617ea6, bip-0341/wallet-test-vectors.json
  scriptPubKey section: 7 trees (internal key -> tweak, output key, address, control blocks)
  keyPathSpending: 1 transaction with 7 inputs (sigMsg, sigHash, signed witness)
"""

import json
import os

import pytest

from keyforge import address, schnorr
from keyforge.secp256k1 import g_mul
from chainlens.interpreter import CONSENSUS_FLAGS, verify_input, verify_tx
from chainlens.script import parse_asm, push_int
from chainlens.sighash import PrecomputedData, taproot_sighash, taproot_sigmsg
from chainlens.taproot import LEAF_TAPSCRIPT, build_tree, control_block, taptweak, tweak_pubkey, tweak_seckey
from chainlens.tx import Tx, TxIn, TxOut

with open(os.path.join(os.path.dirname(__file__), "..", "vectors", "bip341-wallet-test-vectors.json")) as f:
    VEC = json.load(f)


@pytest.mark.parametrize("case", VEC["scriptPubKey"], ids=lambda c: c["expected"]["bip350Address"][:16])
def test_scriptpubkey_construction(case):
    g, inter, exp = case["given"], case["intermediary"], case["expected"]
    internal = bytes.fromhex(g["internalPubkey"])
    root, leaves = build_tree(g["scriptTree"])
    assert (root.hex() if root else None) == inter["merkleRoot"]
    by_id = sorted(leaves, key=lambda x: x[0]["id"])
    if "leafHashes" in inter:
        assert [h.hex() for _, h, _ in by_id] == inter["leafHashes"]
    assert taptweak(internal, root).to_bytes(32, "big").hex() == inter["tweak"]
    out, _ = tweak_pubkey(internal, root)
    assert out.hex() == inter["tweakedPubkey"]
    spk = bytes([0x51, 0x20]) + out
    assert spk.hex() == exp["scriptPubKey"]
    assert address.script_to_address(spk, "main") == exp["bip350Address"]
    if "scriptPathControlBlocks" in exp:
        cbs = [control_block(internal, root, lf["leafVersion"], path).hex() for lf, _, path in by_id]
        assert cbs == exp["scriptPathControlBlocks"]


KP = VEC["keyPathSpending"][0]
KP_TX = Tx.from_hex(KP["given"]["rawUnsignedTx"])
KP_SPENT = [TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in KP["given"]["utxosSpent"]]


def test_keypath_precomputed_hashes():
    pre = PrecomputedData(KP_TX, KP_SPENT)
    inter = KP["intermediary"]
    assert pre.sha_amounts.hex() == inter["hashAmounts"]
    assert pre.sha_outputs.hex() == inter["hashOutputs"]
    assert pre.sha_prevouts.hex() == inter["hashPrevouts"]
    assert pre.sha_scriptpubkeys.hex() == inter["hashScriptPubkeys"]
    assert pre.sha_sequences.hex() == inter["hashSequences"]


@pytest.mark.parametrize("inp", KP["inputSpending"], ids=lambda i: f"input{i['given']['txinIndex']}")
def test_keypath_signing(inp):
    g, inter, exp = inp["given"], inp["intermediary"], inp["expected"]
    pre = PrecomputedData(KP_TX, KP_SPENT)
    idx, ht = g["txinIndex"], g["hashType"]
    root = bytes.fromhex(g["merkleRoot"]) if g["merkleRoot"] else b""
    sk = int(g["internalPrivkey"], 16)
    assert g_mul(sk).xonly().hex() == inter["internalPubkey"]
    tweaked = tweak_seckey(sk, root)
    assert tweaked.to_bytes(32, "big").hex() == inter["tweakedPrivkey"]
    assert taproot_sigmsg(KP_TX, idx, ht, pre).hex() == inter["sigMsg"]
    msg = taproot_sighash(KP_TX, idx, ht, pre)
    assert msg.hex() == inter["sigHash"]
    sig = schnorr.sign(tweaked.to_bytes(32, "big"), msg, b"\x00" * 32)
    if ht != 0:
        sig += bytes([ht])
    assert [sig.hex()] == exp["witness"]


def test_keypath_full_verification():
    """Insert the expected witnesses and verify the taproot inputs with the interpreter."""
    tx = Tx.from_hex(KP["given"]["rawUnsignedTx"])
    for inp in KP["inputSpending"]:
        tx.inputs[inp["given"]["txinIndex"]].witness = [bytes.fromhex(w) for w in inp["expected"]["witness"]]
    pre = PrecomputedData(tx, KP_SPENT)
    for inp in KP["inputSpending"]:
        verify_input(tx, inp["given"]["txinIndex"], KP_SPENT, CONSENSUS_FLAGS, pre)


# ---------------- tapscript spends built and signed here (BIP342) ----------------

K1, K2 = 0x1111, 0x2222  # throwaway test keys
INTERNAL = g_mul(0x3333).xonly()


def _spend(leaf_script, witness_fn, extra_leaf=None, amount=50_000):
    """Fund a P2TR output with a 1 or 2 leaf tree, spend leaf 0 with witness_fn(sighash)."""
    leaf = {"script": leaf_script.hex(), "leafVersion": LEAF_TAPSCRIPT}
    tree = leaf if extra_leaf is None else [leaf, {"script": extra_leaf.hex(), "leafVersion": LEAF_TAPSCRIPT}]
    root, leaves = build_tree(tree)
    out, _ = tweak_pubkey(INTERNAL, root)
    spent = [TxOut(amount, bytes([0x51, 0x20]) + out)]
    tx = Tx(2, [TxIn(b"\x11" * 32, 0, b"", 0xFFFFFFFD)], [TxOut(amount - 1000, b"\x00\x14" + b"\x22" * 20)], 0)
    _, lh, path = leaves[0]
    msg = taproot_sighash(tx, 0, 0, PrecomputedData(tx, spent), leaf_hash=lh)
    tx.inputs[0].witness = witness_fn(msg) + [leaf_script, control_block(INTERNAL, root, LEAF_TAPSCRIPT, path)]
    return verify_tx(tx, spent, CONSENSUS_FLAGS)[0][1]


def _sig(k, msg):
    return schnorr.sign(k.to_bytes(32, "big"), msg, b"\x01" * 32)


def test_tapscript_single_sig():
    script = bytes([32]) + g_mul(K1).xonly() + b"\xac"
    assert _spend(script, lambda m: [_sig(K1, m)]) is None
    assert _spend(script, lambda m: [_sig(K2, m)]) == "SCHNORR_SIG"


def test_tapscript_2of2_checksigadd_with_two_leaves():
    script = (bytes([32]) + g_mul(K1).xonly() + b"\xac" + bytes([32]) + g_mul(K2).xonly()
              + b"\xba" + push_int(2) + b"\x87")  # pk1 CHECKSIG pk2 CHECKSIGADD 2 EQUAL
    other = parse_asm("1")
    assert _spend(script, lambda m: [_sig(K2, m), _sig(K1, m)], other) is None
    assert _spend(script, lambda m: [b"", _sig(K1, m)], other) == "EVAL_FALSE"


def test_tapscript_rules():
    assert _spend(parse_asm("1 1 CHECKMULTISIG"), lambda m: []) == "TAPSCRIPT_CHECKMULTISIG"
    assert _spend(parse_asm("0x50"), lambda m: []) is None  # OP_SUCCESS80 makes the script succeed
    assert _spend(parse_asm("IF 1 ENDIF"), lambda m: [b"\x02"]) == "TAPSCRIPT_MINIMALIF"
