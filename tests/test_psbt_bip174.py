"""PSBT against every BIP174 test vector.

Source: bitcoin/bips 0920e60638546bbb982dd5f2b7ad21a9f4617ea6, bip-0174.mediawiki, "Test Vectors":
  20 invalid PSBTs, 10 valid PSBTs, 4 PSBTs that must fail the signer checks, and the
  full role workflow (creator, updater, sighash updater, two signers, combiner,
  finalizer, extractor) plus the two combiner examples.
Keys in that section are published BIP test keys (testnet), never real funds.
"""

import base64
import os
import re

import pytest

from keyforge.address import decode_wif
from keyforge.bip32 import ExtendedKey, parse_path
from keyforge.secp256k1 import g_mul
from coinsmith.psbt import PSBT, PSBTError
from chainlens.tx import Tx, TxIn, TxOut

with open(os.path.join(os.path.dirname(__file__), "..", "vectors", "bip-0174.mediawiki"), encoding="utf-8") as f:
    TEXT = f.read().split("==Test Vectors==", 1)[1].split("==Rationale==", 1)[0]


def _cases(section):
    return re.findall(r"\* Case: ([^\n]+)\n\*\* Bytes in Hex: <pre>([0-9a-f]+)</pre>\n\*\* Base64 String: <pre>([^<]+)</pre>", section)


INVALID = _cases(TEXT.split("The following are invalid PSBTs:")[1].split("The following are valid PSBTs:")[0])
VALID = _cases(TEXT.split("The following are valid PSBTs:")[1].split("Fails Signer checks")[0])
SIGNER_FAIL = _cases(TEXT.split("Fails Signer checks")[1].split("The private keys in the tests below")[0])


def test_counts():
    assert (len(INVALID), len(VALID), len(SIGNER_FAIL)) == (20, 10, 4)


@pytest.mark.parametrize("name,hexdata,b64", INVALID, ids=[c[0][:50] for c in INVALID])
def test_invalid(name, hexdata, b64):
    assert base64.b64decode(b64).hex() == hexdata
    with pytest.raises(PSBTError):
        PSBT.parse(bytes.fromhex(hexdata))


@pytest.mark.parametrize("name,hexdata,b64", VALID, ids=[c[0][:50] for c in VALID])
def test_valid_roundtrip(name, hexdata, b64):
    p = PSBT.from_base64(b64)
    assert p.serialize().hex() == hexdata
    assert p.to_base64() == b64


@pytest.mark.parametrize("name,hexdata,b64", SIGNER_FAIL, ids=[c[0][:50] for c in SIGNER_FAIL])
def test_signer_checks(name, hexdata, b64):
    p = PSBT.parse(bytes.fromhex(hexdata))  # parses fine
    some_key = {g_mul(1).sec(): 1}
    with pytest.raises(PSBTError):
        p.sign(some_key)


# ---------------- the role workflow ----------------

FLOW = TEXT.split("The private keys in the tests below")[1]
PSBTS = re.findall(r"Bytes in Hex: <pre>([0-9a-f]+)</pre>", FLOW)
TPRV = re.search(r"Extended Private Key: <pre>(\w+)</pre>", FLOW).group(1)
ROOT = ExtendedKey.parse(TPRV)


def _tt_after(marker, stop):
    part = FLOW.split(marker, 1)[1].split(stop, 1)[0]
    return re.findall(r"<tt>([^<]+)</tt>", part)


def _creator_tx():
    outs = re.findall(r"scriptPubKey: <tt>([0-9a-f]+)</tt>, Amount: <tt>([0-9.]+)</tt>", FLOW)
    ins = re.findall(r"TXID: <tt>([0-9a-f]+)</tt>, Index: <tt>(\d+)</tt>", FLOW)
    inputs = [TxIn(bytes.fromhex(t)[::-1], int(n)) for t, n in ins]
    outputs = [TxOut(int(round(float(a) * 1e8)), bytes.fromhex(s)) for s, a in outs]
    return Tx(2, inputs, outputs, 0)


def test_creator():
    p = PSBT.from_unsigned_tx(_creator_tx())
    assert p.serialize().hex() == PSBTS[0]


def _updated():
    p = PSBT.parse(bytes.fromhex(PSBTS[0]))
    section = FLOW.split("an updater with only the following:", 1)[1].split("Must create this PSBT", 1)[0]
    redeem = re.findall(r"<tt>([0-9a-f]+)</tt>", section.split("* Witness Scripts:")[0])
    wit = re.findall(r"<tt>([0-9a-f]+)</tt>", section.split("* Witness Scripts:")[1].split("* Previous Transactions:")[0])
    prev = re.findall(r"<pre>([0-9a-f]+)</pre>", section)
    keys = re.findall(r"Key: <tt>([0-9a-f]+)</tt>, Derivation Path: <tt>([^<]+)</tt>", section)
    p.update(prev_txs=[Tx.from_hex(t) for t in prev], redeem_scripts=[bytes.fromhex(s) for s in redeem],
             witness_scripts=[bytes.fromhex(s) for s in wit],
             key_paths={bytes.fromhex(k): parse_path(path) for k, path in keys}, fingerprint=ROOT.fingerprint)
    return p


def test_updater():
    assert _updated().serialize().hex() == PSBTS[1]


def test_sighash_updater():
    p = _updated()
    for i in range(len(p.inputs)):
        p.set_sighash(i, 1)
    assert p.serialize().hex() == PSBTS[2]


def _signer_keys(marker):
    part = FLOW.split(marker, 1)[1].split("must create this PSBT", 1)[0]
    wifs = re.findall(r"<tt>(c\w+)</tt> \(<tt>([^<]+)</tt>\)", part)
    keys = {}
    for wif, path in wifs:
        sk, _ = decode_wif(wif, "test")
        k = int.from_bytes(sk, "big")
        assert ROOT.derive(path).seckey == k  # the WIFs really are m/0'/0'/n'
        keys[g_mul(k).sec()] = k
    return keys


@pytest.mark.parametrize("which,marker", [(3, "and uses RFC6979 for nonce generation and has the following keys:"),
                                          (4, "a signer with the following keys:")])
def test_signers(which, marker):
    p = PSBT.parse(bytes.fromhex(PSBTS[2]))
    p.sign(_signer_keys(marker))
    assert p.serialize().hex() == PSBTS[which]


def test_combiner_order_independent():
    a, b = PSBT.parse(bytes.fromhex(PSBTS[3])), PSBT.parse(bytes.fromhex(PSBTS[4]))
    assert PSBT.combine([a, b]).serialize().hex() == PSBTS[5]
    assert PSBT.combine([b, a]).serialize().hex() == PSBTS[5]


def test_finalizer_and_extractor():
    p = PSBT.parse(bytes.fromhex(PSBTS[5]))
    assert p.finalize()
    assert p.serialize().hex() == PSBTS[6]
    tx_hex = re.search(r"transaction extractor must create this Bitcoin transaction:\s*\n\s*\* Bytes in Hex: <pre>([0-9a-f]+)</pre>", FLOW).group(1)
    assert p.extract().hex() == tx_hex


def test_extracted_tx_verifies():
    """The extracted transaction passes our own script interpreter (chainlens)."""
    from chainlens.interpreter import verify_tx
    p = PSBT.parse(bytes.fromhex(PSBTS[6]))
    spent = [p.spent_output(i) for i in range(len(p.inputs))]
    assert all(err is None for _, err in verify_tx(p.extract(), spent))


def test_combiner_unknown_pairs():
    a, b, want = PSBTS[8], PSBTS[9], PSBTS[10]
    assert PSBT.combine([PSBT.parse(bytes.fromhex(a)), PSBT.parse(bytes.fromhex(b))]).serialize().hex() == want


def test_combiner_two_more():
    a, b, want = PSBTS[11], PSBTS[12], PSBTS[13]
    assert PSBT.combine([PSBT.parse(bytes.fromhex(a)), PSBT.parse(bytes.fromhex(b))]).serialize().hex() == want
