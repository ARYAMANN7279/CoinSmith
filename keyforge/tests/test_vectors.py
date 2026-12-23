"""keyforge against official vectors.

Sources (pinned commits, see vectors/SOURCES.md):
  bitcoin/bips 0920e606: bip-0340/test-vectors.csv, bip-0032.mediawiki,
                         bip-0173.mediawiki, bip-0350.mediawiki
  bitcoin/bitcoin b391b5ce: src/test/data/base58_encode_decode.json,
                            key_io_valid.json, key_io_invalid.json
  trezor/python-mnemonic b57a5ad7: vectors.json (the BIP39 reference vectors)
"""

import csv
import json
import os
import re

import pytest

from keyforge import address, base58, bech32, bip39, ecdsa, schnorr
from keyforge.bip32 import ExtendedKey
from keyforge.hashes import hash160, sha256
from keyforge.ripemd160 import ripemd160 as pure_ripemd160
from keyforge.secp256k1 import G, N, Point, g_mul

V = os.path.join(os.path.dirname(__file__), "..", "vectors")


def _read(name):
    with open(os.path.join(V, name), encoding="utf-8") as f:
        return f.read()


# ---------------- BIP340 ----------------

def _bip340_rows():
    with open(os.path.join(V, "bip340-test-vectors.csv"), newline="") as f:
        return list(csv.DictReader(f))


@pytest.mark.parametrize("row", _bip340_rows(), ids=lambda r: "bip340-" + r["index"])
def test_bip340(row):
    pub = bytes.fromhex(row["public key"])
    msg = bytes.fromhex(row["message"])
    sig = bytes.fromhex(row["signature"])
    expected = row["verification result"] == "TRUE"
    if row["secret key"]:
        sk = bytes.fromhex(row["secret key"])
        assert schnorr.pubkey_from_seckey(sk) == pub
        assert schnorr.sign(sk, msg, bytes.fromhex(row["aux_rand"])) == sig
    assert schnorr.verify(pub, msg, sig) == expected


# ---------------- BIP32 ----------------

def _bip32_cases():
    text = _read("bip-0032.mediawiki")
    cases = []
    for block in re.split(r"===Test vector \d+===", text)[1:5]:
        seed = re.search(r"Seed \(hex\): ([0-9a-f]+)", block).group(1)
        chains = re.findall(r"\* Chain (m[^\n]*)\n\*\* ext pub: (\w+)\n\*\* ext prv: (\w+)", block)
        for path, xpub, xprv in chains:
            path = path.replace("<sub>H</sub>", "h").strip()
            cases.append((seed, path, xpub, xprv))
    return cases


BIP32_CASES = _bip32_cases()


def test_bip32_case_count():
    assert len(BIP32_CASES) == 17  # vectors 1..4 have 6 + 6 + 2 + 3 chains


@pytest.mark.parametrize("seed,path,xpub,xprv", BIP32_CASES)
def test_bip32_derivation(seed, path, xpub, xprv):
    k = ExtendedKey.from_seed(bytes.fromhex(seed)).derive(path)
    assert k.serialize() == xprv
    assert k.neuter().serialize() == xpub
    # Round trip through the parser.
    assert ExtendedKey.parse(xprv).serialize() == xprv
    assert ExtendedKey.parse(xpub).serialize() == xpub


def test_bip32_public_derivation_matches_private():
    # Non-hardened steps from an xpub must equal the private path (vector 1, m/0h/1/2h/2).
    root = ExtendedKey.from_seed(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    parent = root.derive("m/0h/1/2h")
    assert parent.neuter().derive("2/1000000000").serialize() == \
        parent.derive("2/1000000000").neuter().serialize()


def _bip32_invalid():
    block = _read("bip-0032.mediawiki").split("===Test vector 5===")[1]
    return re.findall(r"^\* (\w{100,})", block, re.M)


@pytest.mark.parametrize("bad", _bip32_invalid())
def test_bip32_invalid(bad):
    with pytest.raises(ValueError):
        ExtendedKey.parse(bad)


def test_bip32_invalid_count():
    assert len(_bip32_invalid()) == 16


# ---------------- BIP39 ----------------

def _bip39_cases():
    return json.loads(_read("bip39-trezor-vectors.json"))["english"]


@pytest.mark.parametrize("ent,words,seed,xprv", _bip39_cases())
def test_bip39(ent, words, seed, xprv):
    assert bip39.entropy_to_mnemonic(bytes.fromhex(ent)) == words
    assert bip39.mnemonic_to_entropy(words).hex() == ent
    s = bip39.mnemonic_to_seed(words, "TREZOR")
    assert s.hex() == seed
    assert ExtendedKey.from_seed(s).serialize() == xprv


def test_bip39_bad_checksum():
    with pytest.raises(ValueError):
        bip39.mnemonic_to_entropy("abandon " * 11 + "abandon")


# ---------------- BIP173 / BIP350 ----------------

def _section(text, start, end):
    return text.split(start, 1)[1].split(end, 1)[0]


def _tt(lines):
    return re.findall(r"^\* <tt>([^<]+)</tt>(?::? *<tt>([0-9a-f]+)</tt>)?", lines, re.M)


def _bech_valid(fname, start, end):
    return [s for s, _ in _tt(_section(_read(fname), start, end))]


BECH32_VALID = _bech_valid("bip-0173.mediawiki", "are valid Bech32:", "not valid Bech32")
BECH32M_VALID = _bech_valid("bip-0350.mediawiki", "are valid Bech32m:", "No string can be")


@pytest.mark.parametrize("s", BECH32_VALID)
def test_bech32_valid(s):
    hrp, data, spec = bech32.decode(s)
    assert spec == bech32.BECH32
    assert bech32.encode(hrp, data, spec) == s.lower()


@pytest.mark.parametrize("s", BECH32M_VALID)
def test_bech32m_valid(s):
    hrp, data, spec = bech32.decode(s)
    assert spec == bech32.BECH32M
    assert bech32.encode(hrp, data, spec) == s.lower()


def _bech_invalid(fname, start, end):
    """Invalid strings, including the ones written as 0xNN + <tt>...</tt>."""
    out = []
    for line in _section(_read(fname), start, end).splitlines():
        m = re.match(r"^\* (?:0x([0-9A-F]{2}) \+ )?<tt>([^<]+)</tt>(?: \+ 0x([0-9A-F]{2}))?:", line)
        if m:
            pre = chr(int(m.group(1), 16)) if m.group(1) else ""
            post = chr(int(m.group(3), 16)) if m.group(3) else ""
            out.append(pre + m.group(2) + post)
    return out


BECH32_INVALID = _bech_invalid("bip-0173.mediawiki", "not valid Bech32 (with reason", "The following list gives valid segwit")
BECH32M_INVALID = _bech_invalid("bip-0350.mediawiki", "not valid Bech32m (with reason", "===Test vectors for v0")


@pytest.mark.parametrize("s", BECH32_INVALID)
def test_bech32_invalid(s):
    with pytest.raises(ValueError):
        _, _, spec = bech32.decode(s)
        if spec != bech32.BECH32:
            raise ValueError("wrong variant")


@pytest.mark.parametrize("s", BECH32M_INVALID)
def test_bech32m_invalid(s):
    with pytest.raises(ValueError):
        _, _, spec = bech32.decode(s)
        if spec != bech32.BECH32M:
            raise ValueError("wrong variant")


SEGWIT_VALID = _tt(_section(_read("bip-0350.mediawiki"), "native segregated witness addresses===", "invalid segwit addresses"))
SEGWIT_INVALID = [s for s, _ in _tt(_section(_read("bip-0350.mediawiki"), "invalid segwit addresses and the reason", "==Reference"))]


@pytest.mark.parametrize("addr,spk", SEGWIT_VALID)
def test_segwit_address_valid(addr, spk):
    hrp = addr[:2].lower()
    ver, prog = bech32.decode_segwit(hrp, addr)
    assert address.witness_script(ver, prog).hex() == spk
    assert bech32.encode_segwit(hrp, ver, prog) == addr.lower()


@pytest.mark.parametrize("addr", SEGWIT_INVALID)
def test_segwit_address_invalid(addr):
    for hrp in ("bc", "tb"):
        with pytest.raises(ValueError):
            bech32.decode_segwit(hrp, addr)


def test_vector_counts():
    assert (len(BECH32_VALID), len(BECH32M_VALID)) == (7, 7)
    assert (len(BECH32_INVALID), len(BECH32M_INVALID)) == (12, 14)
    assert (len(SEGWIT_VALID), len(SEGWIT_INVALID)) == (8, 15)


# ---------------- Bitcoin Core: base58 and key_io ----------------

@pytest.mark.parametrize("hexdata,b58", json.loads(_read("base58_encode_decode.json")))
def test_base58(hexdata, b58):
    assert base58.encode(bytes.fromhex(hexdata)) == b58
    assert base58.decode(b58).hex() == hexdata.lower()


KEY_IO_VALID = json.loads(_read("key_io_valid.json"))


@pytest.mark.parametrize("s,payload,meta", KEY_IO_VALID, ids=[v[0][:20] for v in KEY_IO_VALID])
def test_key_io_valid(s, payload, meta):
    chain = meta["chain"]
    if meta["isPrivkey"]:
        key, compressed = address.decode_wif(s, chain)
        assert key.hex() == payload
        assert compressed == meta["isCompressed"]
        assert address.encode_wif(key, compressed, chain) == s
    else:
        assert address.address_to_script(s, chain).hex() == payload
        assert address.script_to_address(bytes.fromhex(payload), chain) == s
        if meta.get("tryCaseFlip"):
            assert address.address_to_script(s.swapcase(), chain).hex() == payload


@pytest.mark.parametrize("s", [v[0] for v in json.loads(_read("key_io_invalid.json"))])
def test_key_io_invalid(s):
    for chain in ("main", "test", "signet", "regtest"):
        with pytest.raises(ValueError):
            address.address_to_script(s, chain)
        with pytest.raises(ValueError):
            address.decode_wif(s, chain)


# ---------------- ECDSA, curve and hash sanity ----------------

def test_ripemd160_fallback_matches_hashlib():
    for msg in (b"", b"a", b"abc", b"message digest", b"x" * 1000):
        assert pure_ripemd160(msg) == hash160.__globals__["ripemd160"](msg)
    # RIPEMD-160 paper test vector.
    assert pure_ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"


def test_curve_basics():
    assert G.on_curve()
    assert (G * N).is_infinity
    assert g_mul(2) == G + G
    assert Point.parse(G.sec(False)) == G == Point.parse(G.sec(True))


def test_ecdsa_rfc6979_known_vector():
    # Widely used RFC6979/secp256k1 vector: key 1, message sha256("Satoshi Nakamoto").
    r, s = ecdsa.sign(1, sha256(b"Satoshi Nakamoto"))
    assert ecdsa.der_encode(r, s).hex() == (
        "3045022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
        "02202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5")


def test_ecdsa_sign_verify_der_roundtrip():
    for k in (1, 2, 12345, N - 1):
        msg = sha256(k.to_bytes(32, "big"))
        r, s = ecdsa.sign(k, msg)
        assert ecdsa.is_low_s(s)
        assert ecdsa.verify(g_mul(k), msg, r, s)
        assert not ecdsa.verify(g_mul(k), sha256(b"other"), r, s)
        assert ecdsa.der_decode(ecdsa.der_encode(r, s)) == (r, s)
