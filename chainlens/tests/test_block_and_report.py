"""Block parsing, Core's on-disk formats, and the transaction report.

Real data: mainnet block 900000
(hash 000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a),
fetched read-only from https://mempool.space/api by tools/fetch_block.py.
Amount compression pairs: bitcoin/bitcoin b391b5ce src/test/compress_tests.cpp.
"""

import gzip
import os
import struct

import pytest

from keyforge.address import p2pkh_script, p2sh_script
from keyforge.secp256k1 import g_mul
from chainlens.analyze import analyze, op_return_payload, output_type, relative_timelock
from chainlens.block import (Block, BlockHeader, bip34_height, check_block, compress_amount,
                             decompress_amount, iter_blk_file, iter_rev_file, merkle_root,
                             parse_block_undo, read_core_varint, write_core_varint, xor_bytes)
from chainlens.script import parse_asm
from chainlens.serialize import ByteReader, encode_varint
from chainlens.tx import Tx, TxIn, TxOut

DATA = os.path.join(os.path.dirname(__file__), "..", "data")
RAW_900000 = os.path.join(DATA, "block_900000.raw.gz")
HASH_900000 = "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a"
needs_block = pytest.mark.skipif(not os.path.exists(RAW_900000), reason="run tools/fetch_block.py 900000")


def _raw_block():
    with gzip.open(RAW_900000, "rb") as f:
        return f.read()


@needs_block
def test_real_block_900000_structure():
    block = Block.parse(_raw_block())
    res = check_block(block)
    assert res["hash"] == HASH_900000
    assert res["pow_valid"] and res["merkle_valid"]
    assert res["first_tx_coinbase"] and not res["other_coinbase"]
    assert res["bip34_height"] == 900000
    assert res["witness_commitment"] == "valid"
    assert res["weight"] <= 4_000_000
    # Serialization round trip of every transaction.
    raw = _raw_block()
    assert block.header.serialize() + encode_varint(len(block.txs)) + b"".join(t.serialize() for t in block.txs) == raw


@needs_block
def test_blk_file_with_xor_key():
    raw = _raw_block()
    record = bytes.fromhex("f9beb4d9") + struct.pack("<I", len(raw)) + raw
    blk = record + record + b"\x00" * 64  # two blocks then zero padding
    key = bytes.fromhex("0123456789abcdef")
    obfuscated = xor_bytes(blk, key)
    blocks = [Block.parse(b).hash() for _, b in iter_blk_file(obfuscated, key)]
    assert blocks == [HASH_900000, HASH_900000]


def test_amount_compression_core_pairs():
    coin, cent = 100_000_000, 1_000_000
    pairs = [(0, 0x0), (1, 0x1), (cent, 0x7), (coin, 0x9), (50 * coin, 0x32), (21_000_000 * coin, 0x1406F40)]
    for dec, enc in pairs:
        assert compress_amount(dec) == enc
        assert decompress_amount(enc) == dec
    for i in range(1, 100000):
        assert decompress_amount(compress_amount(i)) == i


def test_core_varint_roundtrip():
    for n in [0, 1, 127, 128, 255, 256, 16383, 16384, 2 ** 32, 2 ** 50]:
        assert read_core_varint(ByteReader(write_core_varint(n))) == n
    assert write_core_varint(128) == bytes([0x80, 0x00])  # serialize.h comment example


def _compress_script(spk: bytes) -> bytes:
    """Test-side encoder for the undo script compression (inverse of decompress_script)."""
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14":
        return b"\x00" + spk[3:23]
    if len(spk) == 23 and spk[:2] == b"\xa9\x14":
        return b"\x01" + spk[2:22]
    if len(spk) == 35 and spk[0] == 33 and spk[1] in (2, 3):
        return bytes([spk[1]]) + spk[2:34]
    if len(spk) == 67 and spk[0] == 65 and spk[1] == 4:
        return bytes([4 | (spk[65] & 1)]) + spk[2:34]
    return write_core_varint(len(spk) + 6) + spk


def test_undo_record_decoding():
    pub = g_mul(12345)
    coins = [
        (TxOut(50 * 10 ** 8, p2pkh_script(b"\x11" * 20)), 100, True),
        (TxOut(12345, p2sh_script(b"\x22" * 20)), 800000, False),
        (TxOut(777, b"\x21" + pub.sec(True) + b"\xac"), 5, False),
        (TxOut(888, b"\x41" + pub.sec(False) + b"\xac"), 6, False),
        (TxOut(999, b"\x00\x14" + b"\x33" * 20), 900000, False),
    ]
    body = encode_varint(2)
    for group in (coins[:2], coins[2:]):
        body += encode_varint(len(group))
        for out, h, cb in group:
            body += write_core_varint(h * 2 + cb) + (b"\x00" if h > 0 else b"")
            body += write_core_varint(compress_amount(out.value)) + _compress_script(out.script_pubkey)
    undo = parse_block_undo(body)
    assert [[c for c in grp] for grp in undo] == [coins[:2], coins[2:]]
    rev = bytes.fromhex("f9beb4d9") + struct.pack("<I", len(body)) + body + b"\xaa" * 32
    (_, got, chk), = list(iter_rev_file(rev))
    assert got == body and chk == b"\xaa" * 32


def test_merkle_root_odd_count():
    a, b, c = (bytes([i]) * 32 for i in (1, 2, 3))
    from keyforge.hashes import hash256
    assert merkle_root([a]) == a
    assert merkle_root([a, b, c]) == hash256(hash256(a + b) + hash256(c + c))


def test_header_target_and_bip34():
    h = BlockHeader(1, b"\x00" * 32, b"\x00" * 32, 0, 0x1D00FFFF, 0)
    assert h.target() == 0xFFFF * 2 ** (8 * (0x1D - 3))
    cb = Tx(1, [TxIn(b"\x00" * 32, 0xFFFFFFFF, parse_asm("900000 0x04deadbeef"))], [TxOut(0, b"")])
    assert bip34_height(cb) == 900000


# ---------------- report ----------------

def test_report_fields_and_warnings():
    spk_in = b"\x00\x14" + b"\x44" * 20
    tx = Tx(2, [TxIn(b"\x55" * 32, 1, b"", 0x00400010)],
            [TxOut(400, p2pkh_script(b"\x66" * 20)), TxOut(0, parse_asm("RETURN 'hello_chain'")),
             TxOut(90_000, b"\x51\x20" + b"\x77" * 32)], 850000)
    rep = analyze(tx, [TxOut(100_000, spk_in)], verify=True)
    assert rep["fee"] == 100_000 - 90_400
    assert rep["vbytes"] == tx.vsize() and rep["weight"] == tx.weight()
    assert rep["rbf_signaling"] is True
    assert rep["locktime"] == {"type": "block_height", "value": 850000, "enforced": True}
    assert rep["inputs"][0]["relative_timelock"] == {"type": "time", "seconds": 16 * 512}
    assert [o["type"] for o in rep["outputs"]] == ["p2pkh", "op_return", "p2tr"]
    assert rep["outputs"][1]["op_return_text"] == "hello_chain"
    assert any(w.startswith("DUST_OUTPUT: output 0") for w in rep["warnings"])
    assert rep["script_verification"][0]["valid"] is False  # no witness, so it cannot verify
    assert rep["outputs"][2]["address"].startswith("bc1p")


def test_relative_timelock_rules():
    assert relative_timelock(10, 2) == {"type": "blocks", "blocks": 10}
    assert relative_timelock(10, 1) is None  # BIP68 needs version 2
    assert relative_timelock(0xFFFFFFFE, 2) is None  # disable bit set


def test_output_types():
    assert output_type(parse_asm("2 0x21 0x" + g_mul(1).sec().hex() + " 0x21 0x" + g_mul(2).sec().hex() + " 2 CHECKMULTISIG")) == "multisig"
    assert output_type(bytes.fromhex("51024e73")) == "p2a"
    assert op_return_payload(parse_asm("RETURN 0x02 0xabcd 0x01 0xef")) == bytes.fromhex("abcdef")


@needs_block
def test_report_on_every_tx_of_real_block():
    """The report runs on all transactions of block 900000 without errors (no prevouts)."""
    block = Block.parse(_raw_block())
    for tx in block.txs:
        rep = analyze(tx, None)
        assert rep["txid"] == tx.txid()


@needs_block
def test_every_input_of_block_900000_verifies():
    """All 4386 inputs of a real mainnet block pass our interpreter with consensus flags,
    and coinbase output = 3.125 BTC subsidy + the fees we compute from the spent outputs."""
    from chainlens.realdata import verify_block
    stats = verify_block(900000)
    assert stats["inputs_verified"] == 4386 and stats["inputs_failed"] == 0
    assert stats["coinbase_out"] == 312_500_000 + stats["total_fees"]
    assert stats["input_types"]["p2tr-scriptpath"] > 0 and stats["input_types"]["p2sh-p2wsh"] > 0
