"""Core's raw block storage (chainlens/blockfiles.py), checked on real mainnet block 900000
written out as blk/rev files the way Core stores them, scrambled with an XOR key."""

import gzip
import os
import struct

import pytest

from chainlens.block import compress_amount, write_core_varint, xor_bytes
from chainlens.blockfiles import BlockFileError, analyze_block_files
from chainlens.serialize import encode_varint
from keyforge.hashes import hash256

DATA = os.path.join(os.path.dirname(__file__), "..", "data")
MAGIC = bytes.fromhex("f9beb4d9")

needs_block = pytest.mark.skipif(not os.path.exists(os.path.join(DATA, "block_900000.prevouts.json.gz")),
                                 reason="run tools/fetch_block.py 900000 first")


def _undo_record(block, prevouts):
    """Write CBlockUndo the way Core does (heights are made up: they do not affect the parse)."""
    body = encode_varint(len(block.txs) - 1)
    for tx in block.txs[1:]:
        coins = prevouts[tx.txid()]
        body += encode_varint(len(coins))
        for out in coins:
            body += write_core_varint(2 * 1) + write_core_varint(0) + write_core_varint(compress_amount(out.value))
            body += write_core_varint(len(out.script_pubkey) + 6) + out.script_pubkey
    return body


@pytest.fixture(scope="module")
def block_files():
    from chainlens.realdata import load_block
    block, prevouts, _ = load_block(900000)
    with gzip.open(os.path.join(DATA, "block_900000.raw.gz")) as f:
        raw = f.read()
    undo = _undo_record(block, prevouts)
    key = bytes(range(1, 9))
    blk = MAGIC + struct.pack("<I", len(raw)) + raw
    rev = MAGIC + struct.pack("<I", len(undo)) + undo + hash256(block.header.prev_hash + undo)
    return block, blk, rev, key


@needs_block
def test_real_block_from_xored_files(block_files):
    block, blk, rev, key = block_files
    [rep] = analyze_block_files(xor_bytes(blk, key), xor_bytes(rev, key), key)
    assert rep["hash"] == "000000000000000000010538edbfd2d5b809a33dd83f284aeea41c6d0d96968a"
    assert rep["tx_count"] == 1562 and rep["height"] == 900000
    assert rep["total_fees"] == 1_791_835
    assert rep["coinbase_value"] == 312_500_000 + 1_791_835
    assert rep["merkle_valid"] and rep["witness_commitment"] == "valid"
    assert sum(rep["output_types"].values()) == sum(len(t.outputs) for t in block.txs)
    assert len(rep["transactions"]) == 1562 and rep["transactions"][0]["coinbase"]
    assert sum(t["fee"] for t in rep["transactions"][1:]) == rep["total_fees"]
    assert rep["weight"] == 4 * (80 + 3) + sum(t.weight() for t in block.txs)  # 1562 txs: 3-byte count


@needs_block
def test_merkle_mismatch(block_files):
    block, blk, rev, key = block_files
    bad = bytearray(blk)
    bad[8 + 36] ^= 1  # flip a bit of the header's merkle root
    with pytest.raises(BlockFileError) as e:
        analyze_block_files(bytes(bad), rev, b"")
    assert e.value.kind == "merkle-mismatch"


@needs_block
def test_wrong_undo(block_files):
    block, blk, rev, key = block_files
    bad = bytearray(rev)
    bad[-1] ^= 1  # checksum no longer commits to this block's parent
    with pytest.raises(BlockFileError) as e:
        analyze_block_files(blk, bytes(bad), b"")
    assert e.value.kind == "undo-not-found"


def test_garbage_files_are_reported():
    with pytest.raises(BlockFileError) as e:
        analyze_block_files(MAGIC + struct.pack("<I", 100) + b"\x00" * 10, b"", b"")
    assert e.value.kind == "bad-block-file"
