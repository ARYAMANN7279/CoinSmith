"""Read Bitcoin Core's raw block storage: blk*.dat, rev*.dat and xor.dat.

  analyze_block_files(blk, rev, xor_key)  -> one summary per block in the blk file

Each block is paired with its undo record from the rev file (the coins it spent),
so fees can be computed without a node. Every transaction gets the same report as
a single transaction (analyze.analyze), so the web page and the CLI show both the
same way.
"""

from typing import List

from .analyze import analyze, output_type
from .serialize import encode_varint
from .block import (Block, bip34_height, iter_blk_file, iter_rev_file, merkle_root, parse_block_undo,
                    undo_checksum_ok, witness_commitment_status)


class BlockFileError(ValueError):
    """A block or undo file that can not be used. `kind` is a short machine-readable tag."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def match_undos(blocks: List[Block], undos):
    """Pair each block with its undo record. rev files are not always in blk order, so pair by
    shape (tx count and per-tx input counts) and confirm with the undo checksum, which commits
    to the previous block hash. Returns one list of coins per block, or None if not found."""
    parsed = []
    for body, checksum in undos:
        try:
            parsed.append((body, checksum, parse_block_undo(body)))
        except ValueError:
            continue
    out = []
    for b in blocks:
        shape = [len(t.inputs) for t in b.txs[1:]]
        found = None
        for k, (body, checksum, txundos) in enumerate(parsed):
            if [len(c) for c in txundos] == shape and (not checksum or len(checksum) < 32
                                                         or undo_checksum_ok(body, checksum, b.header.prev_hash)):
                found = parsed.pop(k)[2]
                break
        out.append(found)
    return out


def analyze_block_files(blk: bytes, rev: bytes, xor_key: bytes = b"", verify: bool = False) -> List[dict]:
    """Summaries of every block in a blk file. verify=True also runs every input through the
    script interpreter (slow in pure Python for full blocks)."""
    try:
        blocks = [Block.parse(raw) for _, raw in iter_blk_file(blk, xor_key)]
    except ValueError as e:
        raise BlockFileError("bad-block-file", f"cannot parse block file: {e}") from None
    try:
        undos = [(u, c) for _, u, c in iter_rev_file(rev, xor_key)]
    except ValueError as e:
        raise BlockFileError("bad-undo-file", f"cannot parse undo file: {e}") from None
    return [block_summary(b, coins, verify) for b, coins in zip(blocks, match_undos(blocks, undos))]


def block_summary(block: Block, txundos, verify: bool = False) -> dict:
    h = block.header
    if merkle_root([bytes.fromhex(t.txid())[::-1] for t in block.txs]) != h.merkle_root:
        raise BlockFileError("merkle-mismatch", f"block {h.hash()}: merkle root does not match the header")
    if txundos is None:
        raise BlockFileError("undo-not-found", f"block {h.hash()}: no matching undo record in the rev file")
    cb = block.txs[0]
    if not cb.is_coinbase():
        raise BlockFileError("bad-block", "first transaction is not a coinbase")
    reports = [analyze(cb, None, verify=False)]
    for tx, coins in zip(block.txs[1:], txundos):
        reports.append(analyze(tx, [c[0] for c in coins], verify=verify))
    fees = sum(r["fee"] for r in reports[1:])
    vbytes = sum(r["vbytes"] for r in reports[1:])
    types = {}
    for tx in block.txs:
        for o in tx.outputs:
            t = output_type(o.script_pubkey)
            types[t] = types.get(t, 0) + 1
    weight = 4 * (80 + len(encode_varint(len(block.txs)))) + sum(t.weight() for t in block.txs)
    return {
        "hash": h.hash(),
        "height": bip34_height(cb),
        "prev_hash": h.prev_hash[::-1].hex(),
        "merkle_root": h.merkle_root[::-1].hex(),
        "merkle_valid": True,
        "witness_commitment": witness_commitment_status(block),
        "time": h.time,
        "bits": f"{h.bits:08x}",
        "nonce": h.nonce,
        "tx_count": len(block.txs),
        "weight": weight,
        "total_fees": fees,
        "avg_feerate_sat_vb": round(fees / vbytes, 2) if vbytes else 0.0,
        "coinbase_value": sum(o.value for o in cb.outputs),
        "output_types": dict(sorted(types.items())),
        "transactions": reports,
    }
