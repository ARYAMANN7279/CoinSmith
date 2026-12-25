"""Load the cached mainnet block (see tools/fetch_block.py) and verify all of it."""

import gzip
import json
import os
import time

from .analyze import input_type
from .block import Block, check_block
from .interpreter import CONSENSUS_FLAGS, verify_tx
from .tx import TxOut

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")


def load_block(height: int):
    with gzip.open(os.path.join(DATA, f"block_{height}.raw.gz"), "rb") as f:
        block = Block.parse(f.read())
    with gzip.open(os.path.join(DATA, f"block_{height}.prevouts.json.gz"), "rt") as f:
        meta = json.load(f)
    prevouts = {txid: [TxOut(v, bytes.fromhex(s)) for v, s in outs] for txid, outs in meta["prevouts"].items()}
    return block, prevouts, meta


def available_heights():
    if not os.path.isdir(DATA):
        return []
    return sorted(int(n.split("_")[1].split(".")[0]) for n in os.listdir(DATA) if n.endswith(".raw.gz"))


def verify_block(height: int, flags: int = CONSENSUS_FLAGS, limit: int = None):
    """Structural checks plus script verification of every input. Returns a stats dict."""
    block, prevouts, meta = load_block(height)
    t0 = time.perf_counter()
    stats = check_block(block)
    stats.update(height=height, source=meta["source"])
    n_inputs = n_bad = 0
    types = {}
    fees = 0
    failures = []
    for tx in block.txs[1:limit]:
        spent = prevouts[tx.txid()]
        for txin, so in zip(tx.inputs, spent):
            t, _ = input_type(txin, so)
            types[t] = types.get(t, 0) + 1
        for i, err in verify_tx(tx, spent, flags):
            n_inputs += 1
            if err:
                n_bad += 1
                failures.append({"txid": tx.txid(), "input": i, "error": err})
        fees += sum(o.value for o in spent) - sum(o.value for o in tx.outputs)
    stats.update(
        inputs_verified=n_inputs, inputs_failed=n_bad, failures=failures[:20],
        input_types=dict(sorted(types.items(), key=lambda kv: -kv[1])),
        total_fees=fees, coinbase_out=sum(o.value for o in block.txs[0].outputs),
        seconds=round(time.perf_counter() - t0, 2),
    )
    return stats
