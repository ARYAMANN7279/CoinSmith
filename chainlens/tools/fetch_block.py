#!/usr/bin/env python3
"""Download one mainnet block and the outputs its inputs spend, read-only, from
the public mempool.space Esplora API, and cache them under data/.

  python3 tools/fetch_block.py 900000

Writes data/block_<height>.raw.gz (the raw block) and
data/block_<height>.prevouts.json.gz ({txid: [[value, scriptPubKey_hex], ...]}).
Only public chain data is requested; nothing identifying is sent.
"""

import gzip
import socket
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

API = "https://mempool.space/api"
socket.setdefaulttimeout(60)
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "data")


def get(path, binary=False):
    """GET with curl (works behind the sandbox proxy where urllib can hang), urllib as fallback."""
    url = API + path
    for attempt in range(5):
        try:
            if shutil.which("curl"):
                body = subprocess.run(["curl", "-sfL", "--max-time", "60", "-A", "chainlens-research/1.0", url],
                                      capture_output=True, check=True).stdout
            else:
                req = urllib.request.Request(url, headers={"User-Agent": "chainlens-research/1.0"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    body = r.read()
            return body if binary else body.decode()
        except Exception as e:  # rate limit or network hiccup: back off and retry
            if attempt == 4:
                raise
            time.sleep(2 + 3 * attempt)
            print("retry", path, e, file=sys.stderr)


def main(height: int):
    os.makedirs(DATA, exist_ok=True)
    bhash = get(f"/block-height/{height}").strip()
    info = json.loads(get(f"/block/{bhash}"))
    raw = get(f"/block/{bhash}/raw", binary=True)
    with gzip.open(os.path.join(DATA, f"block_{height}.raw.gz"), "wb") as f:
        f.write(raw)
    partial = os.path.join(DATA, f"block_{height}.partial.json")
    prevouts, done = {}, -1
    if os.path.exists(partial):  # resume an interrupted download
        with open(partial) as f:
            saved = json.load(f)
        prevouts, done = saved["prevouts"], saved["done"]
    n = info["tx_count"]
    for start in range(0, n, 25):
        if start <= done:
            continue
        for tx in json.loads(get(f"/block/{bhash}/txs/{start}")):
            if tx["vin"][0].get("is_coinbase"):
                continue
            prevouts[tx["txid"]] = [[v["prevout"]["value"], v["prevout"]["scriptpubkey"]] for v in tx["vin"]]
        with open(partial, "w") as f:
            json.dump({"done": start, "prevouts": prevouts}, f)
        time.sleep(0.3)
        print(f"{min(start + 25, n)}/{n}", end="\r", file=sys.stderr)
    with gzip.open(os.path.join(DATA, f"block_{height}.prevouts.json.gz"), "wt") as f:
        json.dump({"height": height, "hash": bhash, "source": f"{API}/block/{bhash}", "prevouts": prevouts}, f)
    os.remove(partial)
    print(f"\nsaved block {height} {bhash}: {len(raw)} bytes, {n} txs", file=sys.stderr)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 900000)
