# coinsmith

A Bitcoin wallet engine in pure Python (standard library only). Work in progress.

Plan: coin selection, a safe PSBT builder, BIP174 PSBTs, output descriptors and multisig, all tested on the official vectors.

First piece: `coinsmith/coinselect.py` with Branch and Bound, largest first, smallest single coin and Single Random Draw.

```bash
python3 -m pytest -q
```

MIT license.
