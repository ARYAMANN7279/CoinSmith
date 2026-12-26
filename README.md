# CoinSmith

A Bitcoin wallet engine in pure Python (standard library only).

## Status

- `coinselect.py`: Branch and Bound, largest first, smallest single coin, Single Random Draw, with exact per type input sizes.
- `descriptors.py`: BIP380 to 386 output descriptors, checksums, key expressions, taproot trees. The BIP test vectors pass.
- `psbt.py`: BIP174 with all six roles and BIP371 taproot key path fields. All BIP174 test vectors pass byte exact.
- `builder.py`: takes a spend request (coins, payments, change, fee rate) and returns a spend plan with an unsigned PSBT. It decides change versus fee exactly, keeps dust out, and sets RBF and locktime. Example requests in `examples/`.

It uses two of my libraries, vendored here: `keyforge/` (keys, BIP32, signatures, addresses) and `chainlens/` (transactions, sighash and a Bitcoin Core compatible script interpreter).

Next: multisig, a descriptor wallet, a command line and a web UI.

```bash
python3 -m pytest -q
```

MIT license.
