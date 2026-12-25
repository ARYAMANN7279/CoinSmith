# chainlens (vendored)

A vendored copy of the library part of [chainlens](https://github.com/ARYAMANN7279/ChainLens), my from-scratch transaction and block inspector with a Bitcoin Core compatible script interpreter.

coinsmith uses it for transaction serialization, the three sighash algorithms (legacy, BIP143, BIP341), Taproot tweaks and script trees, and the interpreter that checks every transaction coinsmith signs.

Only the package, its tests, its test vectors and the cached mainnet block are kept here. The command line and the web visualizer live in the chainlens repo.

```
chainlens/
  serialize.py    byte reader, CompactSize varints (canonical check)
  tx.py           Tx / TxIn / TxOut, BIP144, txid / wtxid / weight, Core's CheckTransaction
  script.py       opcode table, push parsing, script numbers, ASM in and out
  sighash.py      legacy, BIP143 and BIP341 signature hashes
  taproot.py      TapLeaf / TapBranch / TapTweak, trees, control blocks
  interpreter.py  EvalScript, VerifyScript, witness programs, flags and exact error codes
  analyze.py      the human readable report
  block.py        headers, merkle, BIP34, witness commitment, blk/rev/xor files
  blockfiles.py   pair blocks with their undo records
  realdata.py     load the cached mainnet block 900000 and verify every input
tests/            2040 tests: Core script_tests.json, tx_valid, tx_invalid, sighash.json, BIP341 vectors, block 900000
vectors/          official vectors, sources and SHA-256 in vectors/SOURCES.md
data/             mainnet block 900000 and its prevouts (read-only fetch by tools/fetch_block.py)
```

Run its tests from the repo root with `python3 -m pytest chainlens -q`.
