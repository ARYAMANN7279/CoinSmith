# CoinSmith

A Bitcoin wallet engine in pure Python (standard library only): coin selection, a safe PSBT builder, a full BIP174 PSBT implementation, output descriptors (BIP380 to 386), 2-of-3 multisig, and a watch-only descriptor wallet that scans addresses with a gap limit over an Esplora API.

The builder takes a spend request (coins, payments, change address, fee rate) and returns a spend plan with an unsigned PSBT. The rest of the project signs, combines, finalizes and extracts that PSBT, and every signed result is checked by a Bitcoin Core compatible script interpreter.

## Features

- **Coin selection** (`coinselect.py`): Branch and Bound (looks for a changeless exact match with least waste), largest first, smallest single coin, and Single Random Draw. Exact per-type input sizes (P2PKH 148 vB, P2SH-P2WPKH 91, P2WPKH 68, P2TR 57.5, m-of-n multisig computed). `max_coins` is enforced inside every algorithm.
- **Safe PSBT builder** (`builder.py`): defensive request validation with structured errors; the change versus fee loop done exactly (adding change makes the transaction bigger, so both shapes are priced before deciding); 546 sat dust rule; no burned sats when change exists; BIP125 RBF and Core's anti fee sniping locktime; notes for anything a signer should know.
- **PSBT** (`psbt.py`): BIP174 parse and serialize, all six roles (creator, updater, signer, combiner, finalizer, extractor), the signer safety checks, BIP371 taproot key path fields.
- **Descriptors** (`descriptors.py`): BIP380 checksum and key expressions (origins, xpub/xprv, hardened steps, `/*` ranges), `pk pkh wpkh sh wsh multi sortedmulti combo raw addr tr` including taproot script trees.
- **Multisig** (`multisig.py`): 2-of-3 P2WSH and P2SH-P2WSH from BIP48 style descriptors; each cosigner signs its own PSBT copy; combine, finalize, extract; verified by the interpreter.
- **Descriptor wallet** (`wallet.py`): receive and change chains, gap limit scan (default 20, like BIP44), balance, UTXOs, and a spend request with BIP32 paths on every input and on the change output. Test networks only: mainnet keys and mainnet API URLs are refused.
- **Web UI**: load an example request (or your own), see the selected coins, the money flow with a change badge, a "with change vs without change" comparison, warnings in plain words, RBF and locktime, the PSBT; plus a multisig demo tab.

## Run

Tested on Python 3.14. Nothing to install (pytest only for the tests).

```bash
python3 -m pytest -q                                   # all tests

python3 cli.py build examples/pay_with_change.json     # spend plan on stdout (--out plan.json to save), exit 1 on error
python3 web.py                                         # web UI on http://127.0.0.1:3000 (PORT to change)
python3 cli.py descriptor "wsh(sortedmulti(2,[...]tpub.../0/*,...))" --network test
python3 cli.py psbt decode <base64>
python3 cli.py psbt sign <base64> "wpkh(tprv.../84h/1h/0h/0/*)"
python3 cli.py psbt combine <a> <b>;  python3 cli.py psbt finalize <b64>;  python3 cli.py psbt extract <b64>
python3 cli.py multisig-demo --kind sh-wsh
python3 cli.py scan "wpkh(tpub.../0/*)" --network signet --gap 20     # read-only Esplora calls
```

Web API: `GET /api/health`, `GET /api/examples`, `GET /api/examples/<name>`, `POST /api/build`, `POST /api/psbt/decode`, `GET /api/multisig?kind=wsh|sh-wsh`.

## Spend request (input)

```json
{
  "chain": "regtest",
  "coins": [
    {"outpoint": "<txid>:<vout>", "amount": 250000, "script": "0014...", "to": "bcrt1q...",
     "kind": "p2sh-p2wpkh", "redeem_script": "...", "witness_script": "...",
     "taproot_internal_key": "...", "taproot_merkle_root": "...",
     "key_origins": [{"pubkey": "02...", "fingerprint": "d34db33f", "path": "m/84h/1h/0h/0/3"}]}
  ],
  "send": [{"to": "bcrt1q...", "amount": 120000}, {"script": "6a...", "amount": 0}],
  "change_to": {"to": "bcrt1q...", "key_origins": []},
  "feerate": 4,
  "replaceable": true,
  "lock": {"height": 3000},
  "tip_height": 2500,
  "max_coins": 40
}
```

- `chain`: `main`, `test`, `testnet4`, `signet` or `regtest` (default `regtest`). It decides how addresses are read and written.
- Amounts are integer sats. `feerate` is sat/vB and may be fractional.
- A coin, payment or `change_to` gives its script as hex in `script`, or an address in `to`. If both are given, `script` wins. Only `outpoint`, `amount` and a script are required for a coin; the rest helps size estimates and the PSBT.
- `replaceable` (default `true`) sets sequence 0xFFFFFFFD. `lock` is `{"height": n}` (below 500,000,000) or `{"time": unix_seconds}` (500,000,000 or more). Without `lock`, a replaceable spend with `tip_height` gets locktime = tip height (anti fee sniping); `{"height": 0}` turns that off.
- Payments below 546 sats are refused unless they are OP_RETURN outputs.

## Spend plan (output)

```json
{
  "status": "ok", "chain": "regtest", "algorithm": "largest_first",
  "spend": [{"outpoint": "...", "amount": 250000, "kind": "p2wpkh", "address": "bcrt1q...", "nsequence": 4294967293}],
  "outputs": [{"index": 0, "amount": 120000, "kind": "p2wpkh", "address": "...", "script": "0014...", "role": "payment"},
              {"index": 1, "amount": 129436, "kind": "p2wpkh", "address": "...", "script": "0014...", "role": "change"}],
  "amounts": {"in": 250000, "out": 249436, "fee": 564, "change": 129436},
  "size": {"weight": 562, "vsize": 141},
  "feerate": {"target": 4, "actual": 4.0},
  "replaceable": true,
  "locktime": {"value": 2500, "kind": "height"},
  "psbt": "cHNidP8B...",
  "notes": [{"id": "replaceable", "text": "..."}],
  "compare": {"with_change": {"vsize": 141, "fee": 564, "change": 129436},
              "without_change": {"vsize": 110, "min_fee": 440, "fee": 130000}}
}
```

Payments keep their order; the change output, if any, is always last. `compare` prices the same coins with and without a change output, which is what the web page draws.

Notes: `high-fee` (over 1,000,000 sats or over 200 sat/vB), `no-change` (leftover below dust went to the fee), `replaceable`, `legacy-input-needs-prev-tx`, `input-size-estimated` (script hash coin without its script, sized as 2-of-3 multisig), `mixed-input-kinds` (privacy), `change-script-reused`.

Errors: `{"status": "error", "reason": "...", "detail": "..."}` with reason `bad-request`, `bad-address`, `bad-script`, `unsupported-coin`, `dust-payment`, `insufficient-funds` or `too-many-coins`.

`examples/` has 8 requests (regtest, made up outpoints, keys derived from public test strings): a plain spend with change, a leftover that goes to the fee, a height lock, four coin kinds in one spend, many payments plus OP_RETURN, a pile of 150 small coins with `max_coins`, a taproot wallet, and a 2-of-3 P2WSH coin.

## Tests and results

| check | result |
|---|---|
| BIP174 | 20/20 invalid PSBTs rejected, 10/10 valid PSBTs round trip byte exact, 4/4 signer check failures caught, full role workflow byte exact (creator, updater, sighash, both RFC6979 signers, combiner both orders, finalizer, extractor), 2 combiner examples |
| BIP380 to 386 | 52 valid descriptors give the expected scripts (including derived children), 32 invalid rejected, 21 valid and 16 invalid key expressions, checksum vectors |
| builder rules | 100 builder tests run every plan through one checker (balance, fee floor, rate accuracy, no dust, one change max, RBF / locktime matrix, PSBT matches the plan, notes): the dust boundary to the sat at several fee rates, fractional fee rates, 11 lock cases, many payments, four coin kinds, 400 coin sets, 20 malformed requests |
| signing end to end | P2WPKH, P2SH-P2WPKH, P2TR key path, 2-of-3 P2WSH and P2SH-P2WSH: every signed transaction passes the chainlens interpreter; size estimate equals the real size for multisig |
| live check | read-only gap limit scan against mempool.space signet works (6 calls for gap 3) |

2640 tests pass in about 25 s: 291 for coinsmith, plus the 2040 chainlens and 309 keyforge tests of the vendored libraries. The BIP texts in `vectors/` are unmodified copies from bitcoin/bips at a pinned commit; sources are in `vectors/SOURCES.md`.

## Design

```
coinsmith/
  coinselect.py   sizes, fee math, BnB / largest first / smallest single / SRD, waste
  builder.py      request validation, exact change vs fee decision, RBF + locktime, plan, PSBT
  psbt.py         BIP174 maps, roles, signer checks, BIP371 key path
  descriptors.py  BIP380 checksum, key expressions, script expressions, taproot trees
  multisig.py     2-of-3 end to end
  wallet.py       Esplora client (read-only), gap limit scan, wallet -> spend request -> PSBT
examples/         example spend requests
cli.py, web.py, static/index.html
keyforge/         vendored keys and crypto library
chainlens/        vendored transaction, sighash and script interpreter library
```

How the builder decides change, for a fixed set of inputs:
1. Price the transaction with a change output: `fee_c = ceil(vbytes_with_change * rate)`. If `inputs - payments - fee_c >= 546`, create change and pay exactly `fee_c`.
2. Otherwise price it without change: if `inputs - payments >= ceil(vbytes_without_change * rate)`, send it, and the leftover goes to the fee (`no-change` note).
3. Otherwise this input set is too small; try another.

Every selection strategy proposes an input set, each goes through these steps, and the cheapest result wins (fee now plus the cost of spending the change later).

## Built on keyforge and chainlens

Keys, BIP32, signatures and addresses come from keyforge, my from-scratch secp256k1 / BIP32 / address library, vendored in `keyforge/`. Transactions, sighash and the script interpreter come from my [chainlens](https://github.com/ARYAMANN7279/ChainLens) project, vendored in `chainlens/` (library, tests and vectors only). Both keep their own tests, so this repo runs on its own.

## Safety

Keys come only from the published BIP32 test seed or BIP174 test keys, on regtest or testnet. The wallet refuses mainnet keys and mainnet API endpoints. The example requests use keys derived from public test strings on regtest, and the builder only produces unsigned PSBTs. Educational code, not constant time: never use it with real funds.

## License

MIT, see `LICENSE`.
