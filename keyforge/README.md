# keyforge

My from-scratch Bitcoin keys and crypto library. Pure Python 3, standard library only.

This folder is a vendored copy. Each of my Bitcoin projects carries its own copy, so every repo runs on its own with no install step.

## What is in it

| module | what it does | standard |
|---|---|---|
| `hashes.py`, `ripemd160.py` | SHA-256, double SHA-256, HASH160, tagged hashes, HMAC. RIPEMD-160 in pure Python for builds of OpenSSL that dropped it | BIP340 tagged hashes |
| `secp256k1.py` | the curve: points in Jacobian coordinates, a precomputed table for `k*G`, `a*G + b*P` in one pass, SEC encoding, `lift_x` | SEC 2 |
| `ecdsa.py` | signing with RFC6979 nonces and low-S, verify, strict DER encode and decode | RFC6979, BIP62/66 |
| `schnorr.py` | BIP340 sign and verify, any message length | BIP340 |
| `base58.py`, `bech32.py` | Base58Check, Bech32 and Bech32m, segwit address rules | BIP173, BIP350 |
| `address.py`, `networks.py` | scriptPubKey templates, script to address and back, WIF; main, test (testnet3, testnet4, signet) and regtest prefixes | |
| `bip32.py` | extended keys: seed to master, private and public child derivation, xpub/xprv serialization with all validity checks | BIP32 |
| `bip39.py` | entropy to mnemonic and back, mnemonic to seed (PBKDF2-HMAC-SHA512, NFKD) | BIP39 |

## Run

From the repo root:

```bash
python3 -m pytest keyforge -q             # 309 tests
python3 keyforge/cli.py mnemonic --entropy 00000000000000000000000000000000
python3 keyforge/cli.py derive --seed 000102030405060708090a0b0c0d0e0f --path "m/84h/1h/0h/0/0" --network test
python3 keyforge/cli.py decode-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
```

## Tests (all official vectors)

309 pass: BIP340 (all 19 rows), BIP32 (17 derivations from vectors 1 to 4 and the 16 invalid keys of vector 5), BIP39 (24 Trezor English vectors), BIP173 and BIP350 (valid and invalid strings and addresses), Bitcoin Core `base58_encode_decode.json` (21) and `key_io_valid.json` / `key_io_invalid.json` (70 each), the RFC6979 "Satoshi Nakamoto" vector. Sources and SHA-256 of every file are in `vectors/SOURCES.md`.

## Safety

Only published test keys are used. Nothing here is constant time, so it must never touch real funds.
