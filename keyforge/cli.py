#!/usr/bin/env python3
"""keyforge command line.

Examples (test keys only):
  python3 cli.py mnemonic --entropy 000102030405060708090a0b0c0d0e0f
  python3 cli.py seed --mnemonic "abandon ... about" --passphrase TREZOR
  python3 cli.py derive --seed 000102030405060708090a0b0c0d0e0f --path "m/84h/1h/0h/0/0" --network test
  python3 cli.py address --script 0014751e76e8199196d454941c45d1b3a323f1433bd6
  python3 cli.py decode-address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
  python3 cli.py schnorr-verify --pubkey .. --msg .. --sig ..
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from keyforge import address, bip39, schnorr  # noqa: E402
from keyforge.address import p2tr_script, p2wpkh_script, p2pkh_script  # noqa: E402
from keyforge.bip32 import ExtendedKey  # noqa: E402
from keyforge.hashes import hash160  # noqa: E402
from keyforge.networks import get as get_network  # noqa: E402


def cmd_mnemonic(a):
    ent = bytes.fromhex(a.entropy) if a.entropy else os.urandom(a.bytes)
    return {"entropy": ent.hex(), "mnemonic": bip39.entropy_to_mnemonic(ent)}


def cmd_seed(a):
    bip39.mnemonic_to_entropy(a.mnemonic)  # checksum check
    seed = bip39.mnemonic_to_seed(a.mnemonic, a.passphrase)
    net = get_network(a.network)
    return {"seed": seed.hex(), "xprv": ExtendedKey.from_seed(seed, net).serialize()}


def cmd_derive(a):
    net = get_network(a.network)
    if a.seed:
        root = ExtendedKey.from_seed(bytes.fromhex(a.seed), net)
    else:
        root = ExtendedKey.parse(a.xkey)
    k = root.derive(a.path)
    pub = k.pubkey
    out = {
        "path": a.path,
        "xpub": k.neuter().serialize(),
        "pubkey": pub.hex(),
        "fingerprint": k.fingerprint.hex(),
        "p2pkh": address.script_to_address(p2pkh_script(hash160(pub)), k.network),
        "p2wpkh": address.script_to_address(p2wpkh_script(pub), k.network),
    }
    try:  # P2TR needs the BIP341 tweak from chainlens, when it sits next to this folder.
        top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for p in (top, os.path.join(top, "chainlens")):
            if p not in sys.path:
                sys.path.append(p)
        from chainlens.taproot import taproot_output_key
        out["p2tr"] = address.script_to_address(p2tr_script(taproot_output_key(pub[1:])), k.network)
    except ImportError:
        pass
    if k.is_private:
        out["xprv"] = k.serialize()
    return out


def cmd_address(a):
    return {"address": address.script_to_address(bytes.fromhex(a.script), a.network)}


def cmd_decode_address(a):
    for net in ("main", "test", "regtest"):
        try:
            spk = address.address_to_script(a.address, net)
            return {"network": net, "scriptPubKey": spk.hex(), "type": address.classify(spk)[0]}
        except ValueError:
            continue
    raise ValueError("not a valid address on main, test or regtest")


def cmd_schnorr_verify(a):
    ok = schnorr.verify(bytes.fromhex(a.pubkey), bytes.fromhex(a.msg), bytes.fromhex(a.sig))
    return {"valid": ok}


def main(argv=None):
    p = argparse.ArgumentParser(description="Bitcoin keys and crypto from scratch (test keys only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("mnemonic"); s.add_argument("--entropy"); s.add_argument("--bytes", type=int, default=16)
    s = sub.add_parser("seed"); s.add_argument("--mnemonic", required=True); s.add_argument("--passphrase", default=""); s.add_argument("--network", default="test")
    s = sub.add_parser("derive"); s.add_argument("--seed"); s.add_argument("--xkey"); s.add_argument("--path", default="m"); s.add_argument("--network", default="test")
    s = sub.add_parser("address"); s.add_argument("--script", required=True); s.add_argument("--network", default="main")
    s = sub.add_parser("decode-address"); s.add_argument("address")
    s = sub.add_parser("schnorr-verify"); s.add_argument("--pubkey", required=True); s.add_argument("--msg", required=True); s.add_argument("--sig", required=True)
    a = p.parse_args(argv)
    handlers = {"mnemonic": cmd_mnemonic, "seed": cmd_seed, "derive": cmd_derive, "address": cmd_address,
                "decode-address": cmd_decode_address, "schnorr-verify": cmd_schnorr_verify}
    try:
        print(json.dumps(handlers[a.cmd](a), indent=2))
        return 0
    except (ValueError, KeyError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
