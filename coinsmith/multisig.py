"""2-of-3 multisig, end to end: P2WSH and P2SH-P2WSH.

Three cosigners derive keys from the published BIP32 test vector 1 seed
(000102...0f) on BIP48 style paths m/48'/1'/k'/2' (P2WSH) and m/48'/1'/k'/1'
(P2SH-P2WSH). No real funds: the "funding" outpoints are made up and the
network is regtest. The flow is the one real coordinators use:

  descriptor -> address -> builder makes an unsigned PSBT with the witness
  script, redeem script and BIP32 paths -> each cosigner signs its own copy ->
  combiner merges -> finalizer builds scriptSig/witness -> extractor gives the
  network transaction -> chainlens' interpreter verifies every input.
"""

from keyforge.bip32 import ExtendedKey, format_path
from keyforge.networks import TEST

from chainlens.interpreter import CONSENSUS_FLAGS, verify_tx

from . import descriptors
from .builder import build
from .psbt import PSBT

TEST_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")  # BIP32 test vector 1


def cosigner_keys(script_type_index: int, n: int = 3):
    """[(xprv at m/48'/1'/k'/s', origin text)] for k in 0..n-1 (testnet keys)."""
    root = ExtendedKey.from_seed(TEST_SEED, TEST)
    fp = root.fingerprint.hex()
    out = []
    for k in range(n):
        path = f"m/48h/1h/{k}h/{script_type_index}h"
        out.append((root.derive(path), f"[{fp}/{path[2:]}]"))
    return out


def multisig_descriptor(kind: str, m: int = 2, private: bool = False) -> descriptors.Descriptor:
    """kind: 'wsh' (P2WSH, BIP48 script type 2) or 'sh-wsh' (P2SH-P2WSH, script type 1)."""
    st = 2 if kind == "wsh" else 1
    keys = []
    for xk, origin in cosigner_keys(st):
        ser = xk.serialize() if private else xk.neuter().serialize()
        keys.append(f"{origin}{ser}/0/*")
    inner = f"sortedmulti({m},{','.join(keys)})"
    text = f"wsh({inner})" if kind == "wsh" else f"sh(wsh({inner}))"
    return descriptors.parse(text)


def _request(desc, index, value, pay_spk, change_desc, change_index, fee_rate=2):
    spk = desc.script_pubkey(index)
    coin = {
        "outpoint": (bytes([0x5A]) * 31 + bytes([index])).hex() + ":0",  # made-up regtest outpoint
        "amount": value, "script": spk.hex(),
        "witness_script": desc.witness_script(index).hex(),
        "key_origins": [{"pubkey": pub.hex(), "fingerprint": fp.hex(), "path": format_path(path)}
                        for pub, (fp, path) in desc.key_origins(index).items()],
    }
    rs = desc.redeem_script(index)
    if rs:
        coin["redeem_script"] = rs.hex()
        coin["kind"] = "p2sh-p2wsh"
    return {"chain": "regtest", "coins": [coin], "send": [{"script": pay_spk.hex(), "amount": 40_000}],
            "change_to": {"script": change_desc.script_pubkey(change_index).hex()},
            "feerate": fee_rate, "replaceable": True, "tip_height": 200}


def run_demo(kind: str = "wsh") -> dict:
    watch = multisig_descriptor(kind)
    signers = [multisig_descriptor(kind, private=True)]
    pay_to = descriptors.parse("wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)")
    plan = build(_request(watch, 0, 100_000, pay_to.script_pubkey(), watch, 1))
    unsigned = PSBT.from_base64(plan["psbt"])

    # Each cosigner signs its own copy with only its own key.
    all_keys = signers[0].private_keys(0)
    copies = []
    for pub, sk in list(all_keys.items())[:2]:  # any 2 of the 3
        p = PSBT.from_base64(plan["psbt"])
        assert p.sign({pub: sk}) == 1
        copies.append(p)
    combined = PSBT.combine(copies)
    assert combined.finalize()
    tx = combined.extract()
    spent = [unsigned.spent_output(i) for i in range(len(unsigned.inputs))]
    results = verify_tx(tx, spent, CONSENSUS_FLAGS)
    return {
        "kind": kind,
        "descriptor": descriptors.add_checksum(watch.text),
        "address": watch.address(0, "regtest"),
        "witness_script": watch.witness_script(0).hex(),
        "redeem_script": (watch.redeem_script(0) or b"").hex() or None,
        "unsigned_psbt": plan["psbt"],
        "signed_tx": tx.hex(),
        "txid": tx.txid(),
        "fee": plan["amounts"]["fee"],
        "vsize_estimated": plan["size"]["vsize"],
        "vsize_actual": tx.vsize(),
        "all_inputs_valid": all(err is None for _, err in results),
        "errors": [err for _, err in results if err],
    }
