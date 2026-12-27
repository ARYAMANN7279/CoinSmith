"""Multisig end to end, the descriptor wallet with a fake Esplora, and signing for
P2WPKH, P2SH-P2WPKH and P2TR (BIP371 key path) wallets. Every signed transaction is
checked by the chainlens script interpreter. Keys: BIP32 test vector 1 seed, regtest."""

import pytest

from chainlens.interpreter import CONSENSUS_FLAGS, verify_tx
from keyforge.bip32 import ExtendedKey
from keyforge.networks import TEST

from coinsmith.multisig import TEST_SEED, run_demo
from coinsmith.psbt import PSBT, PSBT_IN_BIP32_DERIVATION, PSBT_IN_TAP_INTERNAL_KEY, PSBT_OUT_BIP32_DERIVATION
from coinsmith.wallet import EsploraClient, Wallet


@pytest.mark.parametrize("kind", ["wsh", "sh-wsh"])
def test_multisig_demo(kind):
    r = run_demo(kind)
    assert r["all_inputs_valid"] and not r["errors"]
    assert r["vsize_estimated"] >= r["vsize_actual"]  # the estimate never undercounts
    assert r["address"].startswith("bcrt1q" if kind == "wsh" else "2")
    assert r["witness_script"].startswith("52") and r["witness_script"].endswith("53ae")  # OP_2 ... OP_3 CHECKMULTISIG


class FakeEsplora(EsploraClient):
    """Answers from a dict {address: [utxo values]}; every other address is unused."""

    def __init__(self, funded):
        self.base, self.calls, self.funded, self.seen = "fake", 0, funded, []

    def address_info(self, addr):
        self.calls += 1
        self.seen.append(addr)
        n = len(self.funded.get(addr, []))
        return {"chain_stats": {"tx_count": n}, "mempool_stats": {"tx_count": 0}}

    def address_utxos(self, addr):
        self.calls += 1
        return [{"txid": f"{abs(hash((addr, k))) % 2**200:064x}", "vout": k, "value": v, "status": {"confirmed": True}}
                for k, v in enumerate(self.funded.get(addr, []))]


ROOT = ExtendedKey.from_seed(TEST_SEED, TEST)


def _desc(kind, private=False):
    path = {"wpkh": "84h/1h/0h", "sh-wpkh": "49h/1h/0h", "tr": "86h/1h/0h"}[kind]
    acct = ROOT.derive("m/" + path)
    key = acct.serialize() if private else acct.neuter().serialize()
    inner = f"[{ROOT.fingerprint.hex()}/{path}]{key}/0/*"
    return {"wpkh": f"wpkh({inner})", "sh-wpkh": f"sh(wpkh({inner}))", "tr": f"tr({inner})"}[kind]


def test_gap_limit_scan_finds_funds_past_a_gap():
    w = Wallet(_desc("wpkh"), network="regtest")
    funded = {w.address(0, 0): [10_000], w.address(0, 7): [20_000, 5_000], w.address(1, 2): [1_000]}
    fake = FakeEsplora(funded)
    res = w.scan(fake, gap_limit=10)
    s = res.summary()
    assert s["balance_total_sats"] == 36_000 and s["utxo_count"] == 4 and s["used_addresses"] == 3
    # receive chain: last used index 7, then 10 unused (8..17) -> 18 addresses checked
    assert sum(1 for a in res.addresses if a.chain == 0) == 18
    assert sum(1 for a in res.addresses if a.chain == 1) == 13
    assert res.next_receive == 1 and res.next_change == 0


def test_gap_limit_stops_before_far_funds():
    w = Wallet(_desc("wpkh"), network="regtest")
    fake = FakeEsplora({w.address(0, 12): [99_000]})
    assert w.scan(fake, gap_limit=10).balance_total == 0  # index 12 is past a 10-address gap


def test_mainnet_refused():
    with pytest.raises(ValueError):
        Wallet(f"wpkh({ExtendedKey.from_seed(TEST_SEED).neuter().serialize()}/0/*)", network="signet")
    with pytest.raises(ValueError):
        EsploraClient("https://mempool.space/api")


def test_unranged_descriptor_refused():
    with pytest.raises(ValueError):
        Wallet("wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)", network="regtest")


@pytest.mark.parametrize("kind", ["wpkh", "sh-wpkh", "tr"])
def test_wallet_build_sign_finalize_verify(kind):
    watch = Wallet(_desc(kind), network="regtest")
    funded = {watch.address(0, 0): [60_000], watch.address(0, 3): [45_000]}
    res = watch.scan(FakeEsplora(funded), gap_limit=5)
    pay = [{"to": "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", "amount": 80_000}]
    plan = watch.build(res, pay, feerate=3, tip_height=1000)
    assert plan["status"] == "ok" and len(plan["spend"]) == 2 and plan["amounts"]["change"] > 0
    change_index = next(o["index"] for o in plan["outputs"] if o["role"] == "change")
    p = PSBT.from_base64(plan["psbt"])
    if kind == "tr":
        assert all(bytes([PSBT_IN_TAP_INTERNAL_KEY]) in m for m in p.inputs)
    else:
        assert all(any(k[0] == PSBT_IN_BIP32_DERIVATION for k in m) for m in p.inputs)
    assert any(k[0] == PSBT_OUT_BIP32_DERIVATION for k in p.outputs[change_index])
    # sign with the private descriptor (the "hardware wallet" side)
    signer = Wallet(_desc(kind, private=True), network="regtest")
    keys = {}
    for i in range(5):
        keys.update(signer.receive.private_keys(i))
    assert p.sign(keys) == 2
    assert p.finalize()
    tx = p.extract()
    spent = [p.spent_output(i) for i in range(len(p.inputs))]
    assert all(err is None for _, err in verify_tx(tx, spent, CONSENSUS_FLAGS))
    assert tx.vsize() <= plan["size"]["vsize"]  # real size within the estimate
    assert tx.locktime == 1000 and all(i.sequence == 0xFFFFFFFD for i in tx.inputs)


def test_signing_skips_foreign_keys():
    watch = Wallet(_desc("wpkh"), network="regtest")
    res = watch.scan(FakeEsplora({watch.address(0, 0): [60_000]}), gap_limit=2)
    plan = watch.build(res, [{"to": "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080", "amount": 10_000}], 1)
    p = PSBT.from_base64(plan["psbt"])
    assert p.sign({ROOT.pubkey: ROOT.seckey}) == 0 and not p.finalize()
