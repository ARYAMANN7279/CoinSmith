"""Watch-only descriptor wallet with gap-limit scanning over an Esplora API.

Esplora is the HTTP API behind mempool.space and blockstream.info. Two calls
are used, both read-only:
  GET {base}/address/{addr}        -> chain_stats / mempool_stats (tx counts)
  GET {base}/address/{addr}/utxo   -> unspent outputs of that address

Scanning: derive receive (/0/*) and change (/1/*) addresses in order; stop a
chain after `gap_limit` unused addresses in a row (BIP44 uses 20). Mainnet keys are refused on purpose: this project only
watches test networks.
"""

import json
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List

from . import descriptors
from .builder import build

ESPLORA = {
    "signet": "https://mempool.space/signet/api",
    "testnet4": "https://mempool.space/testnet4/api",
    "testnet": "https://mempool.space/testnet/api",
    "regtest": "http://127.0.0.1:3002",  # a local esplora/electrs
}
USER_AGENT = "coinsmith-research/1.0"


class EsploraClient:
    def __init__(self, base_url: str, timeout: int = 30):
        if "mempool.space/api" in base_url or "blockstream.info/api" in base_url:
            raise ValueError("mainnet Esplora endpoints are refused; use signet, testnet or regtest")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.calls = 0

    def _get(self, path: str):
        self.calls += 1
        url = self.base + path
        if shutil.which("curl"):
            out = subprocess.run(["curl", "-sfL", "--max-time", str(self.timeout), "-A", USER_AGENT, url],
                                 capture_output=True, check=True).stdout
        else:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                out = r.read()
        return json.loads(out)

    def address_info(self, addr: str) -> dict:
        return self._get(f"/address/{addr}")

    def address_utxos(self, addr: str) -> list:
        return self._get(f"/address/{addr}/utxo")


@dataclass
class AddressState:
    chain: int  # 0 receive, 1 change
    index: int
    address: str
    script_pubkey: bytes
    tx_count: int
    utxos: list = field(default_factory=list)


@dataclass
class ScanResult:
    addresses: List[AddressState]
    next_receive: int
    next_change: int
    calls: int

    @property
    def utxos(self):
        return [(a, u) for a in self.addresses for u in a.utxos]

    @property
    def balance_confirmed(self) -> int:
        return sum(u["value"] for _, u in self.utxos if u.get("status", {}).get("confirmed"))

    @property
    def balance_total(self) -> int:
        return sum(u["value"] for _, u in self.utxos)

    def summary(self) -> dict:
        return {
            "addresses_checked": len(self.addresses),
            "used_addresses": sum(1 for a in self.addresses if a.tx_count),
            "utxo_count": len(self.utxos),
            "balance_confirmed_sats": self.balance_confirmed,
            "balance_total_sats": self.balance_total,
            "balance_btc": f"{self.balance_total / 1e8:.8f}",
            "next_receive_index": self.next_receive,
            "next_change_index": self.next_change,
            "api_calls": self.calls,
        }


class Wallet:
    def __init__(self, receive_desc: str, change_desc: str = None, network: str = "signet"):
        if network not in ESPLORA:
            raise ValueError(f"unsupported network {network}")
        self.network = network
        self.addr_net = "regtest" if network == "regtest" else "test"
        self.receive = descriptors.parse(receive_desc)
        if change_desc is None:  # .../0/* -> .../1/*
            change_desc = descriptors.split_checksum(receive_desc).replace("/0/*", "/1/*")
        self.change = descriptors.parse(change_desc)
        for d in (self.receive, self.change):
            if not d.is_range():
                raise ValueError("wallet descriptors must be ranged (end in /*)")
            for k in d.all_keys():
                if k.xkey is not None and k.xkey.serialize()[:4] in ("xpub", "xprv"):
                    raise ValueError("mainnet keys are refused: this wallet only watches test networks")

    def desc(self, chain: int):
        return self.receive if chain == 0 else self.change

    def address(self, chain: int, index: int) -> str:
        return self.desc(chain).address(index, self.addr_net)

    def scan(self, client: EsploraClient, gap_limit: int = 20) -> ScanResult:
        found, nexts = [], []
        for chain in (0, 1):
            d = self.desc(chain)
            gap, index, next_unused = 0, 0, None
            while gap < gap_limit:
                spk = d.script_pubkey(index)
                addr = d.address(index, self.addr_net)
                info = client.address_info(addr)
                count = info.get("chain_stats", {}).get("tx_count", 0) + info.get("mempool_stats", {}).get("tx_count", 0)
                st = AddressState(chain, index, addr, spk, count)
                if count:
                    st.utxos = client.address_utxos(addr)
                    gap = 0
                else:
                    gap += 1
                    if next_unused is None:
                        next_unused = index
                found.append(st)
                index += 1
            nexts.append(next_unused if next_unused is not None else index)
        return ScanResult(found, nexts[0], nexts[1], client.calls)

    def request(self, scan: ScanResult, send: List[dict], feerate: float, replaceable: bool = True,
                tip_height: int = None) -> dict:
        """A spend request for the builder from the scanned coins, with BIP32 paths on coins and change."""
        coins = []
        for a, u in scan.utxos:
            d = self.desc(a.chain)
            item = {"outpoint": f"{u['txid']}:{u['vout']}", "amount": u["value"],
                    "script": a.script_pubkey.hex(), "to": a.address,
                    "key_origins": _derivations(d, a.index)}
            if d.node.kind == "tr":
                item["taproot_internal_key"] = d.internal_key(a.index).hex()
                if d.node.tree is not None:
                    item["taproot_merkle_root"] = d.merkle_root(a.index).hex()
            if d.witness_script(a.index):
                item["witness_script"] = d.witness_script(a.index).hex()
            if d.redeem_script(a.index):
                item["redeem_script"] = d.redeem_script(a.index).hex()
                if d.node.sub.kind == "wpkh":
                    item["kind"] = "p2sh-p2wpkh"
            coins.append(item)
        ci = scan.next_change
        change = {"script": self.change.script_pubkey(ci).hex(), "to": self.change.address(ci, self.addr_net),
                  "key_origins": _derivations(self.change, ci)}
        rq = {"chain": "regtest" if self.network == "regtest" else "test", "coins": coins,
              "send": send, "change_to": change, "feerate": feerate, "replaceable": replaceable}
        if tip_height is not None:
            rq["tip_height"] = tip_height
        return rq

    def build(self, scan: ScanResult, send: List[dict], feerate: float, **kw) -> dict:
        return build(self.request(scan, send, feerate, **kw))


def _derivations(d, index) -> List[Dict]:
    from keyforge.bip32 import format_path
    return [{"pubkey": pub.hex(), "fingerprint": fp.hex(), "path": format_path(path)}
            for pub, (fp, path) in d.key_origins(index).items() if len(pub) in (33, 65)]
