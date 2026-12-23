"""Per-network constants: address prefixes, bech32 HRP, WIF and BIP32 versions."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Network:
    name: str
    p2pkh: int
    p2sh: int
    hrp: str
    wif: int
    xpub: bytes
    xprv: bytes


MAIN = Network("main", 0x00, 0x05, "bc", 0x80,
               bytes.fromhex("0488B21E"), bytes.fromhex("0488ADE4"))
TEST = Network("test", 0x6F, 0xC4, "tb", 0xEF,
               bytes.fromhex("043587CF"), bytes.fromhex("04358394"))
REGTEST = Network("regtest", 0x6F, 0xC4, "bcrt", 0xEF,
                  bytes.fromhex("043587CF"), bytes.fromhex("04358394"))

# testnet3, testnet4 and signet share the test prefixes.
NETWORKS = {
    "main": MAIN, "mainnet": MAIN,
    "test": TEST, "testnet": TEST, "testnet4": TEST, "signet": TEST,
    "regtest": REGTEST,
}


def get(name: str) -> Network:
    try:
        return NETWORKS[name]
    except KeyError:
        raise ValueError(f"unknown network {name!r}") from None
