"""BIP32 hierarchical deterministic keys.

An extended key is (key, chain code) plus metadata (depth, parent
fingerprint, child index). Child keys come from HMAC-SHA512(chain code, ...):
the left 32 bytes tweak the key, the right 32 bytes are the child chain code.
Hardened children (index >= 2^31) hash the private key, so they cannot be
derived from an xpub.
"""

from dataclasses import dataclass, replace
from typing import Optional

from . import base58
from .hashes import hash160, hmac_sha512
from .networks import MAIN, NETWORKS, Network
from .secp256k1 import INF, N, Point, g_mul

HARDENED = 0x80000000


@dataclass(frozen=True)
class ExtendedKey:
    chain_code: bytes
    depth: int = 0
    parent_fp: bytes = b"\x00\x00\x00\x00"
    child_index: int = 0
    seckey: Optional[int] = None  # None for public-only keys
    pubpoint: Optional[Point] = None
    network: Network = MAIN

    # ---------- construction ----------

    @classmethod
    def from_seed(cls, seed: bytes, network: Network = MAIN) -> "ExtendedKey":
        if not 16 <= len(seed) <= 64:
            raise ValueError("seed must be 16 to 64 bytes")
        i = hmac_sha512(b"Bitcoin seed", seed)
        k = int.from_bytes(i[:32], "big")
        if not 1 <= k < N:
            raise ValueError("invalid master key (probability below 2^-127)")
        return cls(chain_code=i[32:], seckey=k, pubpoint=g_mul(k), network=network)

    @property
    def is_private(self) -> bool:
        return self.seckey is not None

    @property
    def pubkey(self) -> bytes:
        return self.pubpoint.sec(True)

    @property
    def fingerprint(self) -> bytes:
        return hash160(self.pubkey)[:4]

    def neuter(self) -> "ExtendedKey":
        return replace(self, seckey=None)

    # ---------- derivation ----------

    def child(self, index: int) -> "ExtendedKey":
        if not 0 <= index < 2 ** 32:
            raise ValueError("child index out of range")
        hardened = index >= HARDENED
        if hardened:
            if not self.is_private:
                raise ValueError("cannot derive a hardened child from a public key")
            data = b"\x00" + self.seckey.to_bytes(32, "big") + index.to_bytes(4, "big")
        else:
            data = self.pubkey + index.to_bytes(4, "big")
        i = hmac_sha512(self.chain_code, data)
        il = int.from_bytes(i[:32], "big")
        if il >= N:
            raise ValueError("invalid child, use the next index")
        if self.is_private:
            k = (il + self.seckey) % N
            if k == 0:
                raise ValueError("invalid child, use the next index")
            pt = g_mul(k)
        else:
            k = None
            pt = g_mul(il) + self.pubpoint
            if pt == INF:
                raise ValueError("invalid child, use the next index")
        return ExtendedKey(chain_code=i[32:], depth=self.depth + 1,
                           parent_fp=self.fingerprint, child_index=index,
                           seckey=k, pubpoint=pt, network=self.network)

    def derive(self, path: str) -> "ExtendedKey":
        key = self
        for idx in parse_path(path):
            key = key.child(idx)
        return key

    # ---------- serialization ----------

    def serialize(self) -> str:
        if self.depth > 255:
            raise ValueError("depth too large to serialize")
        if self.is_private:
            ver, keydata = self.network.xprv, b"\x00" + self.seckey.to_bytes(32, "big")
        else:
            ver, keydata = self.network.xpub, self.pubkey
        raw = (ver + bytes([self.depth]) + self.parent_fp
               + self.child_index.to_bytes(4, "big") + self.chain_code + keydata)
        return base58.encode_check(raw)

    @classmethod
    def parse(cls, s: str) -> "ExtendedKey":
        """Parse xprv/xpub/tprv/tpub with every BIP32 test vector 5 check."""
        raw = base58.decode_check(s)
        if len(raw) != 78:
            raise ValueError("extended key must be 78 bytes")
        ver, depth, fp = raw[:4], raw[4], raw[5:9]
        index = int.from_bytes(raw[9:13], "big")
        chain, keydata = raw[13:45], raw[45:]
        net, private = None, None
        for n in NETWORKS.values():
            if ver == n.xprv:
                net, private = n, True
            elif ver == n.xpub:
                net, private = n, False
            if net:
                break
        if net is None:
            raise ValueError("unknown extended key version")
        if depth == 0 and (fp != b"\x00" * 4 or index != 0):
            raise ValueError("zero depth with non-zero parent fingerprint or index")
        if private:
            if keydata[0] != 0:
                raise ValueError("private key data must start with 0x00")
            k = int.from_bytes(keydata[1:], "big")
            if not 1 <= k < N:
                raise ValueError("private key not in 1..n-1")
            return cls(chain, depth, fp, index, k, g_mul(k), net)
        if keydata[0] not in (2, 3):
            raise ValueError("public key must be compressed")
        pt = Point.parse(keydata)  # raises if not on the curve
        return cls(chain, depth, fp, index, None, pt, net)


def parse_path(path: str):
    """'m/0h/1/2'' -> [0x80000000, 1, 0x80000002]. Accepts h, H and '."""
    parts = path.strip().split("/")
    if parts and parts[0] in ("m", "M"):
        parts = parts[1:]
    out = []
    for p in parts:
        if p == "":
            continue
        hard = p[-1] in "hH'"
        num = p[:-1] if hard else p
        if not num.isdigit():
            raise ValueError(f"bad path element {p!r}")
        v = int(num)
        if v >= HARDENED:
            raise ValueError("path index too large")
        out.append(v + HARDENED if hard else v)
    return out


def format_path(indexes) -> str:
    return "m" + "".join(
        f"/{i - HARDENED}h" if i >= HARDENED else f"/{i}" for i in indexes)
