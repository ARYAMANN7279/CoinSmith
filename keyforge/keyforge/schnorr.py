"""BIP340 Schnorr signatures over secp256k1.

Keys are 32-byte x-only public keys (the point with that x and even y).
Messages may be any length (BIP340 was extended to variable-length messages;
the official vectors include 0, 1, 17 and 100 byte messages).
"""

from .hashes import tagged_hash
from .secp256k1 import G, N, P, g_mul, lift_x, lin_comb


def _int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _b32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def pubkey_from_seckey(seckey: bytes) -> bytes:
    d = _int(seckey)
    if not 1 <= d < N:
        raise ValueError("secret key out of range")
    return g_mul(d).xonly()


def sign(seckey: bytes, msg: bytes, aux_rand: bytes) -> bytes:
    """BIP340 default signing algorithm."""
    d0 = _int(seckey)
    if not 1 <= d0 < N:
        raise ValueError("secret key out of range")
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    pt = g_mul(d0)
    d = d0 if pt.has_even_y else N - d0
    t = _b32(d ^ _int(tagged_hash("BIP0340/aux", aux_rand)))
    k0 = _int(tagged_hash("BIP0340/nonce", t + pt.xonly() + msg)) % N
    if k0 == 0:
        raise ValueError("nonce is zero (negligible probability)")
    r = g_mul(k0)
    k = k0 if r.has_even_y else N - k0
    e = _int(tagged_hash("BIP0340/challenge", r.xonly() + pt.xonly() + msg)) % N
    sig = r.xonly() + _b32((k + e * d) % N)
    if not verify(pt.xonly(), msg, sig):
        raise RuntimeError("produced signature does not verify")
    return sig


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    """BIP340 verification. Returns False for any invalid input."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    pt = lift_x(_int(pubkey))
    if pt is None:
        return False
    r = _int(sig[:32])
    s = _int(sig[32:])
    if r >= P or s >= N:
        return False
    e = _int(tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg)) % N
    rr = lin_comb(s, G, N - e, pt)  # s*G - e*P
    if rr.is_infinity or not rr.has_even_y or rr.x != r:
        return False
    return True
