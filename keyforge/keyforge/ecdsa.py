"""ECDSA over secp256k1 with RFC 6979 deterministic nonces and strict DER.

sign() always returns a low-S signature (BIP62 / BIP146 standardness), like
Bitcoin Core does. verify() accepts high S; the script layer decides whether
high S is allowed.
"""

from .hashes import hmac_sha256
from .secp256k1 import G, N, Point, g_mul, lin_comb


def _bits2int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def rfc6979_nonce(seckey: int, msg32: bytes, extra: bytes = b""):
    """Yield candidate nonces per RFC 6979 section 3.2 with HMAC-SHA256."""
    x = seckey.to_bytes(32, "big")
    h1 = (_bits2int(msg32) % N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_sha256(k, v + b"\x00" + x + h1 + extra)
    v = hmac_sha256(k, v)
    k = hmac_sha256(k, v + b"\x01" + x + h1 + extra)
    v = hmac_sha256(k, v)
    while True:
        v = hmac_sha256(k, v)
        cand = _bits2int(v)
        if 1 <= cand < N:
            yield cand
        k = hmac_sha256(k, v + b"\x00")
        v = hmac_sha256(k, v)


def sign(seckey: int, msg32: bytes):
    """Return (r, s) with low S. msg32 is the 32-byte message hash."""
    if not 1 <= seckey < N:
        raise ValueError("secret key out of range")
    if len(msg32) != 32:
        raise ValueError("ECDSA signs a 32-byte hash")
    z = _bits2int(msg32)
    for k in rfc6979_nonce(seckey, msg32):
        r = g_mul(k).x % N
        if r == 0:
            continue
        s = pow(k, -1, N) * (z + r * seckey) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
        return r, s


def verify(pubkey: Point, msg32: bytes, r: int, s: int) -> bool:
    if not (1 <= r < N and 1 <= s < N):
        return False
    if pubkey.is_infinity or not pubkey.on_curve():
        return False
    z = _bits2int(msg32)
    w = pow(s, -1, N)
    pt = lin_comb(z * w, G, r * w, pubkey)
    if pt.is_infinity:
        return False
    return pt.x % N == r


def is_low_s(s: int) -> bool:
    return 1 <= s <= N // 2


# ---------- DER ----------

def _der_int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return b"\x02" + bytes([len(b)]) + b


def der_encode(r: int, s: int) -> bytes:
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def der_decode(sig: bytes):
    """Strict DER parse of an ECDSA signature (no sighash byte).

    Follows the BIP66 rules: 0x30 len 0x02 lenR R 0x02 lenS S, no excess
    padding, no negative numbers, nothing trailing. Raises ValueError.
    """
    if len(sig) < 8 or len(sig) > 72:
        raise ValueError("bad DER length")
    if sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("bad DER header")
    lr = sig[3]
    if sig[2] != 0x02 or lr == 0 or 5 + lr >= len(sig):
        raise ValueError("bad R")
    ls = sig[5 + lr]
    if sig[4 + lr] != 0x02 or ls == 0 or lr + ls + 6 != len(sig):
        raise ValueError("bad S")
    rb = sig[4:4 + lr]
    sb = sig[6 + lr:]
    for b in (rb, sb):
        if b[0] & 0x80:
            raise ValueError("negative integer")
        if len(b) > 1 and b[0] == 0 and not b[1] & 0x80:
            raise ValueError("excess padding")
    return int.from_bytes(rb, "big"), int.from_bytes(sb, "big")
