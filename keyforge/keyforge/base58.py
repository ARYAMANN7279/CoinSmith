"""Base58 and Base58Check (legacy addresses, WIF keys, xpub/xprv)."""

from .hashes import hash256

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {c: i for i, c in enumerate(ALPHABET)}


def encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n:
        n, rem = divmod(n, 58)
        out.append(ALPHABET[rem])
    # Every leading zero byte becomes a leading '1'.
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + "".join(reversed(out))


def decode(s: str) -> bytes:
    n = 0
    for c in s:
        if c not in _INDEX:
            raise ValueError(f"invalid base58 character {c!r}")
        n = n * 58 + _INDEX[c]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


def encode_check(payload: bytes) -> str:
    return encode(payload + hash256(payload)[:4])


def decode_check(s: str) -> bytes:
    raw = decode(s)
    if len(raw) < 4:
        raise ValueError("too short for a checksum")
    payload, chk = raw[:-4], raw[-4:]
    if hash256(payload)[:4] != chk:
        raise ValueError("bad base58 checksum")
    return payload
