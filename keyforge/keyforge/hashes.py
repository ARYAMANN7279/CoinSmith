"""Hash functions used all over Bitcoin.

sha256, hash256 (double sha256), hash160 (ripemd160 of sha256), BIP340 tagged
hashes and HMAC-SHA512 (BIP32). ripemd160 comes from hashlib when OpenSSL has
it, otherwise from our own pure Python version in ripemd160.py.
"""

import hashlib
import hmac

from . import ripemd160 as _rmd


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """Double SHA256. Used for txids, block hashes and base58 checksums."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:  # OpenSSL 3 builds without the legacy provider
        return _rmd.ripemd160(data)


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(x)). Used for P2PKH, P2SH, P2WPKH and key fingerprints."""
    return ripemd160(sha256(data))


_TAG_CACHE = {}


def tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP340 tagged hash: sha256(sha256(tag) || sha256(tag) || data)."""
    prefix = _TAG_CACHE.get(tag)
    if prefix is None:
        t = sha256(tag.encode())
        prefix = t + t
        _TAG_CACHE[tag] = prefix
    return sha256(prefix + data)


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha512).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()
