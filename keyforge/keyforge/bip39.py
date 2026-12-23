"""BIP39 mnemonic phrases (English wordlist).

Entropy (128..256 bits) gets a checksum of ENT/32 bits from SHA256, then is
split into 11-bit groups, each an index into the 2048-word list. The seed is
PBKDF2-HMAC-SHA512(mnemonic, "mnemonic" + passphrase, 2048 rounds).
"""

import hashlib
import os
import unicodedata

from .hashes import sha256

_WORDS = None


def wordlist():
    global _WORDS
    if _WORDS is None:
        path = os.path.join(os.path.dirname(__file__), "wordlist_english.txt")
        with open(path, encoding="utf-8") as f:
            _WORDS = [w.strip() for w in f if w.strip()]
        assert len(_WORDS) == 2048
    return _WORDS


def entropy_to_mnemonic(entropy: bytes) -> str:
    if len(entropy) not in (16, 20, 24, 28, 32):
        raise ValueError("entropy must be 16, 20, 24, 28 or 32 bytes")
    ent_bits = len(entropy) * 8
    cs_bits = ent_bits // 32
    num = int.from_bytes(entropy, "big") << cs_bits
    num |= sha256(entropy)[0] >> (8 - cs_bits)
    words = wordlist()
    count = (ent_bits + cs_bits) // 11
    return " ".join(words[(num >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count))


def mnemonic_to_entropy(mnemonic: str) -> bytes:
    """Inverse of entropy_to_mnemonic. Raises ValueError on a bad checksum."""
    words = unicodedata.normalize("NFKD", mnemonic).split()
    if len(words) not in (12, 15, 18, 21, 24):
        raise ValueError("mnemonic must have 12, 15, 18, 21 or 24 words")
    index = {w: i for i, w in enumerate(wordlist())}
    num = 0
    for w in words:
        if w not in index:
            raise ValueError(f"unknown word {w!r}")
        num = (num << 11) | index[w]
    total = len(words) * 11
    cs_bits = total // 33
    ent_bits = total - cs_bits
    entropy = (num >> cs_bits).to_bytes(ent_bits // 8, "big")
    if num & ((1 << cs_bits) - 1) != sha256(entropy)[0] >> (8 - cs_bits):
        raise ValueError("bad mnemonic checksum")
    return entropy


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    salt = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode()
    return hashlib.pbkdf2_hmac("sha512", m, salt, 2048)
