"""keyforge: Bitcoin keys and cryptography from scratch, Python standard library only.

Modules:
  hashes     sha256, hash256, hash160, BIP340 tagged hashes, HMAC
  ripemd160  pure Python RIPEMD-160 fallback
  secp256k1  curve arithmetic (Jacobian coordinates, precomputed G table)
  ecdsa      RFC 6979 signing, verification, strict DER
  schnorr    BIP340 sign and verify
  base58     Base58 / Base58Check
  bech32     BIP173 / BIP350 and segwit addresses
  bip32      HD keys (xprv/xpub, derivation paths)
  bip39      mnemonic phrases and seeds
  address    scriptPubKey templates, addresses, WIF
  networks   per-network prefixes

Educational code: not constant time. Never use it for real funds.
"""

__version__ = "1.0.0"
