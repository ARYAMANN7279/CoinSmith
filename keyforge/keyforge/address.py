"""scriptPubKey templates, addresses and WIF private keys.

Supported output types: P2PKH, P2SH, P2WPKH, P2WSH, P2TR and any future
witness version (v1..v16 with 2..40 byte programs).
"""

from . import base58, bech32
from .hashes import hash160, sha256
from .networks import Network, get as get_network
from .secp256k1 import N

OP_0, OP_1, OP_16 = 0x00, 0x51, 0x60
OP_DUP, OP_HASH160, OP_EQUALVERIFY, OP_CHECKSIG, OP_EQUAL = 0x76, 0xA9, 0x88, 0xAC, 0x87


def p2pkh_script(h160: bytes) -> bytes:
    return bytes([OP_DUP, OP_HASH160, 20]) + h160 + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


def p2sh_script(h160: bytes) -> bytes:
    return bytes([OP_HASH160, 20]) + h160 + bytes([OP_EQUAL])


def witness_script(version: int, program: bytes) -> bytes:
    op = OP_0 if version == 0 else OP_1 + version - 1
    return bytes([op, len(program)]) + program


def p2wpkh_script(pubkey: bytes) -> bytes:
    return witness_script(0, hash160(pubkey))


def p2wsh_script(script: bytes) -> bytes:
    return witness_script(0, sha256(script))


def p2tr_script(xonly_output_key: bytes) -> bytes:
    return witness_script(1, xonly_output_key)


def classify(spk: bytes):
    """Return (kind, payload). kind in p2pkh, p2sh, witness, p2pk, multisig, op_return, unknown."""
    if len(spk) == 25 and spk[:3] == bytes([OP_DUP, OP_HASH160, 20]) and spk[23:] == bytes([OP_EQUALVERIFY, OP_CHECKSIG]):
        return "p2pkh", spk[3:23]
    if len(spk) == 23 and spk[:2] == bytes([OP_HASH160, 20]) and spk[22] == OP_EQUAL:
        return "p2sh", spk[2:22]
    if 4 <= len(spk) <= 42 and (spk[0] == OP_0 or OP_1 <= spk[0] <= OP_16) and spk[1] == len(spk) - 2:
        ver = 0 if spk[0] == OP_0 else spk[0] - OP_1 + 1
        return "witness", (ver, spk[2:])
    if spk and spk[0] == 0x6A:
        return "op_return", spk[1:]
    if len(spk) in (35, 67) and spk[0] == len(spk) - 2 and spk[-1] == OP_CHECKSIG:
        return "p2pk", spk[1:-1]
    return "unknown", spk


def script_to_address(spk: bytes, network="main") -> str:
    net = network if isinstance(network, Network) else get_network(network)
    kind, payload = classify(spk)
    if kind == "p2pkh":
        return base58.encode_check(bytes([net.p2pkh]) + payload)
    if kind == "p2sh":
        return base58.encode_check(bytes([net.p2sh]) + payload)
    if kind == "witness":
        ver, prog = payload
        if ver == 0 and len(prog) not in (20, 32):
            raise ValueError("witness v0 program must be 20 or 32 bytes")
        return bech32.encode_segwit(net.hrp, ver, prog)
    raise ValueError(f"no address form for a {kind} script")


def address_to_script(addr: str, network="main") -> bytes:
    """Decode an address for the given network. Raises ValueError if invalid."""
    net = network if isinstance(network, Network) else get_network(network)
    # Try bech32 first if the HRP matches (case insensitive).
    if addr.lower().startswith(net.hrp + "1"):
        ver, prog = bech32.decode_segwit(net.hrp, addr)
        return witness_script(ver, prog)
    payload = base58.decode_check(addr)
    if len(payload) != 21:
        raise ValueError("base58 address payload must be 21 bytes")
    if payload[0] == net.p2pkh:
        return p2pkh_script(payload[1:])
    if payload[0] == net.p2sh:
        return p2sh_script(payload[1:])
    raise ValueError("address version byte does not match the network")


def encode_wif(seckey: bytes, compressed: bool = True, network="main") -> str:
    net = network if isinstance(network, Network) else get_network(network)
    return base58.encode_check(bytes([net.wif]) + seckey + (b"\x01" if compressed else b""))


def decode_wif(wif: str, network="main"):
    """Return (seckey32, compressed). Raises ValueError."""
    net = network if isinstance(network, Network) else get_network(network)
    payload = base58.decode_check(wif)
    if not payload or payload[0] != net.wif:
        raise ValueError("WIF version byte does not match the network")
    body = payload[1:]
    if len(body) == 33 and body[32] == 1:
        key, compressed = body[:32], True
    elif len(body) == 32:
        key, compressed = body, False
    else:
        raise ValueError("bad WIF length")
    if not 1 <= int.from_bytes(key, "big") < N:
        raise ValueError("secret key out of range")
    return key, compressed
