"""Bech32 (BIP173) and Bech32m (BIP350) plus segwit address encoding.

A bech32 string is hrp + "1" + data, where data is 5-bit groups ending in a
6-group BCH checksum. Bech32 and Bech32m differ only in the constant the
checksum polymod must equal. Witness v0 uses Bech32, v1..v16 use Bech32m.
"""

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_CHAR_INDEX = {c: i for i, c in enumerate(CHARSET)}
BECH32 = 1
BECH32M = 0x2BC830A3
_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _hrp_expand(hrp: str):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _create_checksum(hrp, data, spec):
    pm = _polymod(_hrp_expand(hrp) + list(data) + [0] * 6) ^ spec
    return [(pm >> 5 * (5 - i)) & 31 for i in range(6)]


def encode(hrp: str, data, spec: int) -> str:
    """Encode 5-bit groups. Output is lowercase."""
    combined = list(data) + _create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def decode(s: str, max_len: int = 90):
    """Return (hrp, data, spec). Raises ValueError with a reason."""
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise ValueError("character out of range")
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case")
    if len(s) > max_len:
        raise ValueError("overall max length exceeded")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1:
        raise ValueError("empty HRP or no separator")
    if pos + 7 > len(s):
        raise ValueError("too short checksum")
    hrp = s[:pos]
    try:
        data = [_CHAR_INDEX[c] for c in s[pos + 1:]]
    except KeyError:
        raise ValueError("invalid data character") from None
    const = _polymod(_hrp_expand(hrp) + data)
    if const == BECH32:
        spec = BECH32
    elif const == BECH32M:
        spec = BECH32M
    else:
        raise ValueError("invalid checksum")
    return hrp, data[:-6], spec


def convertbits(data, frombits: int, tobits: int, pad: bool = True):
    """Regroup bits (8 to 5 when encoding, 5 to 8 when decoding)."""
    acc = 0
    bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            raise ValueError("value out of range")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits:
        raise ValueError("more than 4 bits of padding")
    elif (acc << (tobits - bits)) & maxv:
        raise ValueError("non-zero padding")
    return out


def encode_segwit(hrp: str, version: int, program: bytes) -> str:
    spec = BECH32 if version == 0 else BECH32M
    addr = encode(hrp, [version] + convertbits(program, 8, 5), spec)
    decode_segwit(hrp, addr)  # self check
    return addr


def decode_segwit(hrp: str, addr: str):
    """Return (version, program) or raise ValueError."""
    got_hrp, data, spec = decode(addr)
    if got_hrp != hrp:
        raise ValueError("wrong human-readable part")
    if not data:
        raise ValueError("empty data section")
    version = data[0]
    if version > 16:
        raise ValueError("invalid witness version")
    program = bytes(convertbits(data[1:], 5, 8, pad=False))
    if not 2 <= len(program) <= 40:
        raise ValueError("invalid program length")
    if version == 0 and len(program) not in (20, 32):
        raise ValueError("invalid program length for witness v0")
    if (version == 0) != (spec == BECH32):
        raise ValueError("wrong checksum variant for this witness version")
    return version, program
