"""Script bytes: opcode table, op iteration, numbers, ASM in and out.

get_op() mirrors Bitcoin Core's GetScriptOp exactly, including where the
cursor ends up when a push is truncated, because legacy sighash and
FindAndDelete depend on that.
"""

import struct

# ---------- opcode table ----------
OPCODES = {
    "OP_0": 0x00, "OP_PUSHDATA1": 0x4C, "OP_PUSHDATA2": 0x4D, "OP_PUSHDATA4": 0x4E,
    "OP_1NEGATE": 0x4F, "OP_RESERVED": 0x50,
    **{f"OP_{n}": 0x50 + n for n in range(1, 17)},
    "OP_NOP": 0x61, "OP_VER": 0x62, "OP_IF": 0x63, "OP_NOTIF": 0x64, "OP_VERIF": 0x65,
    "OP_VERNOTIF": 0x66, "OP_ELSE": 0x67, "OP_ENDIF": 0x68, "OP_VERIFY": 0x69, "OP_RETURN": 0x6A,
    "OP_TOALTSTACK": 0x6B, "OP_FROMALTSTACK": 0x6C, "OP_2DROP": 0x6D, "OP_2DUP": 0x6E,
    "OP_3DUP": 0x6F, "OP_2OVER": 0x70, "OP_2ROT": 0x71, "OP_2SWAP": 0x72, "OP_IFDUP": 0x73,
    "OP_DEPTH": 0x74, "OP_DROP": 0x75, "OP_DUP": 0x76, "OP_NIP": 0x77, "OP_OVER": 0x78,
    "OP_PICK": 0x79, "OP_ROLL": 0x7A, "OP_ROT": 0x7B, "OP_SWAP": 0x7C, "OP_TUCK": 0x7D,
    "OP_CAT": 0x7E, "OP_SUBSTR": 0x7F, "OP_LEFT": 0x80, "OP_RIGHT": 0x81, "OP_SIZE": 0x82,
    "OP_INVERT": 0x83, "OP_AND": 0x84, "OP_OR": 0x85, "OP_XOR": 0x86, "OP_EQUAL": 0x87,
    "OP_EQUALVERIFY": 0x88, "OP_RESERVED1": 0x89, "OP_RESERVED2": 0x8A, "OP_1ADD": 0x8B,
    "OP_1SUB": 0x8C, "OP_2MUL": 0x8D, "OP_2DIV": 0x8E, "OP_NEGATE": 0x8F, "OP_ABS": 0x90,
    "OP_NOT": 0x91, "OP_0NOTEQUAL": 0x92, "OP_ADD": 0x93, "OP_SUB": 0x94, "OP_MUL": 0x95,
    "OP_DIV": 0x96, "OP_MOD": 0x97, "OP_LSHIFT": 0x98, "OP_RSHIFT": 0x99, "OP_BOOLAND": 0x9A,
    "OP_BOOLOR": 0x9B, "OP_NUMEQUAL": 0x9C, "OP_NUMEQUALVERIFY": 0x9D, "OP_NUMNOTEQUAL": 0x9E,
    "OP_LESSTHAN": 0x9F, "OP_GREATERTHAN": 0xA0, "OP_LESSTHANOREQUAL": 0xA1,
    "OP_GREATERTHANOREQUAL": 0xA2, "OP_MIN": 0xA3, "OP_MAX": 0xA4, "OP_WITHIN": 0xA5,
    "OP_RIPEMD160": 0xA6, "OP_SHA1": 0xA7, "OP_SHA256": 0xA8, "OP_HASH160": 0xA9,
    "OP_HASH256": 0xAA, "OP_CODESEPARATOR": 0xAB, "OP_CHECKSIG": 0xAC,
    "OP_CHECKSIGVERIFY": 0xAD, "OP_CHECKMULTISIG": 0xAE, "OP_CHECKMULTISIGVERIFY": 0xAF,
    "OP_NOP1": 0xB0, "OP_CHECKLOCKTIMEVERIFY": 0xB1, "OP_CHECKSEQUENCEVERIFY": 0xB2,
    "OP_NOP4": 0xB3, "OP_NOP5": 0xB4, "OP_NOP6": 0xB5, "OP_NOP7": 0xB6, "OP_NOP8": 0xB7,
    "OP_NOP9": 0xB8, "OP_NOP10": 0xB9, "OP_CHECKSIGADD": 0xBA,
}
OP_NAMES = {v: k for k, v in OPCODES.items()}
OP_NAMES[0x00] = "OP_0"
globals().update(OPCODES)  # OP_DUP etc. as module constants
OP_INVALIDOPCODE = 0xFF
MAX_OPCODE = 0xBA

DISABLED = {0x7E, 0x7F, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8D, 0x8E, 0x95, 0x96, 0x97, 0x98, 0x99}


def is_op_success(op: int) -> bool:
    """BIP342 OP_SUCCESSx opcodes."""
    return (op == 80 or op == 98 or 126 <= op <= 129 or 131 <= op <= 134 or 137 <= op <= 138
            or 141 <= op <= 142 or 149 <= op <= 153 or 187 <= op <= 254)


def get_op(script: bytes, pc: int):
    """Return (ok, opcode, data, new_pc). Same cursor rules as Core's GetScriptOp."""
    end = len(script)
    if pc >= end:
        return False, OP_INVALIDOPCODE, b"", pc
    op = script[pc]
    pc += 1
    data = b""
    if op <= OP_PUSHDATA4:
        if op < OP_PUSHDATA1:
            size = op
        elif op == OP_PUSHDATA1:
            if end - pc < 1:
                return False, OP_INVALIDOPCODE, b"", pc
            size = script[pc]
            pc += 1
        elif op == OP_PUSHDATA2:
            if end - pc < 2:
                return False, OP_INVALIDOPCODE, b"", pc
            size = struct.unpack_from("<H", script, pc)[0]
            pc += 2
        else:
            if end - pc < 4:
                return False, OP_INVALIDOPCODE, b"", pc
            size = struct.unpack_from("<I", script, pc)[0]
            pc += 4
        if end - pc < size:
            return False, OP_INVALIDOPCODE, b"", pc
        data = script[pc:pc + size]
        pc += size
    return True, op, data, pc


def iter_ops(script: bytes):
    """Yield (opcode, data, start_pc). Raises ValueError on a truncated push."""
    pc = 0
    while pc < len(script):
        start = pc
        ok, op, data, pc = get_op(script, pc)
        if not ok:
            raise ValueError(f"truncated push at offset {start}")
        yield op, data, start


def is_push_only(script: bytes) -> bool:
    pc = 0
    while pc < len(script):
        ok, op, _, pc = get_op(script, pc)
        if not ok or op > OP_16:
            return False
    return True


# ---------- push encoding ----------

def push_data(data: bytes) -> bytes:
    """Smallest direct push of a byte string (what Core's CScript << vector does)."""
    n = len(data)
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data


def push_int(n: int) -> bytes:
    """Push a number the way Core's CScript << int64 does (OP_N when possible)."""
    if n == -1 or 1 <= n <= 16:
        return bytes([n + 0x50])
    if n == 0:
        return bytes([OP_0])
    return push_data(encode_num(n))


def check_minimal_push(data: bytes, op: int) -> bool:
    n = len(data)
    if n == 0:
        return op == OP_0
    if n == 1 and 1 <= data[0] <= 16:
        return op == OP_1 + data[0] - 1
    if n == 1 and data[0] == 0x81:
        return op == OP_1NEGATE
    if n <= 75:
        return op == n
    if n <= 255:
        return op == OP_PUSHDATA1
    if n <= 65535:
        return op == OP_PUSHDATA2
    return True


# ---------- script numbers ----------

def encode_num(n: int) -> bytes:
    """Minimal little-endian sign-magnitude encoding (CScriptNum::serialize)."""
    if n == 0:
        return b""
    neg = n < 0
    a = -n if neg else n
    out = bytearray()
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


class ScriptNumError(ValueError):
    pass


def decode_num(b: bytes, require_minimal: bool, max_size: int = 4) -> int:
    if len(b) > max_size:
        raise ScriptNumError("script number overflow")
    if require_minimal and b:
        if (b[-1] & 0x7F) == 0 and (len(b) <= 1 or (b[-2] & 0x80) == 0):
            raise ScriptNumError("non-minimally encoded script number")
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def cast_to_bool(b: bytes) -> bool:
    for i, byte in enumerate(b):
        if byte:
            # Negative zero (0x80 in the last byte, all else zero) is false.
            return not (i == len(b) - 1 and byte == 0x80)
    return False


# ---------- ASM ----------

def to_asm(script: bytes) -> str:
    """Human readable disassembly (pushes shown as hex, like Core's ScriptToAsmStr)."""
    out = []
    pc = 0
    while pc < len(script):
        ok, op, data, pc = get_op(script, pc)
        if not ok:
            out.append("[error]")
            break
        if 0 < op <= OP_PUSHDATA4:
            out.append(data.hex())
        else:
            out.append(OP_NAMES.get(op, f"OP_UNKNOWN_{op:#04x}"))
    return " ".join(out)


_PARSE_NAMES = {}
for _name, _op in OPCODES.items():
    _PARSE_NAMES[_name] = _op
    _PARSE_NAMES[_name[3:]] = _op
_PARSE_NAMES.update({"NOP2": 0xB1, "OP_NOP2": 0xB1, "NOP3": 0xB2, "OP_NOP3": 0xB2})


def parse_asm(text: str) -> bytes:
    """Bitcoin Core test-vector script syntax (ParseScript in core_read.cpp).

    Decimal numbers are pushed as script numbers, 0x.. is raw bytes,
    'text' pushes the string, and opcode names work with or without OP_.
    """
    out = bytearray()
    for w in text.split():
        if w.lstrip("-").isdigit() and (w[0] != "-" or len(w) > 1):
            n = int(w)
            if not -0xFFFFFFFF <= n <= 0xFFFFFFFF:
                raise ValueError("number out of range")
            out += push_int(n)
        elif w.startswith("0x") and len(w) > 2:
            out += bytes.fromhex(w[2:])
        elif len(w) >= 2 and w[0] == "'" and w[-1] == "'":
            out += push_data(w[1:-1].encode())
        elif w in _PARSE_NAMES:
            out.append(_PARSE_NAMES[w])
        else:
            raise ValueError(f"cannot parse script word {w!r}")
    return bytes(out)
