"""The Script interpreter: legacy, P2SH, segwit v0, taproot key path and tapscript.

Behaviour and error names follow Bitcoin Core's interpreter.cpp so that the
official script_tests.json / tx_valid.json / tx_invalid.json vectors can be
checked one to one. Errors are raised as ScriptError(code).
"""

import hashlib

from keyforge import ecdsa, schnorr
from keyforge.hashes import hash160, hash256, ripemd160, sha256
from keyforge.secp256k1 import N, P, Point

from . import sighash as sh
from .script import (
    DISABLED, OP_0, OP_1, OP_16, OP_1NEGATE, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY,
    OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DUP, OP_ENDIF,
    OP_EQUALVERIFY, OP_HASH160, OP_IF, OP_NAMES, OP_PUSHDATA4, ScriptNumError, cast_to_bool,
    check_minimal_push, decode_num, encode_num, get_op, is_op_success, is_push_only, push_data,
)
from .serialize import encode_varint, ser_string
from .taproot import (LEAF_TAPSCRIPT, TAPROOT_CONTROL_BASE_SIZE, TAPROOT_CONTROL_MAX_NODE_COUNT,
                      TAPROOT_CONTROL_NODE_SIZE, tapleaf_hash, verify_commitment)

# ---------------- flags ----------------
FLAG_NAMES = [
    "P2SH", "STRICTENC", "DERSIG", "LOW_S", "NULLDUMMY", "SIGPUSHONLY", "MINIMALDATA",
    "DISCOURAGE_UPGRADABLE_NOPS", "CLEANSTACK", "CHECKLOCKTIMEVERIFY", "CHECKSEQUENCEVERIFY",
    "WITNESS", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", "MINIMALIF", "NULLFAIL",
    "WITNESS_PUBKEYTYPE", "CONST_SCRIPTCODE", "TAPROOT", "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION",
    "DISCOURAGE_OP_SUCCESS", "DISCOURAGE_UPGRADABLE_PUBKEYTYPE",
]
F = {name: 1 << i for i, name in enumerate(FLAG_NAMES)}
ALL_FLAGS = (1 << len(FLAG_NAMES)) - 1
# What a node enforces for blocks today (consensus rules).
CONSENSUS_FLAGS = (F["P2SH"] | F["DERSIG"] | F["NULLDUMMY"] | F["CHECKLOCKTIMEVERIFY"]
                   | F["CHECKSEQUENCEVERIFY"] | F["WITNESS"] | F["TAPROOT"])


def parse_flags(text: str) -> int:
    flags = 0
    for name in text.split(","):
        name = name.strip()
        if name and name != "NONE":
            flags |= F[name]
    return flags


# ---------------- errors ----------------
class ScriptError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _fail(code):
    raise ScriptError(code)


MAX_SCRIPT_ELEMENT_SIZE = 520
MAX_OPS_PER_SCRIPT = 201
MAX_PUBKEYS_PER_MULTISIG = 20
MAX_SCRIPT_SIZE = 10000
MAX_STACK_SIZE = 1000
LOCKTIME_THRESHOLD = 500_000_000
SEQUENCE_FINAL = 0xFFFFFFFF
SEQUENCE_DISABLE_FLAG = 1 << 31
SEQUENCE_TYPE_FLAG = 1 << 22
SEQUENCE_MASK = 0x0000FFFF
VALIDATION_WEIGHT_PER_SIGOP_PASSED = 50
VALIDATION_WEIGHT_OFFSET = 50
ANNEX_TAG = 0x50

BASE, WITNESS_V0, TAPROOT, TAPSCRIPT = "base", "witness_v0", "taproot", "tapscript"


# ---------------- signature and key encoding rules ----------------

def is_valid_signature_encoding(sig: bytes) -> bool:
    """BIP66 strict DER, with the sighash byte at the end."""
    if len(sig) < 9 or len(sig) > 73:
        return False
    if sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return False
    len_r = sig[3]
    if 5 + len_r >= len(sig):
        return False
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != len(sig):
        return False
    if sig[2] != 0x02 or len_r == 0 or sig[4] & 0x80:
        return False
    if len_r > 1 and sig[4] == 0 and not sig[5] & 0x80:
        return False
    if sig[len_r + 4] != 0x02 or len_s == 0 or sig[len_r + 6] & 0x80:
        return False
    if len_s > 1 and sig[len_r + 6] == 0 and not sig[len_r + 7] & 0x80:
        return False
    return True


def parse_der_lax(sig: bytes):
    """libsecp256k1's lax DER parser (what consensus uses). Returns (r, s) or None.

    Overflowing values parse as (0, 0), which then fails verification, the
    same as ecdsa_signature_parse_der_lax in Bitcoin Core.
    """
    n, pos = len(sig), 0
    if pos == n or sig[pos] != 0x30:
        return None
    pos += 1
    if pos == n:
        return None
    lb = sig[pos]
    pos += 1
    if lb & 0x80:
        lb -= 0x80
        if lb > n - pos:
            return None
        pos += lb
    spans = []
    for _ in range(2):
        if pos == n or sig[pos] != 0x02:
            return None
        pos += 1
        if pos == n:
            return None
        lb = sig[pos]
        pos += 1
        if lb & 0x80:
            lb -= 0x80
            if lb > n - pos:
                return None
            while lb > 0 and sig[pos] == 0:
                pos += 1
                lb -= 1
            if lb >= 4:
                return None
            ln = 0
            while lb > 0:
                ln = (ln << 8) + sig[pos]
                pos += 1
                lb -= 1
        else:
            ln = lb
        if ln > n - pos:
            return None
        spans.append((pos, ln))
        pos += ln
    vals = []
    for p, ln in spans:
        while ln > 0 and sig[p] == 0:
            ln -= 1
            p += 1
        if ln > 32:
            return 0, 0
        vals.append(int.from_bytes(sig[p:p + ln], "big"))
    if vals[0] >= N or vals[1] >= N:
        return 0, 0
    return vals[0], vals[1]


def is_low_der_signature(sig: bytes) -> bool:
    rs = parse_der_lax(sig[:-1])
    return rs is not None and rs[1] <= N // 2


def parse_pubkey_consensus(pub: bytes):
    """secp256k1_ec_pubkey_parse: compressed, uncompressed or hybrid. None if invalid."""
    if len(pub) == 33 and pub[0] in (2, 3):
        try:
            return Point.parse(pub)
        except ValueError:
            return None
    if len(pub) == 65 and pub[0] in (4, 6, 7):
        x = int.from_bytes(pub[1:33], "big")
        y = int.from_bytes(pub[33:], "big")
        if x >= P or y >= P:
            return None
        if pub[0] in (6, 7) and (y & 1) != (pub[0] & 1):
            return None
        pt = Point(x, y)
        return pt if pt.on_curve() else None
    return None


def _check_signature_encoding(sig: bytes, flags: int):
    if not sig:
        return
    if flags & (F["DERSIG"] | F["LOW_S"] | F["STRICTENC"]) and not is_valid_signature_encoding(sig):
        _fail("SIG_DER")
    if flags & F["LOW_S"] and not is_low_der_signature(sig):
        _fail("SIG_HIGH_S")
    if flags & F["STRICTENC"]:
        ht = sig[-1] & ~sh.SIGHASH_ANYONECANPAY
        if ht < sh.SIGHASH_ALL or ht > sh.SIGHASH_SINGLE:
            _fail("SIG_HASHTYPE")


def _check_pubkey_encoding(pub: bytes, flags: int, sigversion: str):
    if flags & F["STRICTENC"]:
        if not ((len(pub) == 33 and pub[0] in (2, 3)) or (len(pub) == 65 and pub[0] == 4)):
            _fail("PUBKEYTYPE")
    if flags & F["WITNESS_PUBKEYTYPE"] and sigversion == WITNESS_V0:
        if not (len(pub) == 33 and pub[0] in (2, 3)):
            _fail("WITNESS_PUBKEYTYPE")


# ---------------- signature checker ----------------

class ExecData:
    def __init__(self):
        self.annex = None
        self.tapleaf_hash = None
        self.codesep_pos = 0xFFFFFFFF
        self.validation_weight_left = None


class TxChecker:
    """Checks signatures and timelocks against input n_in of tx."""

    def __init__(self, tx, n_in, amount, pre=None):
        self.tx = tx
        self.n_in = n_in
        self.amount = amount
        self.pre = pre

    def _precomputed(self):
        if self.pre is None:
            self.pre = sh.PrecomputedData(self.tx)
        return self.pre

    def check_ecdsa(self, sig: bytes, pub: bytes, script_code: bytes, sigversion: str) -> bool:
        pt = parse_pubkey_consensus(pub)
        if pt is None or not sig:
            return False
        hash_type = sig[-1]
        rs = parse_der_lax(sig[:-1])
        if rs is None:
            return False
        if sigversion == WITNESS_V0:
            msg = sh.segwit_v0_sighash(self.tx, self.n_in, script_code, self.amount, hash_type, self._precomputed())
        else:
            msg = sh.legacy_sighash(self.tx, self.n_in, script_code, hash_type)
        r, s = rs
        if s > N // 2:  # Core normalizes S before verifying
            s = N - s
        return ecdsa.verify(pt, msg, r, s)

    def check_schnorr(self, sig: bytes, pubkey32: bytes, sigversion: str, execdata: ExecData):
        """Raises ScriptError on failure (BIP341/342: a bad non-empty sig fails the script)."""
        if len(sig) == 64:
            hash_type = sh.SIGHASH_DEFAULT
        elif len(sig) == 65:
            hash_type = sig[64]
            if hash_type == sh.SIGHASH_DEFAULT:
                _fail("SCHNORR_SIG_HASHTYPE")
            sig = sig[:64]
        else:
            _fail("SCHNORR_SIG_SIZE")
        pre = self._precomputed()
        if pre.spent_outputs is None:
            _fail("SCHNORR_SIG")  # taproot signatures commit to every spent output
        leaf = execdata.tapleaf_hash if sigversion == TAPSCRIPT else None
        msg = sh.taproot_sighash(self.tx, self.n_in, hash_type, pre, execdata.annex, leaf, execdata.codesep_pos)
        if msg is None:
            _fail("SCHNORR_SIG_HASHTYPE")
        if not schnorr.verify(pubkey32, msg, sig):
            _fail("SCHNORR_SIG")

    def check_locktime(self, locktime: int) -> bool:
        tx_lt = self.tx.locktime
        if not ((tx_lt < LOCKTIME_THRESHOLD and locktime < LOCKTIME_THRESHOLD)
                or (tx_lt >= LOCKTIME_THRESHOLD and locktime >= LOCKTIME_THRESHOLD)):
            return False
        if locktime > tx_lt:
            return False
        return self.tx.inputs[self.n_in].sequence != SEQUENCE_FINAL

    def check_sequence(self, sequence: int) -> bool:
        tx_seq = self.tx.inputs[self.n_in].sequence
        if (self.tx.version & 0xFFFFFFFF) < 2:
            return False
        if tx_seq & SEQUENCE_DISABLE_FLAG:
            return False
        mask = SEQUENCE_TYPE_FLAG | SEQUENCE_MASK
        a, b = tx_seq & mask, sequence & mask
        if not ((a < SEQUENCE_TYPE_FLAG and b < SEQUENCE_TYPE_FLAG)
                or (a >= SEQUENCE_TYPE_FLAG and b >= SEQUENCE_TYPE_FLAG)):
            return False
        return b <= a


# ---------------- helpers ----------------

def find_and_delete(script: bytes, pattern: bytes):
    """Core's FindAndDelete: remove pattern wherever it starts on an op boundary."""
    if not pattern:
        return script, 0
    result = bytearray()
    found = 0
    pc = pc2 = 0
    end = len(script)
    while True:
        result += script[pc2:pc]
        while end - pc >= len(pattern) and script[pc:pc + len(pattern)] == pattern:
            pc += len(pattern)
            found += 1
        pc2 = pc
        ok, _, _, pc = get_op(script, pc)
        if not ok:
            break
    if found:
        result += script[pc2:]
        return bytes(result), found
    return script, 0


def _num(stack, idx, flags, max_size=4):
    try:
        return decode_num(stack[idx], bool(flags & F["MINIMALDATA"]), max_size)
    except ScriptNumError:
        _fail("SCRIPTNUM")


def _need(stack, n):
    if len(stack) < n:
        _fail("INVALID_STACK_OPERATION")


# ---------------- EvalScript ----------------

def eval_script(stack, script: bytes, flags: int, checker, sigversion: str = BASE, execdata=None, trace=None):
    """Run script on stack (modified in place). Returns True or raises ScriptError.

    If trace is a list, one dict per opcode is appended (opcode, executed, stack after),
    which the web visualizer uses to show the stack step by step.
    """
    if execdata is None:
        execdata = ExecData()
    if sigversion in (BASE, WITNESS_V0) and len(script) > MAX_SCRIPT_SIZE:
        _fail("SCRIPT_SIZE")
    pc = 0
    begin_codehash = 0
    vexec = []
    altstack = []
    op_count = 0
    require_minimal = bool(flags & F["MINIMALDATA"])
    opcode_pos = 0
    execdata.codesep_pos = 0xFFFFFFFF
    end = len(script)

    while pc < end:
        f_exec = all(vexec)
        ok, op, data, pc = get_op(script, pc)
        if not ok:
            _fail("BAD_OPCODE")
        if len(data) > MAX_SCRIPT_ELEMENT_SIZE:
            _fail("PUSH_SIZE")
        if sigversion in (BASE, WITNESS_V0) and op > OP_16:
            op_count += 1
            if op_count > MAX_OPS_PER_SCRIPT:
                _fail("OP_COUNT")
        if op in DISABLED:
            _fail("DISABLED_OPCODE")
        if op == OP_CODESEPARATOR and sigversion == BASE and flags & F["CONST_SCRIPTCODE"]:
            _fail("OP_CODESEPARATOR")

        if f_exec and op <= OP_PUSHDATA4:
            if require_minimal and not check_minimal_push(data, op):
                _fail("MINIMALDATA")
            stack.append(data)
        elif f_exec or (OP_IF <= op <= OP_ENDIF):
            op_count = _exec_op(op, stack, altstack, vexec, f_exec, flags, checker, sigversion,
                                execdata, script, begin_codehash, op_count)
            if op == OP_CODESEPARATOR:
                begin_codehash = pc
                execdata.codesep_pos = opcode_pos
        if trace is not None:
            trace.append({"pos": opcode_pos, "op": OP_NAMES.get(op, hex(op)) if op > OP_PUSHDATA4 or op == 0 else "PUSH " + data.hex(),
                          "executed": f_exec, "stack": [x.hex() for x in stack], "altstack": len(altstack)})
        if len(stack) + len(altstack) > MAX_STACK_SIZE:
            _fail("STACK_SIZE")
        opcode_pos += 1

    if vexec:
        _fail("UNBALANCED_CONDITIONAL")
    return True


def _eval_checksig(sig, pub, flags, checker, sigversion, execdata, script, begin_codehash):
    """Returns success (bool) or raises."""
    if sigversion in (BASE, WITNESS_V0):
        script_code = script[begin_codehash:]
        if sigversion == BASE:
            script_code, found = find_and_delete(script_code, push_data(sig))
            if found and flags & F["CONST_SCRIPTCODE"]:
                _fail("SIG_FINDANDDELETE")
        _check_signature_encoding(sig, flags)
        _check_pubkey_encoding(pub, flags, sigversion)
        ok = checker.check_ecdsa(sig, pub, script_code, sigversion)
        if not ok and flags & F["NULLFAIL"] and sig:
            _fail("NULLFAIL")
        return ok
    # tapscript (BIP342)
    success = bool(sig)
    if success:
        execdata.validation_weight_left -= VALIDATION_WEIGHT_PER_SIGOP_PASSED
        if execdata.validation_weight_left < 0:
            _fail("TAPSCRIPT_VALIDATION_WEIGHT")
    if len(pub) == 0:
        _fail("TAPSCRIPT_EMPTY_PUBKEY")
    elif len(pub) == 32:
        if success:
            checker.check_schnorr(sig, pub, sigversion, execdata)
    elif flags & F["DISCOURAGE_UPGRADABLE_PUBKEYTYPE"]:
        _fail("DISCOURAGE_UPGRADABLE_PUBKEYTYPE")
    return success


_UNARY = {0x8B: lambda a: a + 1, 0x8C: lambda a: a - 1, 0x8F: lambda a: -a, 0x90: abs,
          0x91: lambda a: int(a == 0), 0x92: lambda a: int(a != 0)}
_BINARY = {0x93: lambda a, b: a + b, 0x94: lambda a, b: a - b,
           0x9A: lambda a, b: int(a != 0 and b != 0), 0x9B: lambda a, b: int(a != 0 or b != 0),
           0x9C: lambda a, b: int(a == b), 0x9D: lambda a, b: int(a == b),
           0x9E: lambda a, b: int(a != b), 0x9F: lambda a, b: int(a < b),
           0xA0: lambda a, b: int(a > b), 0xA1: lambda a, b: int(a <= b),
           0xA2: lambda a, b: int(a >= b), 0xA3: min, 0xA4: max}
_HASHES = {0xA6: ripemd160, 0xA7: lambda d: hashlib.sha1(d).digest(), 0xA8: sha256,
           0xA9: hash160, 0xAA: hash256}


def _exec_op(op, stack, alt, vexec, f_exec, flags, checker, sigversion, execdata,
             script, begin_codehash, op_count):
    if op == OP_1NEGATE or OP_1 <= op <= OP_16:
        stack.append(encode_num(op - (OP_1 - 1)))
    elif op == 0x61:  # NOP
        pass
    elif op == 0xB1:  # CHECKLOCKTIMEVERIFY (BIP65)
        if not flags & F["CHECKLOCKTIMEVERIFY"]:
            pass  # not enabled: a plain NOP (Core does not apply DISCOURAGE here)
        else:
            _need(stack, 1)
            lt = _num(stack, -1, flags, 5)
            if lt < 0:
                _fail("NEGATIVE_LOCKTIME")
            if not checker.check_locktime(lt):
                _fail("UNSATISFIED_LOCKTIME")
    elif op == 0xB2:  # CHECKSEQUENCEVERIFY (BIP112)
        if not flags & F["CHECKSEQUENCEVERIFY"]:
            pass  # not enabled: a plain NOP (Core does not apply DISCOURAGE here)
        else:
            _need(stack, 1)
            seq = _num(stack, -1, flags, 5)
            if seq < 0:
                _fail("NEGATIVE_LOCKTIME")
            if not seq & SEQUENCE_DISABLE_FLAG and not checker.check_sequence(seq):
                _fail("UNSATISFIED_LOCKTIME")
    elif op in (0xB0, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9):  # NOP1, NOP4..NOP10
        if flags & F["DISCOURAGE_UPGRADABLE_NOPS"]:
            _fail("DISCOURAGE_UPGRADABLE_NOPS")
    elif op in (0x63, 0x64):  # IF, NOTIF
        value = False
        if f_exec:
            if not stack:
                _fail("INVALID_STACK_OPERATION")
            top = stack[-1]
            not_minimal = len(top) > 1 or (len(top) == 1 and top[0] != 1)
            if sigversion == TAPSCRIPT and not_minimal:
                _fail("TAPSCRIPT_MINIMALIF")
            if sigversion == WITNESS_V0 and flags & F["MINIMALIF"] and not_minimal:
                _fail("MINIMALIF")
            value = cast_to_bool(top)
            if op == 0x64:
                value = not value
            stack.pop()
        vexec.append(value)
    elif op == 0x67:  # ELSE
        if not vexec:
            _fail("UNBALANCED_CONDITIONAL")
        vexec[-1] = not vexec[-1]
    elif op == 0x68:  # ENDIF
        if not vexec:
            _fail("UNBALANCED_CONDITIONAL")
        vexec.pop()
    elif op == 0x69:  # VERIFY
        _need(stack, 1)
        if not cast_to_bool(stack[-1]):
            _fail("VERIFY")
        stack.pop()
    elif op == 0x6A:
        _fail("OP_RETURN")
    elif op == 0x6B:  # TOALTSTACK
        _need(stack, 1)
        alt.append(stack.pop())
    elif op == 0x6C:  # FROMALTSTACK
        if not alt:
            _fail("INVALID_ALTSTACK_OPERATION")
        stack.append(alt.pop())
    elif op == 0x6D:  # 2DROP
        _need(stack, 2)
        del stack[-2:]
    elif op == 0x6E:  # 2DUP
        _need(stack, 2)
        stack.extend(stack[-2:])
    elif op == 0x6F:  # 3DUP
        _need(stack, 3)
        stack.extend(stack[-3:])
    elif op == 0x70:  # 2OVER
        _need(stack, 4)
        stack.extend(stack[-4:-2])
    elif op == 0x71:  # 2ROT
        _need(stack, 6)
        moved = stack[-6:-4]
        del stack[-6:-4]
        stack.extend(moved)
    elif op == 0x72:  # 2SWAP
        _need(stack, 4)
        stack[-4:] = stack[-2:] + stack[-4:-2]
    elif op == 0x73:  # IFDUP
        _need(stack, 1)
        if cast_to_bool(stack[-1]):
            stack.append(stack[-1])
    elif op == 0x74:  # DEPTH
        stack.append(encode_num(len(stack)))
    elif op == 0x75:  # DROP
        _need(stack, 1)
        stack.pop()
    elif op == 0x76:  # DUP
        _need(stack, 1)
        stack.append(stack[-1])
    elif op == 0x77:  # NIP
        _need(stack, 2)
        del stack[-2]
    elif op == 0x78:  # OVER
        _need(stack, 2)
        stack.append(stack[-2])
    elif op in (0x79, 0x7A):  # PICK, ROLL
        _need(stack, 2)
        n = _num(stack, -1, flags)
        stack.pop()
        if n < 0 or n >= len(stack):
            _fail("INVALID_STACK_OPERATION")
        v = stack[-n - 1]
        if op == 0x7A:
            del stack[-n - 1]
        stack.append(v)
    elif op == 0x7B:  # ROT
        _need(stack, 3)
        stack[-3:] = stack[-2:] + stack[-3:-2]
    elif op == 0x7C:  # SWAP
        _need(stack, 2)
        stack[-2], stack[-1] = stack[-1], stack[-2]
    elif op == 0x7D:  # TUCK
        _need(stack, 2)
        stack.insert(-2, stack[-1])
    elif op == 0x82:  # SIZE
        _need(stack, 1)
        stack.append(encode_num(len(stack[-1])))
    elif op in (0x87, 0x88):  # EQUAL, EQUALVERIFY
        _need(stack, 2)
        eq = stack[-1] == stack[-2]
        del stack[-2:]
        stack.append(b"\x01" if eq else b"")
        if op == 0x88:
            if not eq:
                _fail("EQUALVERIFY")
            stack.pop()
    elif op in _UNARY:
        _need(stack, 1)
        stack[-1] = encode_num(_UNARY[op](_num(stack, -1, flags)))
    elif op in _BINARY:
        _need(stack, 2)
        r = _BINARY[op](_num(stack, -2, flags), _num(stack, -1, flags))
        del stack[-2:]
        stack.append(encode_num(r))
        if op == 0x9D:  # NUMEQUALVERIFY
            if not r:
                _fail("NUMEQUALVERIFY")
            stack.pop()
    elif op == 0xA5:  # WITHIN
        _need(stack, 3)
        x, lo, hi = _num(stack, -3, flags), _num(stack, -2, flags), _num(stack, -1, flags)
        del stack[-3:]
        stack.append(encode_num(int(lo <= x < hi)))
    elif op in _HASHES:
        _need(stack, 1)
        stack.append(_HASHES[op](stack.pop()))
    elif op == OP_CODESEPARATOR:
        pass  # eval_script records the position
    elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
        _need(stack, 2)
        sig, pub = stack[-2], stack[-1]
        ok = _eval_checksig(sig, pub, flags, checker, sigversion, execdata, script, begin_codehash)
        del stack[-2:]
        stack.append(b"\x01" if ok else b"")
        if op == OP_CHECKSIGVERIFY:
            if not ok:
                _fail("CHECKSIGVERIFY")
            stack.pop()
    elif op == OP_CHECKSIGADD:
        if sigversion in (BASE, WITNESS_V0):
            _fail("BAD_OPCODE")
        _need(stack, 3)
        sig, pub = stack[-3], stack[-1]
        n = _num(stack, -2, flags)
        ok = _eval_checksig(sig, pub, flags, checker, sigversion, execdata, script, begin_codehash)
        del stack[-3:]
        stack.append(encode_num(n + (1 if ok else 0)))
    elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
        if sigversion == TAPSCRIPT:
            _fail("TAPSCRIPT_CHECKMULTISIG")
        op_count = _checkmultisig(op, stack, flags, checker, sigversion, script, begin_codehash, op_count)
    else:
        _fail("BAD_OPCODE")
    return op_count


def _checkmultisig(op, stack, flags, checker, sigversion, script, begin_codehash, op_count):
    """OP_CHECKMULTISIG: m-of-n, signatures must appear in key order."""
    i = 1
    _need(stack, i)
    n_keys = _num(stack, -i, flags)
    if n_keys < 0 or n_keys > MAX_PUBKEYS_PER_MULTISIG:
        _fail("PUBKEY_COUNT")
    op_count += n_keys
    if op_count > MAX_OPS_PER_SCRIPT:
        _fail("OP_COUNT")
    i += 1
    ikey = i
    ikey2 = n_keys + 2  # remembers how many items are keys (for the NULLFAIL check)
    i += n_keys
    _need(stack, i)
    n_sigs = _num(stack, -i, flags)
    if n_sigs < 0 or n_sigs > n_keys:
        _fail("SIG_COUNT")
    i += 1
    isig = i
    i += n_sigs
    _need(stack, i)

    script_code = script[begin_codehash:]
    for k in range(n_sigs):
        if sigversion == BASE:
            script_code, found = find_and_delete(script_code, push_data(stack[-isig - k]))
            if found and flags & F["CONST_SCRIPTCODE"]:
                _fail("SIG_FINDANDDELETE")

    success = True
    while success and n_sigs > 0:
        sig = stack[-isig]
        pub = stack[-ikey]
        _check_signature_encoding(sig, flags)
        _check_pubkey_encoding(pub, flags, sigversion)
        if checker.check_ecdsa(sig, pub, script_code, sigversion):
            isig += 1
            n_sigs -= 1
        ikey += 1
        n_keys -= 1
        if n_sigs > n_keys:
            success = False

    while i > 1:  # pop keys and signatures
        if not success and flags & F["NULLFAIL"] and ikey2 == 0 and stack[-1]:
            _fail("NULLFAIL")
        if ikey2 > 0:
            ikey2 -= 1
        stack.pop()
        i -= 1
    # The extra dummy element (the famous off-by-one), BIP147 says it must be empty.
    _need(stack, 1)
    if flags & F["NULLDUMMY"] and stack[-1]:
        _fail("SIG_NULLDUMMY")
    stack.pop()
    stack.append(b"\x01" if success else b"")
    if op == OP_CHECKMULTISIGVERIFY:
        if not success:
            _fail("CHECKMULTISIGVERIFY")
        stack.pop()
    return op_count


# ---------------- witness programs ----------------

def _execute_witness_script(stack, script, flags, sigversion, checker, execdata):
    if sigversion == TAPSCRIPT:
        pc = 0
        while pc < len(script):
            ok, op, _, pc = get_op(script, pc)
            if not ok:
                _fail("BAD_OPCODE")
            if is_op_success(op):
                if flags & F["DISCOURAGE_OP_SUCCESS"]:
                    _fail("DISCOURAGE_OP_SUCCESS")
                return True
        if len(stack) > MAX_STACK_SIZE:
            _fail("STACK_SIZE")
    for item in stack:
        if len(item) > MAX_SCRIPT_ELEMENT_SIZE:
            _fail("PUSH_SIZE")
    eval_script(stack, script, flags, checker, sigversion, execdata)
    if len(stack) != 1:
        _fail("CLEANSTACK")
    if not cast_to_bool(stack[-1]):
        _fail("EVAL_FALSE")
    return True


def _witness_serialized_size(witness):
    return len(encode_varint(len(witness))) + sum(len(ser_string(w)) for w in witness)


def verify_witness_program(witness, version, program, flags, checker, is_p2sh):
    execdata = ExecData()
    stack = list(witness)
    if version == 0:
        if len(program) == 32:  # P2WSH
            if not stack:
                _fail("WITNESS_PROGRAM_WITNESS_EMPTY")
            script = stack.pop()
            if sha256(script) != program:
                _fail("WITNESS_PROGRAM_MISMATCH")
            return _execute_witness_script(stack, script, flags, WITNESS_V0, checker, execdata)
        if len(program) == 20:  # P2WPKH
            if len(stack) != 2:
                _fail("WITNESS_PROGRAM_MISMATCH")
            script = bytes([OP_DUP, OP_HASH160, 20]) + program + bytes([OP_EQUALVERIFY, OP_CHECKSIG])
            return _execute_witness_script(stack, script, flags, WITNESS_V0, checker, execdata)
        _fail("WITNESS_PROGRAM_WRONG_LENGTH")
    if version == 1 and len(program) == 32 and not is_p2sh:  # P2TR
        if not flags & F["TAPROOT"]:
            return True
        if not stack:
            _fail("WITNESS_PROGRAM_WITNESS_EMPTY")
        if len(stack) >= 2 and stack[-1] and stack[-1][0] == ANNEX_TAG:
            execdata.annex = stack.pop()
        if len(stack) == 1:  # key path
            checker.check_schnorr(stack[0], program, TAPROOT, execdata)
            return True
        control = stack.pop()  # script path
        script = stack.pop()
        if (len(control) < TAPROOT_CONTROL_BASE_SIZE
                or len(control) > TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT
                or (len(control) - TAPROOT_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE):
            _fail("TAPROOT_WRONG_CONTROL_SIZE")
        leaf_version = control[0] & 0xFE
        execdata.tapleaf_hash = tapleaf_hash(script, leaf_version)
        if not verify_commitment(control, program, execdata.tapleaf_hash):
            _fail("WITNESS_PROGRAM_MISMATCH")
        if leaf_version == LEAF_TAPSCRIPT:
            execdata.validation_weight_left = _witness_serialized_size(witness) + VALIDATION_WEIGHT_OFFSET
            return _execute_witness_script(stack, script, flags, TAPSCRIPT, checker, execdata)
        if flags & F["DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"]:
            _fail("DISCOURAGE_UPGRADABLE_TAPROOT_VERSION")
        return True
    if version == 1 and program == b"\x4e\x73" and not is_p2sh:
        return True  # pay-to-anchor (P2A)
    if flags & F["DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"]:
        _fail("DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM")
    return True


def witness_program(spk: bytes):
    if 4 <= len(spk) <= 42 and (spk[0] == OP_0 or OP_1 <= spk[0] <= OP_16) and spk[1] + 2 == len(spk):
        return (0 if spk[0] == OP_0 else spk[0] - OP_1 + 1), spk[2:]
    return None


def is_p2sh(spk: bytes) -> bool:
    return len(spk) == 23 and spk[0] == 0xA9 and spk[1] == 0x14 and spk[22] == 0x87


def verify_script(script_sig: bytes, script_pubkey: bytes, witness, flags: int, checker):
    """Full input verification (Core's VerifyScript). Returns True or raises ScriptError."""
    witness = witness or []
    if flags & F["SIGPUSHONLY"] and not is_push_only(script_sig):
        _fail("SIG_PUSHONLY")
    stack = []
    eval_script(stack, script_sig, flags, checker, BASE)
    stack_copy = list(stack) if flags & F["P2SH"] else None
    eval_script(stack, script_pubkey, flags, checker, BASE)
    if not stack or not cast_to_bool(stack[-1]):
        _fail("EVAL_FALSE")

    had_witness = False
    wp = witness_program(script_pubkey)
    if flags & F["WITNESS"] and wp:
        had_witness = True
        if script_sig:
            _fail("WITNESS_MALLEATED")
        verify_witness_program(witness, wp[0], wp[1], flags, checker, False)
        stack = stack[:1]

    if flags & F["P2SH"] and is_p2sh(script_pubkey):
        if not is_push_only(script_sig):
            _fail("SIG_PUSHONLY")
        stack = stack_copy
        redeem = stack.pop()
        eval_script(stack, redeem, flags, checker, BASE)
        if not stack or not cast_to_bool(stack[-1]):
            _fail("EVAL_FALSE")
        wp = witness_program(redeem)
        if flags & F["WITNESS"] and wp:
            had_witness = True
            if script_sig != push_data(redeem):
                _fail("WITNESS_MALLEATED_P2SH")
            verify_witness_program(witness, wp[0], wp[1], flags, checker, True)
            stack = stack[:1]

    if flags & F["CLEANSTACK"] and len(stack) != 1:
        _fail("CLEANSTACK")
    if flags & F["WITNESS"] and not had_witness and witness:
        _fail("WITNESS_UNEXPECTED")
    return True


def verify_input(tx, n_in: int, spent_outputs, flags: int = None, pre=None) -> None:
    """Verify one input. spent_outputs is the list of TxOut spent by tx, in input order."""
    if flags is None:
        flags = CONSENSUS_FLAGS
    if pre is None:
        pre = sh.PrecomputedData(tx, spent_outputs)
    txin = tx.inputs[n_in]
    checker = TxChecker(tx, n_in, spent_outputs[n_in].value, pre)
    verify_script(txin.script_sig, spent_outputs[n_in].script_pubkey, txin.witness, flags, checker)


def verify_tx(tx, spent_outputs, flags: int = None):
    """Verify every input. Returns a list of (index, error code or None)."""
    pre = sh.PrecomputedData(tx, spent_outputs)
    results = []
    for i in range(len(tx.inputs)):
        try:
            verify_input(tx, i, spent_outputs, flags, pre)
            results.append((i, None))
        except ScriptError as e:
            results.append((i, e.code))
    return results
