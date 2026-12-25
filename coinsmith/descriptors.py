"""Output script descriptors (BIP380 to BIP386).

Supported: pk, pkh, wpkh, sh, wsh, multi, sortedmulti, combo, raw, addr, tr
(with script trees of pk()/pkh() leaves), key origins [fp/path], WIF and hex
keys, xpub/xprv with derivation steps and a final /* (or /*h) wildcard, and
the BIP380 checksum.

parse(text) returns a Descriptor; descriptor.scripts(i) returns the output
script(s) for child index i, descriptor.address(i, network) the address.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from keyforge import address as addr_mod
from keyforge.bip32 import HARDENED, ExtendedKey
from keyforge.hashes import hash160
from keyforge.secp256k1 import Point, g_mul, lift_x

from chainlens.script import push_data, push_int
from chainlens.taproot import LEAF_TAPSCRIPT, tapbranch_hash, tapleaf_hash, taproot_output_key

# ---------------- BIP380 checksum ----------------
INPUT_CHARSET = ("0123456789()[],'/*abcdefgh@:$%{}"
                 "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~"
                 "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ")
CHECKSUM_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = (0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)


def _polymod(symbols):
    chk = 1
    for v in symbols:
        top = chk >> 35
        chk = (chk & 0x7FFFFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GEN[i]
    return chk


def _expand(s: str):
    symbols, groups = [], []
    for c in s:
        v = INPUT_CHARSET.find(c)
        if v < 0:
            raise ValueError(f"invalid character {c!r} in descriptor")
        symbols.append(v & 31)
        groups.append(v >> 5)
        if len(groups) == 3:
            symbols.append(groups[0] * 9 + groups[1] * 3 + groups[2])
            groups = []
    if len(groups) == 1:
        symbols.append(groups[0])
    elif len(groups) == 2:
        symbols.append(groups[0] * 3 + groups[1])
    return symbols


def checksum(s: str) -> str:
    c = _polymod(_expand(s) + [0] * 8) ^ 1
    return "".join(CHECKSUM_CHARSET[(c >> (5 * (7 - i))) & 31] for i in range(8))


def add_checksum(s: str) -> str:
    return s + "#" + checksum(s)


def split_checksum(text: str, require: bool = False) -> str:
    """Verify and strip '#checksum'. Raises ValueError if it is wrong."""
    if "#" not in text:
        if require:
            raise ValueError("missing checksum")
        _expand(text)  # still validates the character set
        return text
    body, chk = text.split("#", 1)
    if len(chk) != 8:
        raise ValueError("checksum must be 8 characters")
    if checksum(body) != chk:
        raise ValueError("checksum mismatch")
    return body


# ---------------- key expressions ----------------

@dataclass
class KeyExpr:
    text: str
    origin_fp: Optional[bytes] = None
    origin_path: List[int] = field(default_factory=list)
    pubkey: Optional[bytes] = None  # fixed key (33/65 bytes, or 32 for x-only)
    seckey: Optional[int] = None
    xkey: Optional[ExtendedKey] = None
    path: List[int] = field(default_factory=list)
    wildcard: Optional[str] = None  # None, "unhardened" or "hardened"

    @property
    def is_range(self) -> bool:
        return self.wildcard is not None

    def derive(self, index: int = 0):
        """Return (pubkey_bytes, seckey_or_None, full_origin) for child index."""
        if self.xkey is None:
            return self.pubkey, self.seckey, (self.origin_fp, list(self.origin_path))
        steps = list(self.path)
        if self.wildcard == "unhardened":
            steps.append(index)
        elif self.wildcard == "hardened":
            steps.append(index + HARDENED)
        k = self.xkey
        for s in steps:
            k = k.child(s)
        if self.origin_fp is not None:
            return k.pubkey, k.seckey, (self.origin_fp, self.origin_path + steps)
        # No origin given: the extended key itself is the root we know about.
        return k.pubkey, k.seckey, (self.xkey.fingerprint, steps)


def _parse_index(step: str) -> int:
    hard = step.endswith("h") or step.endswith("'")
    num = step[:-1] if hard else step
    if not num.isdigit():
        raise ValueError(f"invalid derivation index {step!r}")
    v = int(num)
    if v >= HARDENED:
        raise ValueError("derivation index out of range")
    return v + HARDENED if hard else v


def parse_key(text: str, ctx: str) -> KeyExpr:
    """ctx: 'top', 'sh', 'wsh', 'tr'. Applies the key restrictions of that context."""
    ke = KeyExpr(text)
    rest = text
    if rest.startswith("["):
        end = rest.find("]")
        if end < 0:
            raise ValueError("unterminated key origin")
        parts = rest[1:end].split("/")
        fp = parts[0]
        if len(fp) != 8 or any(c not in "0123456789abcdefABCDEF" for c in fp):
            raise ValueError("fingerprint must be 8 hex characters")
        ke.origin_fp = bytes.fromhex(fp)
        ke.origin_path = [_parse_index(p) for p in parts[1:]]
        rest = rest[end + 1:]
    if "[" in rest or "]" in rest:
        raise ValueError("misplaced key origin")
    if not rest:
        raise ValueError("key origin with no key")
    parts = rest.split("/")
    base, steps = parts[0], parts[1:]
    if all(c in "0123456789abcdefABCDEF" for c in base) and len(base) in (64, 66, 130):
        if steps:
            raise ValueError("derivation steps after a plain key")
        raw = bytes.fromhex(base)
        if len(raw) == 32:
            if ctx != "tr":
                raise ValueError("x-only keys are only allowed inside tr()")
            if lift_x(int.from_bytes(raw, "big")) is None:
                raise ValueError("invalid x-only key")
        else:
            Point.parse(raw)  # validates the point
        ke.pubkey = raw
    elif base[:4] in ("xpub", "xprv", "tpub", "tprv"):
        ke.xkey = ExtendedKey.parse(base)
        if ke.xkey.is_private:
            ke.seckey = ke.xkey.seckey
        if steps and steps[-1] in ("*", "*h", "*'"):
            ke.wildcard = "unhardened" if steps[-1] == "*" else "hardened"
            steps = steps[:-1]
        ke.path = [_parse_index(s) for s in steps]
    else:
        if steps:
            raise ValueError("derivation steps after a WIF key")
        for net in ("main", "test"):
            try:
                sk, compressed = addr_mod.decode_wif(base, net)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"cannot parse key {base!r}")
        ke.seckey = int.from_bytes(sk, "big")
        ke.pubkey = g_mul(ke.seckey).sec(compressed)
    # context rules
    if ke.pubkey is not None and len(ke.pubkey) == 65 and ctx in ("wsh", "wpkh", "tr"):
        raise ValueError(f"uncompressed keys are not allowed in {ctx}()")
    return ke


def _key_for_ctx(pub: bytes, ctx: str) -> bytes:
    if ctx == "tr":
        return pub[-32:] if len(pub) == 33 else pub
    return pub


# ---------------- script expressions ----------------

@dataclass
class Node:
    kind: str  # pk, pkh, wpkh, sh, wsh, multi, sortedmulti, combo, raw, addr, tr
    keys: List[KeyExpr] = field(default_factory=list)
    threshold: int = 0
    sub: Optional["Node"] = None
    tree: object = None  # for tr: None, Node, or (tree, tree)
    data: bytes = b""

    def is_range(self) -> bool:
        if any(k.is_range for k in self.keys):
            return True
        if self.sub is not None and self.sub.is_range():
            return True
        return _tree_is_range(self.tree)


def _tree_is_range(tree) -> bool:
    if tree is None:
        return False
    if isinstance(tree, tuple):
        return _tree_is_range(tree[0]) or _tree_is_range(tree[1])
    return tree.is_range()


def _split_args(s: str):
    """Split a comma separated argument list at depth 0 of (), [] and {}."""
    out, depth, cur = [], 0, ""
    for c in s:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
    out.append(cur)
    return out


def _parse_call(s: str):
    p = s.find("(")
    if p < 0 or not s.endswith(")"):
        return None, None
    return s[:p], s[p + 1:-1]


def _parse_expr(s: str, ctx: str) -> Node:
    name, inner = _parse_call(s)
    if name is None:
        raise ValueError(f"expected a script expression, got {s[:30]!r}")
    if name in ("pk", "pkh"):
        return Node(name, [parse_key(inner, ctx)])
    if name == "wpkh":
        if ctx not in ("top", "sh"):
            raise ValueError("wpkh() only at top level or inside sh()")
        return Node(name, [parse_key(inner, "wpkh")])
    if name == "combo":
        if ctx != "top":
            raise ValueError("combo() only at top level")
        return Node(name, [parse_key(inner, "top")])
    if name == "sh":
        if ctx != "top":
            raise ValueError("sh() only at top level")
        sub = _parse_expr(inner, "sh")
        if sub.kind not in ("pk", "pkh", "wpkh", "wsh", "multi", "sortedmulti"):
            raise ValueError(f"{sub.kind}() not allowed inside sh()")
        return Node(name, sub=sub)
    if name == "wsh":
        if ctx not in ("top", "sh"):
            raise ValueError("wsh() only at top level or inside sh()")
        sub = _parse_expr(inner, "wsh")
        if sub.kind not in ("pk", "pkh", "multi", "sortedmulti"):
            raise ValueError(f"{sub.kind}() not allowed inside wsh()")
        return Node(name, sub=sub)
    if name in ("multi", "sortedmulti"):
        args = _split_args(inner)
        if not args[0].isdigit():
            raise ValueError("multisig threshold must be a number")
        k = int(args[0])
        keys = [parse_key(a, ctx) for a in args[1:]]
        n = len(keys)
        if not 1 <= k <= n:
            raise ValueError("threshold must be between 1 and the number of keys")
        limit = {"top": 3, "sh": 15}.get(ctx, 20)
        if n > limit:
            raise ValueError(f"at most {limit} keys in {ctx} multisig")
        if ctx == "sh" and sum(len(x.pubkey) + 1 if x.pubkey else 34 for x in keys) + 3 > 520:
            raise ValueError("redeem script over 520 bytes")
        return Node(name, keys, threshold=k)
    if name in ("raw", "addr"):
        if ctx != "top":
            raise ValueError(f"{name}() only at top level")
        if name == "raw":
            try:
                return Node(name, data=bytes.fromhex(inner))
            except ValueError:
                raise ValueError("raw() needs hex") from None
        for net in ("main", "test", "regtest"):
            try:
                return Node(name, data=addr_mod.address_to_script(inner, net))
            except ValueError:
                continue
        raise ValueError("invalid address in addr()")
    if name == "tr":
        if ctx != "top":
            raise ValueError("tr() only at top level")
        args = _split_args(inner)
        if len(args) > 2:
            raise ValueError("tr() takes a key and an optional tree")
        key = parse_key(args[0], "tr")
        tree = _parse_tree(args[1]) if len(args) == 2 else None
        return Node(name, [key], tree=tree)
    raise ValueError(f"unknown script expression {name}()")


def _parse_tree(s: str):
    if s.startswith("{"):
        if not s.endswith("}"):
            raise ValueError("unbalanced braces in tree")
        parts = _split_args(s[1:-1])
        if len(parts) != 2:
            raise ValueError("a tree branch has exactly two children")
        return (_parse_tree(parts[0]), _parse_tree(parts[1]))
    node = _parse_expr(s, "tr")
    if node.kind not in ("pk", "pkh"):
        raise ValueError(f"{node.kind}() not supported as a tapscript leaf")
    return node


# ---------------- script generation ----------------

def _multisig_script(k, pubkeys, sort):
    if sort:
        pubkeys = sorted(pubkeys)
    return push_int(k) + b"".join(push_data(p) for p in pubkeys) + push_int(len(pubkeys)) + b"\xae"


def _inner_script(node: Node, i: int, ctx: str) -> bytes:
    """Script for pk/pkh/multi (used directly, as redeem script or witness script)."""
    if node.kind == "pk":
        pub = _key_for_ctx(node.keys[0].derive(i)[0], ctx)
        return push_data(pub) + b"\xac"
    if node.kind == "pkh":
        pub = _key_for_ctx(node.keys[0].derive(i)[0], ctx)
        return b"\x76\xa9\x14" + hash160(pub) + b"\x88\xac"
    if node.kind in ("multi", "sortedmulti"):
        return _multisig_script(node.threshold, [k.derive(i)[0] for k in node.keys], node.kind == "sortedmulti")
    raise ValueError(node.kind)


def _tree_root(tree, i):
    if isinstance(tree, tuple):
        return tapbranch_hash(_tree_root(tree[0], i), _tree_root(tree[1], i))
    return tapleaf_hash(_inner_script(tree, i, "tr"), LEAF_TAPSCRIPT)


def tree_leaves(tree, i, path=()):
    """[(leaf_script, merkle_path)] for building control blocks."""
    if tree is None:
        return []
    if isinstance(tree, tuple):
        left = tree_leaves(tree[0], i)
        right = tree_leaves(tree[1], i)
        lh, rh = _tree_root(tree[0], i), _tree_root(tree[1], i)
        return [(s, p + [rh]) for s, p in left] + [(s, p + [lh]) for s, p in right]
    return [(_inner_script(tree, i, "tr"), [])]


@dataclass
class Descriptor:
    node: Node
    text: str

    def is_range(self) -> bool:
        return self.node.is_range()

    def scripts(self, i: int = 0) -> List[bytes]:
        """Output scripts for child index i (combo() gives several)."""
        n = self.node
        if n.kind in ("pk", "pkh", "multi", "sortedmulti"):
            return [_inner_script(n, i, "top")]
        if n.kind == "wpkh":
            return [addr_mod.p2wpkh_script(n.keys[0].derive(i)[0])]
        if n.kind == "sh":
            return [addr_mod.p2sh_script(hash160(self.redeem_script(i)))]
        if n.kind == "wsh":
            return [addr_mod.p2wsh_script(self.witness_script(i))]
        if n.kind == "combo":
            pub = n.keys[0].derive(i)[0]
            out = [push_data(pub) + b"\xac", addr_mod.p2pkh_script(hash160(pub))]
            if len(pub) == 33:
                wpkh = addr_mod.p2wpkh_script(pub)
                out += [wpkh, addr_mod.p2sh_script(hash160(wpkh))]
            return out
        if n.kind in ("raw", "addr"):
            return [n.data]
        if n.kind == "tr":
            return [addr_mod.p2tr_script(self.taproot_output_key(i))]
        raise ValueError(n.kind)

    def script_pubkey(self, i: int = 0) -> bytes:
        return self.scripts(i)[0]

    def address(self, i: int = 0, network: str = "main") -> str:
        return addr_mod.script_to_address(self.script_pubkey(i), network)

    # helpers the PSBT updater uses
    def redeem_script(self, i: int = 0) -> Optional[bytes]:
        n = self.node
        if n.kind != "sh":
            return None
        sub = n.sub
        if sub.kind == "wpkh":
            return addr_mod.p2wpkh_script(sub.keys[0].derive(i)[0])
        if sub.kind == "wsh":
            return addr_mod.p2wsh_script(_inner_script(sub.sub, i, "wsh"))
        return _inner_script(sub, i, "sh")

    def witness_script(self, i: int = 0) -> Optional[bytes]:
        n = self.node
        if n.kind == "wsh":
            return _inner_script(n.sub, i, "wsh")
        if n.kind == "sh" and n.sub.kind == "wsh":
            return _inner_script(n.sub.sub, i, "wsh")
        return None

    def internal_key(self, i: int = 0) -> bytes:
        return _key_for_ctx(self.node.keys[0].derive(i)[0], "tr")

    def merkle_root(self, i: int = 0) -> bytes:
        return _tree_root(self.node.tree, i) if self.node.tree is not None else b""

    def taproot_output_key(self, i: int = 0) -> bytes:
        return taproot_output_key(self.internal_key(i), self.merkle_root(i))

    def all_keys(self):
        out, stack = [], [self.node]
        while stack:
            n = stack.pop()
            out += n.keys
            if n.sub:
                stack.append(n.sub)
            t = [n.tree] if n.tree is not None else []
            while t:
                x = t.pop()
                if isinstance(x, tuple):
                    t += list(x)
                else:
                    out += x.keys
        return out

    def key_origins(self, i: int = 0):
        """{pubkey_bytes: (fingerprint, path)} for every key (used for PSBT bip32 fields)."""
        res = {}
        for k in self.all_keys():
            pub, _, (fp, path) = k.derive(i)
            if fp is not None:
                res[pub] = (fp, path)
        return res

    def private_keys(self, i: int = 0):
        """{pubkey_bytes: seckey} for keys given as WIF or xprv."""
        res = {}
        for k in self.all_keys():
            pub, sk, _ = k.derive(i)
            if sk is not None:
                res[pub] = sk
        return res


def parse(text: str, require_checksum: bool = False) -> Descriptor:
    body = split_checksum(text.strip(), require_checksum)
    return Descriptor(_parse_expr(body, "top"), body)
