"""BIP341 Taproot: leaf and branch hashes, key tweaking, control blocks.

Output key Q = P + t*G with t = TaggedHash("TapTweak", P || merkle_root).
A script path spend reveals one leaf plus a control block:
  byte0 = leaf_version | parity(Q.y), then P (32 bytes), then the Merkle path.
"""

from keyforge.hashes import tagged_hash
from keyforge.secp256k1 import N, g_mul, lift_x

from .serialize import ser_string

LEAF_TAPSCRIPT = 0xC0
TAPROOT_CONTROL_BASE_SIZE = 33
TAPROOT_CONTROL_NODE_SIZE = 32
TAPROOT_CONTROL_MAX_NODE_COUNT = 128


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_TAPSCRIPT) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + ser_string(script))


def tapbranch_hash(a: bytes, b: bytes) -> bytes:
    if b < a:
        a, b = b, a
    return tagged_hash("TapBranch", a + b)


def taptweak(internal_xonly: bytes, merkle_root: bytes = b"") -> int:
    t = int.from_bytes(tagged_hash("TapTweak", internal_xonly + (merkle_root or b"")), "big")
    if t >= N:
        raise ValueError("tweak out of range")
    return t


def tweak_pubkey(internal_xonly: bytes, merkle_root: bytes = b""):
    """Return (output_xonly, parity) or raise ValueError."""
    p = lift_x(int.from_bytes(internal_xonly, "big"))
    if p is None:
        raise ValueError("internal key is not a valid x coordinate")
    q = p + g_mul(taptweak(internal_xonly, merkle_root))
    if q.is_infinity:
        raise ValueError("tweaked key is infinity")
    return q.xonly(), q.y & 1


def taproot_output_key(internal_xonly: bytes, merkle_root: bytes = b"") -> bytes:
    return tweak_pubkey(internal_xonly, merkle_root)[0]


def tweak_seckey(seckey: int, merkle_root: bytes = b"") -> int:
    """Private key for the output key (key path spending)."""
    p = g_mul(seckey)
    d = seckey if p.y % 2 == 0 else N - seckey
    return (d + taptweak(p.xonly(), merkle_root)) % N


def verify_commitment(control: bytes, program: bytes, leaf_hash: bytes) -> bool:
    """Check that the control block links this leaf to the output key."""
    p = control[1:33]
    k = leaf_hash
    for i in range(33, len(control), 32):
        k = tapbranch_hash(k, control[i:i + 32])
    try:
        q, parity = tweak_pubkey(p, k)
    except ValueError:
        return False
    return q == program and parity == (control[0] & 1)


# ---------- script trees ----------

def build_tree(tree):
    """Walk a BIP341-vector style tree.

    tree is None, a leaf dict {"script": hex, "leafVersion": int}, or a list
    of two subtrees. Returns (merkle_root, leaves) where leaves is a list of
    (leaf_dict, leaf_hash, path_hashes) in tree order.
    """
    if tree is None:
        return b"", []
    if isinstance(tree, dict):
        h = tapleaf_hash(bytes.fromhex(tree["script"]), tree["leafVersion"])
        return h, [(tree, h, [])]
    left_hash, left = build_tree(tree[0])
    right_hash, right = build_tree(tree[1])
    leaves = [(lf, h, path + [right_hash]) for lf, h, path in left]
    leaves += [(lf, h, path + [left_hash]) for lf, h, path in right]
    return tapbranch_hash(left_hash, right_hash), leaves


def control_block(internal_xonly: bytes, merkle_root: bytes, leaf_version: int, path) -> bytes:
    _, parity = tweak_pubkey(internal_xonly, merkle_root)
    return bytes([leaf_version | parity]) + internal_xonly + b"".join(path)
