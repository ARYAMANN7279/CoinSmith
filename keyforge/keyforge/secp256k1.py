"""The secp256k1 curve: y^2 = x^3 + 7 over the prime field F_p.

Public API works with affine points (class Point). Scalar multiplication runs
internally in Jacobian coordinates (X, Y, Z) with x = X/Z^2, y = Y/Z^3, which
avoids one modular inverse per addition. Multiples of G use a precomputed
table of G * 2^i, so signing and key derivation skip all doublings.

This is educational code: it is NOT constant time and must never touch keys
that guard real money.
"""

P = 2**256 - 2**32 - 977  # 0xFFFF...FFFE FFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _inv(a: int, m: int = P) -> int:
    return pow(a, -1, m)


# ---------- Jacobian arithmetic (None = point at infinity) ----------

def _jdouble(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    ysq = y * y % P
    s = 4 * x * ysq % P
    m = 3 * x * x % P  # a = 0 for secp256k1
    nx = (m * m - 2 * s) % P
    ny = (m * (s - nx) - 8 * ysq * ysq) % P
    nz = 2 * y * z % P
    return (nx, ny, nz)


def _jadd(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1s = z1 * z1 % P
    z2s = z2 * z2 % P
    u1 = x1 * z2s % P
    u2 = x2 * z1s % P
    s1 = y1 * z2s * z2 % P
    s2 = y2 * z1s * z1 % P
    if u1 == u2:
        if s1 != s2:
            return None  # p == -q
        return _jdouble(p)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    h2 = h * h % P
    h3 = h * h2 % P
    u1h2 = u1 * h2 % P
    nx = (r * r - h3 - 2 * u1h2) % P
    ny = (r * (u1h2 - nx) - s1 * h3) % P
    nz = h * z1 * z2 % P
    return (nx, ny, nz)


def _to_affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = _inv(z)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _jmul(p, k):
    """Plain double-and-add on a Jacobian point."""
    result = None
    addend = p
    while k:
        if k & 1:
            result = _jadd(result, addend)
        addend = _jdouble(addend)
        k >>= 1
    return result


class Point:
    """An affine point on secp256k1. Point.INF is the point at infinity."""

    __slots__ = ("x", "y")

    def __init__(self, x, y):
        self.x = x
        self.y = y

    @property
    def is_infinity(self) -> bool:
        return self.x is None

    def on_curve(self) -> bool:
        if self.is_infinity:
            return True
        return (self.y * self.y - self.x ** 3 - 7) % P == 0

    def __eq__(self, other):
        return isinstance(other, Point) and self.x == other.x and self.y == other.y

    def __hash__(self):
        return hash((self.x, self.y))

    def __repr__(self):
        if self.is_infinity:
            return "Point(INF)"
        return f"Point({self.x:064x}, {self.y:064x})"

    def __neg__(self):
        if self.is_infinity:
            return self
        return Point(self.x, (-self.y) % P)

    def _jac(self):
        return None if self.is_infinity else (self.x, self.y, 1)

    @staticmethod
    def _from_jac(j):
        a = _to_affine(j)
        return INF if a is None else Point(a[0], a[1])

    def __add__(self, other):
        return Point._from_jac(_jadd(self._jac(), other._jac()))

    def __sub__(self, other):
        return self + (-other)

    def __mul__(self, k: int):
        k %= N
        if self == G:
            return g_mul(k)
        return Point._from_jac(_jmul(self._jac(), k))

    __rmul__ = __mul__

    @property
    def has_even_y(self) -> bool:
        return self.y % 2 == 0

    # ---------- SEC1 encoding ----------

    def sec(self, compressed: bool = True) -> bytes:
        if self.is_infinity:
            raise ValueError("cannot serialize the point at infinity")
        if compressed:
            return bytes([2 + (self.y & 1)]) + self.x.to_bytes(32, "big")
        return b"\x04" + self.x.to_bytes(32, "big") + self.y.to_bytes(32, "big")

    def xonly(self) -> bytes:
        """32-byte x coordinate (BIP340 public key form)."""
        return self.x.to_bytes(32, "big")

    @classmethod
    def parse(cls, data: bytes) -> "Point":
        """Parse a 33-byte compressed or 65-byte uncompressed SEC1 key.

        Raises ValueError for anything that is not a valid point. Hybrid keys
        (prefix 06/07) are rejected: Bitcoin Core's STRICTENC rejects them and
        no wallet makes them.
        """
        if len(data) == 33 and data[0] in (2, 3):
            x = int.from_bytes(data[1:], "big")
            pt = lift_x(x)
            if pt is None:
                raise ValueError("x is not on the curve")
            if (pt.y & 1) != (data[0] & 1):
                pt = -pt
            return pt
        if len(data) == 65 and data[0] == 4:
            x = int.from_bytes(data[1:33], "big")
            y = int.from_bytes(data[33:], "big")
            if x >= P or y >= P:
                raise ValueError("coordinate out of range")
            pt = cls(x, y)
            if not pt.on_curve():
                raise ValueError("point is not on the curve")
            return pt
        raise ValueError("bad public key encoding")


INF = Point(None, None)
G = Point(GX, GY)


def lift_x(x: int):
    """Return the point with this x and an even y, or None (BIP340 lift_x)."""
    if not 0 <= x < P:
        return None
    ysq = (pow(x, 3, P) + 7) % P
    y = pow(ysq, (P + 1) // 4, P)  # p = 3 mod 4, so this is a square root
    if y * y % P != ysq:
        return None
    return Point(x, y if y % 2 == 0 else P - y)


# Precompute G * 2^i for i in 0..255 (Jacobian), so k*G is only additions.
_G_TABLE = []
_cur = (GX, GY, 1)
for _ in range(256):
    _G_TABLE.append(_cur)
    _cur = _jdouble(_cur)
del _cur


def g_mul(k: int) -> Point:
    """k * G using the precomputed doubling table."""
    k %= N
    acc = None
    i = 0
    while k:
        if k & 1:
            acc = _jadd(acc, _G_TABLE[i])
        k >>= 1
        i += 1
    return Point._from_jac(acc)


def lin_comb(a: int, pa: Point, b: int, pb: Point) -> Point:
    """a*pa + b*pb with Shamir's trick (one shared doubling chain).

    Signature verification needs u1*G + u2*Q; doing both in one pass is about
    twice as fast as two separate multiplications.
    """
    a %= N
    b %= N
    ja, jb = pa._jac(), pb._jac()
    jab = _jadd(ja, jb)
    acc = None
    for i in range(max(a.bit_length(), b.bit_length()) - 1, -1, -1):
        acc = _jdouble(acc)
        bit_a = (a >> i) & 1
        bit_b = (b >> i) & 1
        if bit_a and bit_b:
            acc = _jadd(acc, jab)
        elif bit_a:
            acc = _jadd(acc, ja)
        elif bit_b:
            acc = _jadd(acc, jb)
    return Point._from_jac(acc)
