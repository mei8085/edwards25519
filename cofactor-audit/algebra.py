#!/usr/bin/env python3
"""
Independent, exact-integer recomputation for cofactor-identity-map.md.

This script does NOT import or run any code from the edwards25519 module.
It re-derives, from the curve equation alone:

  * the field prime p = 2^255 - 19 and the scalar/group order l = 2^252 + ...;
  * the curve constant d and cross-checks it against the byte constant in
    edwards25519.go and against the sqrt(-1) limb constant in field/fe.go;
  * the full rational 8-torsion subgroup E[8] (all 8 points), their canonical
    RFC 8032 encodings and orders;
  * the map M(e) = Enc(8 * Dec(e)) and its collision classes;
  * a generic collision class built from the RFC 8032 generator B;
  * the three-way predicate separation: decode success / original-point equal /
    mapped-encoding equal, including the repository's own non-canonical vectors.

Run (stdlib only, isolated mode):
    python3 -I cofactor-audit/algebra.py

All arithmetic is exact modulo p or l; no floating point, no dependencies.
"""

import sys

# ---------------------------------------------------------------- constants

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493  # RFC 8032 group order
D = (-121665 * pow(121666, -1, P)) % P

# d as the 32 bytes literally listed in edwards25519.go (source order).
D_GO_BYTES = bytes.fromhex(
    "a3785913ca4deb75abd841414d0a7000"
    "98e879777940c78c73fe6f2bee6c0352"
)
D_GO = int.from_bytes(D_GO_BYTES, "little")

# sqrtM1 limbs from field/fe.go:
#   {1718705420411056, 234908883556509, 2233514472574048,
#    2117202627021982, 765476049583133}
SQRT_M1_LIMBS = (1718705420411056, 234908883556509,
                 2233514472574048, 2117202627021982, 765476049583133)
SQRT_M1_GO = sum(limb << (51 * i) for i, limb in enumerate(SQRT_M1_LIMBS))

# RFC 8032 canonical basepoint encoding (edwards25519.go `generator`).
B_HEX = ("5866666666666666666666666666666666666666666666666666666666666666")
# The low-order vector used by TestMultByCofactor (extra_test.go:60).
LOW_ORDER_TEST_HEX = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"

FAILURES = []


def check(cond, msg):
    print(("  PASS  " if cond else "  FAIL  ") + msg)
    if not cond:
        FAILURES.append(msg)


def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


# ------------------------------------------------------------- field helpers

def tonelli_shanks(n, p):
    """Return a square root of n mod prime p, or None. p % 4 == 1 here."""
    n %= p
    if n == 0:
        return 0
    if pow(n, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(n, (p + 1) // 4, p)
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    c = pow(z, q, p)
    x = pow(n, (q + 1) // 2, p)
    t = pow(n, q, p)
    m = s
    while t != 1:
        i, tt = 1, t * t % p
        while tt != 1:
            tt = tt * tt % p
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        x = x * b % p
        t = t * b * b % p
        c = b * b % p
        m = i
    return x


def legendre(n, p):
    return pow(n % p, (p - 1) // 2, p)


# ------------------------------------------------------- Edwards group (affine)
# Curve: -x^2 + y^2 = 1 + d x^2 y^2 over F_P.
# Unified twisted-Edwards addition (RFC 8032 / eprint 2008/522):
#   x3 = (x1 y2 + x2 y1) / (1 + d x1 x2 y1 y2)
#   y3 = (y1 y2 + x1 x2) / (1 - d x1 x2 y1 y2)

O = (0, 1)  # identity (0,1)


def eadd(a, b):
    x1, y1 = a
    x2, y2 = b
    xy = x1 * x2 * y1 * y2 % P
    den_x = (1 + D * xy) % P
    den_y = (1 - D * xy) % P
    assert den_x != 0 and den_y != 0, "addition denominator zero"
    x3 = (x1 * y2 + x2 * y1) % P * pow(den_x, -1, P) % P
    y3 = (y1 * y2 + x1 * x2) % P * pow(den_y, -1, P) % P
    return (x3, y3)


def eneg(a):
    return ((-a[0]) % P, a[1])


def emul(a, k):
    """Scalar multiplication by integer k >= 0 via double-and-add."""
    assert k >= 0
    r = O
    q = a
    while k:
        if k & 1:
            r = eadd(r, q)
        q = eadd(q, q)
        k >>= 1
    return r


def on_curve(pt):
    x, y = pt
    return (y * y - x * x - 1 - D * x * x * y * y) % P == 0


# ------------------------------------------------------------- wire encoding
# RFC 8032 / this repo's Point.Bytes: 32 bytes little-endian y (255 bits),
# bit 255 = sign bit of x; this repo defines sign = x mod 2 (IsNegative is
# the LSB of the canonical x encoding, field/fe.go:292).

def encode(pt):
    x, y = pt
    assert 0 <= y < P and y < 1 << 255
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out).hex()


def decode(hexstr):
    """Mimic Point.SetBytes + the sign convention; return (point, canonical_hex).

    Returns None when the encoding does not represent a curve point
    (the SqrtRatio wasSquare == 0 case in edwards25519.go:172).
    """
    b = bytes.fromhex(hexstr)
    assert len(b) == 32
    sign = b[31] >> 7
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    ym = y % P
    num = (ym * ym - 1) % P
    den = (1 + D * ym * ym) % P
    x2 = num * pow(den, -1, P) % P
    r = tonelli_shanks(x2, P)
    if r is None:
        return None
    # SetBytes's SqrtRatio returns the even root (Absolute), then the sign
    # bit selects the odd root when set.
    if r & 1:
        r = (-r) % P  # make r the even root
    x = r if sign == 0 else (-r) % P
    return (x, ym)


def map_identity(hexstr):
    """The protocol map under analysis: M(e) = Enc(8 * Dec(e))."""
    pt = decode(hexstr)
    if pt is None:
        return None
    return encode(emul(pt, 8))


# ------------------------------------------------------------------- report

section("1. Field / curve / group constants (recomputed, no library code)")
print(f"p = 2^255 - 19 = {P}")
print(f"p mod 8 = {P % 8}   (=> (-1/p) = {legendre(-1, P):+d}, "
      f"2^((p-1)/2) = {pow(2, (P - 1) // 2, P)} = Legendre(2,p))")
print(f"l = {L}")
print(f"l mod 8 = {L % 8};  l mod 4 = {L % 4}")
print(f"8*l = {8 * L}")
print(f"d (from -121665/121666) = {D}")
print(f"d (from edwards25519.go byte constant) = {D_GO}")
check(D == D_GO, "computed d equals the d byte constant in edwards25519.go")
s_sqrtm1 = pow(2, (P - 1) // 4, P)
print(f"sqrt(-1) candidate 2^((p-1)/4) = {s_sqrtm1}")
print(f"  squared mod p = {s_sqrtm1 * s_sqrtm1 % P} (must be p-1 = -1)")
print(f"  Go sqrtM1 limb reconstruction = {SQRT_M1_GO}")
check(s_sqrtm1 * s_sqrtm1 % P == P - 1, "2^((p-1)/4)^2 == -1 mod p")
check(s_sqrtm1 == SQRT_M1_GO, "matches sqrtM1 limbs in field/fe.go:390")
check((s_sqrtm1 & 1) == 0, "the SqrtRatio 'non-negative' root is even (LSB=0)")
print(f"Legendre(d, p) = {legendre(D, P)}  (1 = d is a square, -1 = non-square; "
      f"this is what makes the Edwards addition law complete)")
inv8_mod_l = pow(8, -1, L)
print(f"8^{-1} mod l = {inv8_mod_l}")
print(f"(3*l + 1)//8 = {(3 * L + 1) // 8}  (l ≡ 5 mod 8 gives this closed form)")
check(inv8_mod_l == (3 * L + 1) // 8 and (8 * inv8_mod_l) % L == 1,
      "8^{-1} mod l = (3l+1)/8 and 8 * that ≡ 1 mod l")

section("2. Decode the RFC 8032 generator B and confirm its prime-order role")
B = decode(B_HEX)
print(f"B = decode({B_HEX[:16]}...)")
print(f"  affine (x,y) = ({B[0]})")
print(f"                 ({B[1]})")
check(on_curve(B), "B is on the curve")
check(encode(B) == B_HEX, "B re-encodes to the canonical generator bytes")
LB = emul(B, L)
print(f"l*B = {LB}  (O = {O})")
check(LB == O and B != O, "l * B = O and B != O  (B generates the order-l subgroup H)")
B8 = emul(B, 8)
print(f"M(B) = Enc(8B) = {encode(B8)}")
check(emul(B8, L) == O, "8B lies in the prime-order subgroup H")
check(emul(B8, inv8_mod_l) == B, "[8^{-1}_l] * (8B) = B  (x8 is a bijection on H)")

section("3. Enumerate ker(x8) = E[8], the rational 8-torsion subgroup")
T2 = (0, P - 1)  # (0,-1): the unique order-2 point (P = -P => x=0, y^2=1)
check(on_curve(T2) and eadd(T2, T2) == O, "T2=(0,-1) has order 2")
P4_EVEN = (s_sqrtm1, 0)      # even root -> canonical encoding 00..00
P4_ODD = ((-s_sqrtm1) % P, 0)  # odd root  -> canonical encoding 00..0080
check(eadd(P4_EVEN, P4_EVEN) == T2, "2*(sqrt(-1)_even, 0) = T2  (order 4)")
check(eadd(P4_ODD, P4_ODD) == T2, "2*(-sqrt(-1)_odd, 0) = T2  (order 4)")
check(encode(P4_EVEN) == "00" * 32, "canonical encoding of (s_even,0) is 0000...0000")
check(encode(P4_ODD) == "00" * 31 + "80", "canonical encoding of (-s_odd,0) is 00..0080")

# Find an order-8 generator Q8 by solving 2Q = P4_EVEN.
# Doubling y-coordinate zero implies y^2 + x^2 = 0, so y = r x with r = +/- s.
# The x-coordinate equation for target X = s yields:
#   r = +s: d z^2 + 2 z - 1 = 0,  z = x^2  -> z = (-1 + sqrt(1+d))/d
#   r = -s: d z^2 - 2 z - 1 = 0
sqrt_1p_d = tonelli_shanks((1 + D) % P, P)
print(f"sqrt(1+d) mod p exists: {sqrt_1p_d is not None}")
candidates = []
for r_sign, coeff_b in ((+1, +2), (-1, -2)):
    # d z^2 + b z - 1 = 0 with b = +/-2 ; z = (-b + sqrt(b^2+4d))/(2d)
    disc = (coeff_b * coeff_b + 4 * D) % P  # = 4(1+d)
    sq = tonelli_shanks(disc, P)
    assert sq is not None
    for z in ((-coeff_b + sq) % P * pow(2 * D, -1, P) % P,
              (-coeff_b - sq) % P * pow(2 * D, -1, P) % P):
        xroot = tonelli_shanks(z, P)
        if xroot is None:
            continue
        r = r_sign * s_sqrtm1 % P
        for x in (xroot, (-xroot) % P):
            y = r * x % P
            Q = (x, y)
            # The curve equation itself selects the r = -s branch; keep only
            # genuine curve points whose doubling is exactly P4_EVEN.
            if on_curve(Q) and emul(Q, 2) == P4_EVEN:
                candidates.append(Q)
# Deduplicate and keep points whose double is exactly P4_EVEN.
q8 = None
seen = set()
for Q in candidates:
    key = (Q[0] % P, Q[1] % P)
    if key in seen:
        continue
    seen.add(key)
    if emul(Q, 2) == P4_EVEN and emul(Q, 8) == O and emul(Q, 4) != O:
        q8 = Q
        break
check(q8 is not None, "solved an order-8 generator Q8 with 2 Q8 = P4_even")
if q8 is None:
    print("candidates:", candidates)
    sys.exit(1)

TORSION = [emul(q8, k) for k in range(8)]  # <Q8> = E[8]
print()
print(" k  order-of-kQ  canonical encoding (hex)                          M(enc)=Enc(8P)")
torsion_rows = []
for k, T in enumerate(TORSION):
    order = next(n for n in range(1, 9) if emul(T, n) == O)
    enc = encode(T)
    m = map_identity(enc)
    torsion_rows.append((k, order, enc, m, T))
    print(f" {k}   {order}             {enc}   {m}")
check(len({encode(T) for T in TORSION}) == 8, "E[8] has 8 distinct canonical encodings")
check(all(emul(T, 8) == O for T in TORSION), "every E[8] point satisfies 8T = O")
check(all(map_identity(encode(T)) == "01" + "00" * 31 for T in TORSION),
      "M maps all 8 torsion encodings to the identity encoding 0100...00")
torsion_encs = {row[2] for row in torsion_rows}
check(LOW_ORDER_TEST_HEX in torsion_encs,
      "repo TestMultByCofactor vector 26e8...fc85 is one of the 8 E[8] encodings")
low = decode(LOW_ORDER_TEST_HEX)
low_order = next(row[1] for row in torsion_rows if row[2] == LOW_ORDER_TEST_HEX)
print(f"  repo low-order vector has order {low_order} (TestMultByCofactor only "
      f"asserts 8*P == O)")
# Sanity: the four explicit landmarks are in the table.
check("01" + "00" * 31 in torsion_encs, "table contains O encoding 0100...00")
check("ec" + "ff" * 30 + "7f" in torsion_encs, "table contains T2 encoding ecff...ff7f")
check("00" * 32 in torsion_encs, "table contains P4_even encoding 0000...0000")
check("00" * 31 + "80" in torsion_encs, "table contains P4_odd encoding 00...0080")

section("4. Fiber of M over a normal H identity: class {B + T : T in E[8]}")
mB = encode(B8)
print(f"common mapped identity M(B) = {mB}")
print()
print(" original identity P = B + T_i                      original encoding        M(P)")
class_rows = []
for i, T in enumerate(TORSION):
    Q = eadd(B, T)
    enc_q = encode(Q)
    m_q = map_identity(enc_q)
    class_rows.append((i, TORSION[i], Q, enc_q, m_q))
    print(f" T{i} (ord {torsion_rows[i][1]})  {enc_q}  {m_q}")
check(all(row[4] == mB for row in class_rows),
      "all 8 distinct originals B+T_i map to the SAME mapped identity M(B)")
check(len({row[3] for row in class_rows}) == 8,
      "the 8 preimages have 8 distinct canonical original encodings")
# Homomorphism check on random-ish small multiples.
P1 = emul(B, 3)
P2 = emul(B, 5)
lhs = encode(emul(eadd(P1, P2), 8))
rhs_pt = eadd(emul(P1, 8), emul(P2, 8))
check(lhs == encode(rhs_pt), "M(P+Q) = M(P) + M(Q)  (x8 is a group homomorphism)")
# Injectivity on H for distinct scalar multiples.
mapped = {encode(emul(emul(B, k), 8)) for k in range(1, 17)}
check(len(mapped) == 16, "M is injective on H: M(kB) distinct for k=1..16")

section("5. The three predicates, judged separately")
O_CANON = "01" + "00" * 31
noncanon_sign0 = "01" + "00" * 30 + "80"          # y=1, x=0 sign bit set (repo test)
noncanon_yp1 = "ee" + "ff" * 31                   # y = p+1, sign bit set (repo test)
invalid_vec = "ef" + "ff" * 30 + "7f"              # repo TestInvalidEncodings vector
cases = [
    ("canonical identity O", O_CANON),
    ("non-canonical y=1,sign-", noncanon_sign0),
    ("non-canonical y=p+1,sign-", noncanon_yp1),
    ("repo invalid vector efff...7f", invalid_vec),
    ("all-zero (order-4 P4_even)", "00" * 32),
    ("all-zero sign bit (P4_odd)", "00" * 31 + "80"),
    ("repo low-order 26e8...c85", LOW_ORDER_TEST_HEX),
    ("generator B", B_HEX),
]
print(f"{'case':32s} {'decode':6s} {'canonical re-encode':66s} {'M(e)'}")
decoded_pts = {}
for name, hx in cases:
    pt = decode(hx)
    ok = pt is not None
    canon = encode(pt) if ok else "-"
    m = map_identity(hx) if ok else "-"
    decoded_pts[name] = pt
    print(f"{name:32s} {str(ok):6s} {canon:66s} {m}")
check(decode(invalid_vec) is None, "invalid vector fails decoding (SetBytes error)")
check(decode(noncanon_sign0) == O and decode(noncanon_yp1) == O,
      "both non-canonical identity encodings decode to the SAME point O")
check(encode(decode(noncanon_sign0)) == O_CANON and
      encode(decode(noncanon_yp1)) == O_CANON,
      "Bytes() canonicalizes both aliases to 0100...00")

def same_point(h1, h2):
    p1, p2 = decode(h1), decode(h2)
    return p1 is not None and p2 is not None and p1 == p2

def same_mapped(h1, h2):
    m1, m2 = map_identity(h1), map_identity(h2)
    return m1 is not None and m2 is not None and m1 == m2

print()
print("Predicate matrix (True/False):")
pairs = [
    ("O_canon vs O_noncannon_sign", O_CANON, noncanon_sign0, True),
    ("O_canon vs O_noncannon_yp1", O_CANON, noncanon_yp1, True),
    ("O_canon vs P4_allzero", O_CANON, "00" * 32, False),
    ("P4_allzero vs P4_sign80", "00" * 32, "00" * 31 + "80", False),
    ("T_26e8 vs O_canon (orig)", LOW_ORDER_TEST_HEX, O_CANON, False),
    ("T_26e8 vs O_canon (mapped)", LOW_ORDER_TEST_HEX, O_CANON, None),
    ("B vs B+T0=B (same original)", B_HEX, class_rows[0][3], True),
    ("B vs B+T1 (torsion shift)", B_HEX, class_rows[1][3], False),
    ("B vs B+T1 (mapped)", B_HEX, class_rows[1][3], None),
]
for name, a, b, expect_orig in pairs:
    do = same_point(a, b)
    dm = same_mapped(a, b)
    if expect_orig is True:
        check(do and dm, f"{name}: OrigEq=True and MappedEq=True")
    elif expect_orig is False:
        check((not do) and dm, f"{name}: OrigEq=False but MappedEq=True (collision)")
    else:
        print(f"  info  {name:38s} OrigEq={do!s:5s} MappedEq={dm!s}")

# Probe a vector commonly quoted in third-party "small order key" lists.
CIRCULATING_HEX = "c7176a703d4d815452183b109c14993c19750e6d51973f8a369b62595c947a00"
cp = decode(CIRCULATING_HEX)
print()
print(f"probe circulating vector {CIRCULATING_HEX}")
if cp is None:
    print("  -> does NOT decode as a point on this curve with this decoder")
else:
    order = next((n for n in range(1, 9) if emul(cp, n) == O), None)
    print(f"  -> decodes; canonical={encode(cp)}; order(<=8)={order}; "
          f"M={map_identity(CIRCULATING_HEX)}; in derived E[8] table="
          f"{encode(cp) in torsion_encs}")
# Explicit torsion pairwise: distinct originals, equal mapped.
orig_distinct = all(
    decode(torsion_rows[i][2]) != decode(torsion_rows[j][2])
    for i in range(8) for j in range(i + 1, 8))
mapped_equal = len({row[3] and map_identity(row[2]) for row in torsion_rows}) == 1
check(orig_distinct, "the 8 torsion encodings are 8 DISTINCT original points")
check(mapped_equal, "yet their mapped identities are all EQUAL")

section("6. Kernel / quotient summary")
print("G = E(F_p), |G| = 8*l (l prime, l odd => v2(|G|)=3)")
print("psi: G -> G, psi(P) = 8P")
print("ker psi = G[8] = <Q8> =", [row[2] for row in torsion_rows])
print("im psi  = H = the unique subgroup of order l = <B>")
print("G ≅ E[8] × H (coprime orders); psi kills E[8] and is x8 on H,")
print("which is an automorphism because gcd(8,l)=1, inverse scalar 8^-1 mod l.")
print("Fiber size of M = |ker psi| = 8 for every mapped identity.")
print("Information lost by M: the E[8] coset label t in Z/8 (3 bits),")
print("i.e. which torsion translate P = H' + T was submitted; the original")
print("32-byte encoding is not recoverable from M(e).")

section("DONE")
if FAILURES:
    print(f"\n{len(FAILURES)} CHECK(S) FAILED:")
    for f in FAILURES:
        print("  -", f)
    sys.exit(1)
print("All independent algebra checks passed.")
