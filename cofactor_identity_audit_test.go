// Copyright (c) 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"encoding/hex"
	"math/big"
	"testing"
)

// This file is the executable, code-base-bound half of the analysis in
// cofactor-identity-map.md. The independent algebraic derivation lives in
// cofactor-audit/algebra.py (exact integer arithmetic, no library code); the
// vectors below are its output and are here cross-checked against the actual
// decoding / group-operation / encoding implementation in this package.
//
// Run:
//
//	go test -run TestCofactorIdentityMapAudit -v .
//
// Every invariant asserted here is also used by the report's tables.

// expectedTorsion is E[8] = ker(P -> 8P) in the order produced by the
// independent Python enumeration (k = 0..7 over a solved order-8 generator).
// The second column is the point order.
var expectedTorsion = []struct {
	hex   string
	order int
}{
	{"0100000000000000000000000000000000000000000000000000000000000000", 1}, // O = (0,1)
	{"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", 8},
	{"0000000000000000000000000000000000000000000000000000000000000000", 4}, // (sqrt(-1)_even, 0)
	{"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", 8}, // TestMultByCofactor vector
	{"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", 2}, // (0,-1)
	{"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 8}, // sign twin of the above
	{"0000000000000000000000000000000000000000000000000000000000000080", 4}, // (-sqrt(-1)_odd, 0)
	{"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", 8},
}

// expectedClassEnc is Enc(B + T_i) for the matching expectedTorsion entry,
// as computed independently by cofactor-audit/algebra.py.
var expectedClassEnc = []string{
	"5866666666666666666666666666666666666666666666666666666666666666", // B + O = B
	"13661d745ad63221ca5da0456fa618713511dc60668aa464e55b09a20ff7fc1d",
	"5252cc0a7f208133b620acbd4537eba2a4123bf0a8c2e4f980c3b31bb69765ea",
	"55ae61520ca466adcc4ae4a32dc1633a5d749c64a5b50f136fc3469f27e487e6",
	"9599999999999999999999999999999999999999999999999999999999999999",
	"da99e28ba529cdde35a25fba9059e78ecaee239f99755b9b1aa4f65df00803e2",
	"9bad33f580df7ecc49df5342bac8145d5bedc40f573d1b067f3c4ce449689a15",
	"98519eadf35b995233b51b5cd23e9cc5a28b639b5a4af0ec903cb960d81b7819",
}

const (
	auditLDecimal       = "7237005577332262213973186563042994240857116359379907606001950938285454250989"
	auditMofB           = "b4b937fca95b2f1e93e41e62fc3c78818ff38a66096fad6e7973e5c90006d321"
	auditCirculating    = "c7176a703d4d815452183b109c14993c19750e6d51973f8a369b62595c947a00"
	auditCirculatingMap = "705af44723d5756781bbcc88119309c74c5a8980223c8504efa424482e3d50d7"
	auditInvalidVec     = "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	auditNoncanonSign   = "0100000000000000000000000000000000000000000000000000000000000080"
	auditNoncanonYp1    = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	auditIdentityHex    = "0100000000000000000000000000000000000000000000000000000000000000"
)

// auditMapIdentity is the protocol map under analysis, implemented exactly
// with the library's public API: decode the received 32-byte encoding with
// Point.SetBytes, clear the cofactor with Point.MultByCofactor (three
// doublings = 8P, extra.go:118), and take the canonical RFC 8032 encoding.
// It returns decodeOK=false when SetBytes rejects the encoding.
func auditMapIdentity(encHex string) (decodeOK bool, canonicalOrig, mapped string, p *Point) {
	enc, err := hex.DecodeString(encHex)
	if err != nil {
		panic(err) // all audit vectors are valid hex
	}
	P, err := new(Point).SetBytes(enc)
	if err != nil {
		return false, "", "", nil
	}
	M := new(Point).MultByCofactor(P)
	return true, hex.EncodeToString(P.Bytes()), hex.EncodeToString(M.Bytes()), P
}

// auditMulBig computes k*P with the library's own Add/Double operations,
// allowing k = l (the Scalar type reduces mod l and cannot represent l).
func auditMulBig(t *testing.T, p *Point, k *big.Int) *Point {
	t.Helper()
	r := NewIdentityPoint()
	q := new(Point).Set(p)
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			r.Set(new(Point).Add(r, q))
		}
		q.Set(new(Point).Double(q))
	}
	return r
}

func auditCheck(t *testing.T, cond bool, msg string) {
	t.Helper()
	if cond {
		t.Logf("AUDIT|   PASS  %s", msg)
	} else {
		t.Logf("AUDIT|   FAIL  %s", msg)
		t.Errorf("AUDIT CHECK FAILED: %s", msg)
	}
}

func TestCofactorIdentityMapAudit(t *testing.T) {
	bigL, _ := new(big.Int).SetString(auditLDecimal, 10)
	B := NewGeneratorPoint()
	I := NewIdentityPoint()

	t.Logf("AUDIT| == 0. code anchors ==")
	auditCheck(t, hex.EncodeToString(B.Bytes()) ==
		"5866666666666666666666666666666666666666666666666666666666666666",
		"generator Bytes() is the RFC 8032 basepoint encoding (edwards25519.go:78)")
	auditCheck(t, hex.EncodeToString(I.Bytes()) == auditIdentityHex,
		"identity canonical encoding is 0100...00 (NOT 32 zero bytes; those are Montgomery)")

	t.Logf("AUDIT| == 1. cross-check the independently derived E[8] table ==")
	torsionPoints := make([]*Point, len(expectedTorsion))
	seenEnc := map[string]bool{}
	for i, tc := range expectedTorsion {
		ok, canon, mapped, P := auditMapIdentity(tc.hex)
		torsionPoints[i] = P
		t.Logf("AUDIT| T[%d] order=%d enc=%s canon=%s M=%s decode=%v",
			i, tc.order, tc.hex, canon, mapped, ok)
		auditCheck(t, ok, "torsion vector decodes with SetBytes: "+tc.hex[:16]+"...")
		auditCheck(t, canon == tc.hex, "torsion encoding is already canonical (Bytes round-trip) for "+tc.hex[:16])
		auditCheck(t, mapped == auditIdentityHex, "M(T_i) = 0100...00 for T["+itoa(i)+"]")
		auditCheck(t, new(Point).MultByCofactor(P).Equal(I) == 1, "8*T_i = O (MultByCofactor) for T["+itoa(i)+"]")
		// Independent order check via repeated doubling/addition.
		cur := NewIdentityPoint()
		order := 0
		for n := 1; n <= 8; n++ {
			cur.Set(new(Point).Add(cur, P))
			if cur.Equal(I) == 1 {
				order = n
				break
			}
		}
		auditCheck(t, order == tc.order, "order of T["+itoa(i)+"] is "+itoa(tc.order)+" (got "+itoa(order)+")")
		if seenEnc[tc.hex] {
			t.Errorf("duplicate torsion encoding %s", tc.hex)
		}
		seenEnc[tc.hex] = true
	}
	auditCheck(t, len(seenEnc) == 8, "E[8] table has 8 distinct canonical encodings")
	for i := 0; i < len(torsionPoints); i++ {
		for j := i + 1; j < len(torsionPoints); j++ {
			auditCheck(t, torsionPoints[i].Equal(torsionPoints[j]) == 0,
				"original torsion points T["+itoa(i)+"] != T["+itoa(j)+"] (Point.Equal)")
		}
	}

	t.Logf("AUDIT| == 2. independent enumeration from the repo's own TestMultByCofactor vector ==")
	repoVec, err := hex.DecodeString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85")
	if err != nil {
		t.Fatal(err)
	}
	R, err := new(Point).SetBytes(repoVec)
	if err != nil {
		t.Fatal(err)
	}
	enumSet := map[string]bool{}
	cur := NewIdentityPoint()
	for k := 0; k < 8; k++ {
		if k > 0 {
			cur.Set(new(Point).Add(cur, R))
		}
		h := hex.EncodeToString(cur.Bytes())
		enumSet[h] = true
		t.Logf("AUDIT| k*R (repo vector) k=%d enc=%s M=%s", k, h,
			hex.EncodeToString(new(Point).MultByCofactor(cur).Bytes()))
	}
	auditCheck(t, len(enumSet) == 8, "multiples kR for k=0..7 give 8 distinct points")
	for _, tc := range expectedTorsion {
		auditCheck(t, enumSet[tc.hex], "repo-vector multiples contain derived torsion encoding "+tc.hex[:16]+"...")
	}

	t.Logf("AUDIT| == 3. prime-order subgroup membership (l*P == O via library Add/Double) ==")
	lB := auditMulBig(t, B, bigL)
	auditCheck(t, lB.Equal(I) == 1, "l*B = O for the RFC generator")
	for i, T := range torsionPoints {
		lT := auditMulBig(t, T, bigL)
		if i == 0 {
			auditCheck(t, lT.Equal(I) == 1, "l*O = O for the identity torsion point")
		} else {
			auditCheck(t, lT.Equal(I) == 0, "l*T["+itoa(i)+"] != O: nonzero torsion point is outside H")
		}
	}

	t.Logf("AUDIT| == 4. collision class {B + T_i} all map to M(B) ==")
	mB := new(Point).MultByCofactor(B)
	mBHex := hex.EncodeToString(mB.Bytes())
	t.Logf("AUDIT| M(B) = %s (Python reference: %s)", mBHex, auditMofB)
	auditCheck(t, mBHex == auditMofB, "Go M(B) matches the independent Python value")
	// 8^-1 mod l recovery of B from M(B): x8 is a bijection on H.
	inv8 := new(big.Int).ModInverse(big.NewInt(8), bigL)
	inv8BE := inv8.FillBytes(make([]byte, 32))
	inv8LE := make([]byte, 32)
	for i := 0; i < 32; i++ {
		inv8LE[i] = inv8BE[31-i]
	}
	invSc, err := new(Scalar).SetCanonicalBytes(inv8LE)
	if err != nil {
		t.Fatalf("inv8 scalar: %v", err)
	}
	recovered := new(Point).ScalarMult(invSc, mB)
	auditCheck(t, recovered.Equal(B) == 1, "[8^-1 mod l] * M(B) = B (map is bijective on H)")
	for i, T := range torsionPoints {
		Q := new(Point).Add(B, T)
		qHex := hex.EncodeToString(Q.Bytes())
		mQHex := hex.EncodeToString(new(Point).MultByCofactor(Q).Bytes())
		ok, canon, mapped, _ := auditMapIdentity(qHex) // protocol pipeline on the encoding
		t.Logf("AUDIT| B+T[%d] orig=%s classRef=%s decode=%v canon==orig=%v M=%s",
			i, qHex, expectedClassEnc[i], ok, canon == qHex, mapped)
		auditCheck(t, qHex == expectedClassEnc[i],
			"Go Enc(B+T["+itoa(i)+"]) matches independent Python class vector")
		auditCheck(t, mQHex == mBHex && mapped == mBHex,
			"M(B+T["+itoa(i)+"]) == M(B) through both point and encoding pipeline")
	}

	t.Logf("AUDIT| == 5. the three predicates: decode OK / OrigEq / MappedEq ==")
	type predCase struct {
		name string
		hex  string
	}
	predCases := []predCase{
		{"canonical O", auditIdentityHex},
		{"non-canonical 01..80", auditNoncanonSign},
		{"non-canonical ee..ff", auditNoncanonYp1},
		{"invalid efff..7f", auditInvalidVec},
		{"all-zero order-4", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"all-zero sign order-4", "0000000000000000000000000000000000000000000000000000000000000080"},
		{"repo low-order", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"},
		{"generator B", "5866666666666666666666666666666666666666666666666666666666666666"},
		{"circulating vector", auditCirculating},
	}
	decoded := map[string]*Point{}
	for _, c := range predCases {
		ok, canon, mapped, P := auditMapIdentity(c.hex)
		decoded[c.name] = P
		t.Logf("AUDIT| case %-24s decode=%-5v canon=%s M=%s", c.name, ok, canon, mapped)
	}
	_, errInvalid := new(Point).SetBytes(mustHex(t, auditInvalidVec))
	auditCheck(t, errInvalid != nil, "SetBytes rejects the repo invalid encoding with an error")
	auditCheck(t, decoded["non-canonical 01..80"].Equal(I) == 1 &&
		decoded["non-canonical ee..ff"].Equal(I) == 1,
		"both non-canonical identity encodings are Point.Equal to canonical O")
	auditCheck(t, decoded["all-zero order-4"].Equal(decoded["all-zero sign order-4"]) == 0,
		"the two y=0 order-4 encodings are distinct original identities")
	auditCheck(t, auditMapMapped(t, "0000000000000000000000000000000000000000000000000000000000000000") == auditIdentityHex &&
		auditMapMapped(t, "0000000000000000000000000000000000000000000000000000000000000080") == auditIdentityHex &&
		auditMapMapped(t, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85") == auditIdentityHex,
		"all low-order cases map to the same mapped identity 0100...00")
	// Cross-language agreement on the circulating full-order probe.
	okC, _, mC, PC := auditMapIdentity(auditCirculating)
	auditCheck(t, okC && mC == auditCirculatingMap,
		"Go M(circulating vector) matches independent Python value "+auditCirculatingMap)
	lCirc := auditMulBig(t, PC, bigL)
	t.Logf("AUDIT| circulating vector: l*P == O ? %v (it is a full-order H point, not E[8])",
		lCirc.Equal(I) == 1)

	t.Logf("AUDIT| == 6. homomorphism and canonical-output compatibility ==")
	s3, _ := new(Scalar).SetCanonicalBytes(mustLEBytes(3)[:])
	s5, _ := new(Scalar).SetCanonicalBytes(mustLEBytes(5)[:])
	P1 := new(Point).ScalarBaseMult(s3)
	P2 := new(Point).ScalarBaseMult(s5)
	sum := new(Point).Add(P1, P2)
	lhs := new(Point).MultByCofactor(sum)
	rhs := new(Point).Add(new(Point).MultByCofactor(P1), new(Point).MultByCofactor(P2))
	auditCheck(t, lhs.Equal(rhs) == 1, "M(P+Q) = M(P) + M(Q) with the library operations")
	for _, c := range predCases {
		if c.hex == auditInvalidVec {
			continue
		}
		mHex := auditMapMapped(t, c.hex)
		M, err := new(Point).SetBytes(mustHex(t, mHex))
		auditCheck(t, err == nil, "mapped encoding is itself a valid SetBytes input: "+c.name)
		_, _, _, P := auditMapIdentity(c.hex)
		want := new(Point).MultByCofactor(P)
		auditCheck(t, M.Equal(want) == 1, "decoding the mapped encoding recovers 8P: "+c.name)
	}

	t.Logf("AUDIT| == audit complete ==")
}

func auditMapMapped(t *testing.T, encHex string) string {
	t.Helper()
	ok, _, mapped, _ := auditMapIdentity(encHex)
	if !ok {
		t.Fatalf("auditMapMapped: decoding failed for %s", encHex)
	}
	return mapped
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustLEBytes(n byte) []byte {
	var b [32]byte
	b[0] = n
	return b[:]
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
