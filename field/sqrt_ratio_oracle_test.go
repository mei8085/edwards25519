// Copyright (c) 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package field

import (
	"encoding/hex"
	"math/big"
	"math/rand"
	"testing"
)

// This file protects the contract between Element.SqrtRatio and the
// compressed-point decoder in the parent package. Every expectation here is
// derived from the definition of the field GF(2^255-19) and the RFC 8032
// compressed-encoding convention, using math/big as an independent
// arithmetic implementation. The library's limb operations and
// (*edwards25519.Point).SetBytes are never used as the source of truth for
// the field operation.
//
// The tests separate two questions that must not be conflated:
//
//   - whether u/v has a mathematical square root in the field (decided by
//     Euler's criterion); and
//   - what SqrtRatio returns as its root and wasSquare flag (the function's
//     promised result, which for a non-residue is the ristretto-style
//     synthetic root of (u/v)*SQRT_M1 with flag 0).
//
// Only when the mathematical answer is "square" must the returned root be
// the canonical even representative of the unique root pair, and only then
// may compressed-point decoding accept the encoding.

var (
	// sqrtIndepP is the field modulus p = 2^255 - 19, written from its
	// mathematical definition rather than reconstructed from Element limbs.
	sqrtIndepP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	// sqrtIndepExpQR is (p-1)/2, the Euler-criterion exponent.
	sqrtIndepExpQR = new(big.Int).Rsh(new(big.Int).Sub(sqrtIndepP, big.NewInt(1)), 1)
	// sqrtIndepExpRoot is (p+3)/8, the root exponent valid because p ≡ 5
	// (mod 8); the result is adjusted by sqrt(-1) when it yields -a.
	sqrtIndepExpRoot = new(big.Int).Rsh(new(big.Int).Add(sqrtIndepP, big.NewInt(3)), 3)
	// sqrtIndepSqrtMinusOne is 2^((p-1)/4) mod p, the public square root of
	// -1 (the same constant as the unexported sqrtM1 in fe.go, pinned by
	// its decimal value from the curve specification).
	sqrtIndepSqrtMinusOne, _ = new(big.Int).SetString(
		"19681161376707505956807079304988542015446066515923890162744021073123829784752", 10)
	// sqrtIndepMask255 is 2^255 - 1, covering the bits SetBytes keeps:
	// bit 255 of a 32-byte encoding is the point sign bit and is ignored
	// when parsing a field element.
	sqrtIndepMask255 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1))
)

// sqrtIndepReverseBytes returns a copy of b with its byte order reversed.
func sqrtIndepReverseBytes(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

// sqrtIndepLEBig interprets b as a little-endian integer with the top bit
// masked off, matching Element.SetBytes.
func sqrtIndepLEBig(b []byte) *big.Int {
	v := new(big.Int).SetBytes(sqrtIndepReverseBytes(b))
	return v.And(v, new(big.Int).Set(sqrtIndepMask255))
}

// sqrtIndepLE32 encodes n as a canonical 32-byte little-endian buffer. n must
// be smaller than 2^255.
func sqrtIndepLE32(n *big.Int) []byte {
	b := make([]byte, 32)
	n.FillBytes(b)
	return sqrtIndepReverseBytes(b)
}

// sqrtIndepSqrtRatio is the independent mathematical oracle for SqrtRatio.
// It returns square=true and the canonical even-parity root of u/v when the
// ratio is a quadratic residue (including 0, whose root is 0); otherwise it
// returns square=false and a nil root. Inputs are reduced modulo p first.
func sqrtIndepSqrtRatio(u, v *big.Int) (square bool, rootEven *big.Int) {
	uu := new(big.Int).Mod(u, sqrtIndepP)
	vv := new(big.Int).Mod(v, sqrtIndepP)
	if vv.Sign() == 0 {
		// The 0/0 and u/0 corner conventions are pinned by TestSqrtRatio;
		// the decoding path never constructs a zero denominator.
		return false, nil
	}
	a := new(big.Int).Mul(uu, new(big.Int).ModInverse(vv, sqrtIndepP))
	a.Mod(a, sqrtIndepP)

	if a.Sign() == 0 {
		return true, new(big.Int)
	}
	if new(big.Int).Exp(a, sqrtIndepExpQR, sqrtIndepP).Cmp(big.NewInt(1)) != 0 {
		return false, nil
	}

	// For p ≡ 5 mod 8, r = a^((p+3)/8) satisfies r² = ±a. When r² = -a,
	// multiply by sqrt(-1) to obtain a root of a.
	r := new(big.Int).Exp(a, sqrtIndepExpRoot, sqrtIndepP)
	r2 := new(big.Int).Mul(r, r)
	r2.Mod(r2, sqrtIndepP)
	if r2.Cmp(a) != 0 {
		r.Mul(r, sqrtIndepSqrtMinusOne).Mod(r, sqrtIndepP)
	}
	if r.Bit(0) == 1 {
		// The library's "non-negative" root is the even representative
		// (IsNegative reports the least significant bit of the canonical
		// encoding). Since p is odd, p-r flips the parity.
		r.Sub(sqrtIndepP, r)
	}
	return true, r
}

// TestSqrtRatioIndependentGoldenVectors checks SqrtRatio against small,
// hand-derived vectors. The u/v pairs are exactly the ratios that arise
// while decoding the compressed point vectors in the parent package
// (u = y²-1, v = d·y²+1), plus elementary ratios with known roots. The
// expected roots were computed from the field definition with an
// independent big-integer implementation and are pinned as little-endian
// hex, so a regression in canonical root selection is caught exactly.
func TestSqrtRatioIndependentGoldenVectors(t *testing.T) {
	// Anchor the oracle's sqrt(-1) constant to the field definition.
	sm1 := new(big.Int).Exp(big.NewInt(2),
		new(big.Int).Rsh(new(big.Int).Sub(sqrtIndepP, big.NewInt(1)), 2),
		sqrtIndepP)
	if sm1.Cmp(sqrtIndepSqrtMinusOne) != 0 {
		t.Fatalf("oracle sqrt(-1) mismatch: %s", sm1)
	}
	sm1Sq := new(big.Int).Mul(sqrtIndepSqrtMinusOne, sqrtIndepSqrtMinusOne)
	sm1Sq.Mod(sm1Sq, sqrtIndepP)
	if sm1Sq.Cmp(new(big.Int).Sub(sqrtIndepP, big.NewInt(1))) != 0 {
		t.Fatal("sqrt(-1) constant does not square to -1 mod p")
	}

	tests := []struct {
		label       string
		uHex        string
		vHex        string
		wantSquare  int
		wantRootHex string
	}{
		// Ratios built from compressed-point y coordinates.
		{
			"decode-y0 (u=-1, v=1; encoding 00..00)",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"0100000000000000000000000000000000000000000000000000000000000000",
			1,
			"b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b",
		},
		{
			"decode-y1 (u=0; encoding 01..00)",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"a4785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352",
			1,
			"0000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			"decode-y2 (no curve point; encoding 02..00)",
			"0300000000000000000000000000000000000000000000000000000000000000",
			"b3e2654d2837add7ad6207053529c00160a2e7dde5011d33cef9bfadb8b30d48",
			0,
			"",
		},
		{
			"decode-y3 (small valid point)",
			"0800000000000000000000000000000000000000000000000000000000000000",
			"1b3e25ae1abc4525079e504bb75cf003582d4933454401f30ff2ef865fd41e62",
			1,
			"e205ae011fe6f6fe07bc30dd4b960d1c3128efb158af48f48e601326d4bffe68",
		},
		{
			"decode-y18 (non-canonical alias ffff..7f family)",
			"4301000000000000000000000000000000000000000000000000000000000000",
			"aabd3c7dc073ce3d01395697c609cd8d60604a36bb992d2c3e0abef96edd554c",
			1,
			"28f01ced8545368b222c908b1767728018e303862ea031ace4bd3350268c2c37",
		},
		// Elementary ratios with independently obvious roots.
		{
			"0/1 == 0^2",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"0100000000000000000000000000000000000000000000000000000000000000",
			1,
			"0000000000000000000000000000000000000000000000000000000000000000",
		},
		{
			"-1/1 == sqrt(-1), the even root",
			"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"0100000000000000000000000000000000000000000000000000000000000000",
			1,
			"b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b",
		},
		{
			"4/1 == 2^2",
			"0400000000000000000000000000000000000000000000000000000000000000",
			"0100000000000000000000000000000000000000000000000000000000000000",
			1,
			"0200000000000000000000000000000000000000000000000000000000000000",
		},
		{
			"1/4 == (2^-1)^2, even canonical representative",
			"0100000000000000000000000000000000000000000000000000000000000000",
			"0400000000000000000000000000000000000000000000000000000000000000",
			1,
			"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
		},
		{
			"2/1 is not a square (pinned ristretto synthetic root)",
			"0200000000000000000000000000000000000000000000000000000000000000",
			"0100000000000000000000000000000000000000000000000000000000000000",
			0,
			"",
		},
		{
			"3/1 is a square",
			"0300000000000000000000000000000000000000000000000000000000000000",
			"0100000000000000000000000000000000000000000000000000000000000000",
			1,
			"ba860c4aeefb20e912ed2abd5d713f067965fa8c5ea56eb09feb9aec8d69c55e",
		},
	}

	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			ub := decodeHex(tt.uHex)
			vb := decodeHex(tt.vHex)
			u, _ := new(Element).SetBytes(ub)
			v, _ := new(Element).SetBytes(vb)

			got, wasSquare := new(Element).SqrtRatio(u, v)

			wantSquare, wantRoot := sqrtIndepSqrtRatio(sqrtIndepLEBig(ub), sqrtIndepLEBig(vb))
			if int(wasSquare) != tt.wantSquare {
				t.Errorf("wasSquare flag = %d, table expects %d", wasSquare, tt.wantSquare)
			}
			if wantSquare != (tt.wantSquare == 1) {
				t.Fatalf("golden table disagrees with the independent math oracle: oracle square=%v, table wantSquare=%d",
					wantSquare, tt.wantSquare)
			}

			if tt.wantSquare == 1 {
				// The returned root must be the canonical (even) root and
				// match the independently computed one byte for byte.
				if got.IsNegative() != 0 {
					t.Errorf("returned root %s is not the canonical even representative", hex.EncodeToString(got.Bytes()))
				}
				if gotHex := hex.EncodeToString(got.Bytes()); gotHex != tt.wantRootHex {
					t.Errorf("root = %s, want pinned %s", gotHex, tt.wantRootHex)
				}
				if wantRoot != nil {
					if gotHex := hex.EncodeToString(got.Bytes()); gotHex != hex.EncodeToString(sqrtIndepLE32(wantRoot)) {
						t.Errorf("root = %s, independent oracle root = %s", gotHex,
							hex.EncodeToString(sqrtIndepLE32(wantRoot)))
					}
				}

				// Algebraic confirmation with the library's own arithmetic.
				var r2, check Element
				r2.Square(got)
				check.Multiply(&r2, v)
				if check.Equal(u) != 1 {
					t.Error("returned root does not satisfy v*r^2 = u")
				}
				return
			}

			// For a non-residue the flag promises "no solution". The concrete
			// root that SqrtRatio still returns must therefore NOT solve
			// u/v, and must instead be the canonical root of the related
			// (u/v)*SQRT_M1 target used by the ristretto sqrt_ratio
			// construction. This is the distinction the bridge relies on:
			// decoding accepts exactly when the mathematical solution exists,
			// not merely because a root Element was returned.
			var r2, check Element
			r2.Square(got)
			check.Multiply(&r2, v)
			if check.Equal(u) == 1 {
				t.Error("wasSquare=0 but the returned root satisfies v*r^2 = u; flag and root contradict the math")
			}
			syntheticTarget := new(Element).Multiply(u, sqrtM1)
			if check.Equal(syntheticTarget) != 1 {
				t.Errorf("wasSquare=0 root does not follow the synthetic convention v*r^2 = u*SQRT_M1\n got check=%s\nwant      =%s",
					hex.EncodeToString(check.Bytes()), hex.EncodeToString(syntheticTarget.Bytes()))
			}
			if got.IsNegative() != 0 {
				t.Errorf("synthetic root %s is not the canonical even representative", hex.EncodeToString(got.Bytes()))
			}
		})
	}
}

// TestSqrtRatioOracleSweep compares SqrtRatio with the independent oracle
// over a deterministic stream of random pairs plus edge-case representatives
// (zero, one, p-1, non-canonical values p..2^255-1 and encodings with
// the ignored top bit set). It verifies the flag/root correspondence for
// every case, including equivalent (non-canonical) field representations.
func TestSqrtRatioOracleSweep(t *testing.T) {
	rng := rand.New(rand.NewSource(683094816572))

	type pair struct{ u, v []byte }
	var pairs []pair

	for i := 0; i < 200; i++ {
		u := make([]byte, 32)
		v := make([]byte, 32)
		if _, err := rng.Read(u); err != nil {
			t.Fatal(err)
		}
		if _, err := rng.Read(v); err != nil {
			t.Fatal(err)
		}
		// Half the inputs keep the sign/top bit clear, half exercise the
		// ignored-bit masking path.
		if i%2 == 0 {
			u[31] &= 0x7f
			v[31] &= 0x7f
		}
		pairs = append(pairs, pair{u, v})
	}

	edgeHex := []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0
		"0100000000000000000000000000000000000000000000000000000000000000", // 1
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p-1
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p+1
		"f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f", // 1/4 root-like
		"b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b", // sqrt(-1)
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // 2^255-1 = p+18
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // 2^256-1 (top bit ignored)
	}
	for _, uh := range edgeHex {
		for _, vh := range edgeHex {
			pairs = append(pairs, pair{decodeHex(uh), decodeHex(vh)})
		}
	}

	for i, p := range pairs {
		// Skip denominators that reduce to zero; the 0/0 and u/0
		// conventions are covered by TestSqrtRatio and the golden table.
		if new(big.Int).Mod(sqrtIndepLEBig(p.v), sqrtIndepP).Sign() == 0 {
			continue
		}

		uEl, _ := new(Element).SetBytes(p.u)
		vEl, _ := new(Element).SetBytes(p.v)
		got, wasSquare := new(Element).SqrtRatio(uEl, vEl)

		wantSquare, wantRoot := sqrtIndepSqrtRatio(sqrtIndepLEBig(p.u), sqrtIndepLEBig(p.v))
		if (wasSquare == 1) != wantSquare {
			t.Fatalf("case %d: flag=%d but independent Euler decision is square=%v\nu=%x\nv=%x",
				i, wasSquare, wantSquare, p.u, p.v)
		}
		if got.IsNegative() != 0 {
			t.Fatalf("case %d: returned root %s is not canonical even\nu=%x v=%x",
				i, hex.EncodeToString(got.Bytes()), p.u, p.v)
		}

		if wantSquare {
			wantHex := hex.EncodeToString(sqrtIndepLE32(wantRoot))
			if gotHex := hex.EncodeToString(got.Bytes()); gotHex != wantHex {
				t.Fatalf("case %d: root=%s, independent oracle root=%s\nu=%x v=%x",
					i, gotHex, wantHex, p.u, p.v)
			}
			var r2, check Element
			r2.Square(got)
			check.Multiply(&r2, vEl)
			if check.Equal(uEl) != 1 {
				t.Fatalf("case %d: canonical root does not solve v*r^2=u", i)
			}
			continue
		}

		var r2, check Element
		r2.Square(got)
		check.Multiply(&r2, vEl)
		if check.Equal(uEl) == 1 {
			t.Fatalf("case %d: flag=0 but root mathematically solves u/v\nu=%x v=%x", i, p.u, p.v)
		}
		if check.Equal(new(Element).Multiply(uEl, sqrtM1)) != 1 {
			t.Fatalf("case %d: flag=0 root disagrees with the synthetic (u/v)*SQRT_M1 convention\nu=%x v=%x",
				i, p.u, p.v)
		}
	}
}
