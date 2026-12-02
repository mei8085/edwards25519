// Copyright (c) 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"filippo.io/edwards25519/field"
)

// This file bridges the field-level square-root-ratio operation and the
// compressed-point decoder. For each small local vector it establishes the
// expected curve identity independently from the finite-field definition
// (GF(2^255-19), curve equation -x^2 + y^2 = 1 + d x^2 y^2) and the RFC
// 8032 Section 5.1.2 encoding convention (little-endian y, high bit of the
// last byte = parity/sign of x), using math/big as a separate oracle.
//
// The tests guard the exact correspondence
//
//	encoding y, sign bit
//	  -> u = y^2 - 1, v = d y^2 + 1
//	  -> SqrtRatio(u, v): canonical even root + wasSquare flag
//	  -> sign-selected x
//	  -> Point.SetBytes acceptance and canonical re-encoding
//
// They also verify that equivalent non-canonical field representations (y + p
// style encodings accepted by SetBytes) reach the same point, and that the
// already-supported published points (RFC 8032 keys, the generator, a
// libsodium key and a low-order point) keep decoding. Point decoding's own
// result is never the source of truth for the field arithmetic: every
// expectation is computed by sqrtBridgeOracle with math/big and pinned as
// hex vectors generated outside the library.

var (
	// sqrtBridgeP is the Ed25519 field modulus 2^255 - 19.
	sqrtBridgeP, _ = new(big.Int).SetString(
		"57896044618658097711785492504343953926634992332820282019728792003956564819949", 10)
	// sqrtBridgeD is the public Edwards curve constant
	// d = -121665/121666 modulo p (RFC 8032 / Bernstein et al.).
	sqrtBridgeD, _ = new(big.Int).SetString(
		"37095705934669439343138083508754565189542113879843219016388785533085940283555", 10)
	// sqrtBridgeSM1 is 2^((p-1)/4) mod p, a square root of -1.
	sqrtBridgeSM1, _ = new(big.Int).SetString(
		"19681161376707505956807079304988542015446066515923890162744021073123829784752", 10)
	sqrtBridgeExpQR   = new(big.Int).Rsh(new(big.Int).Sub(sqrtBridgeP, big.NewInt(1)), 1)
	sqrtBridgeExpRoot = new(big.Int).Rsh(new(big.Int).Add(sqrtBridgeP, big.NewInt(3)), 3)
	sqrtBridgeMask255 = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1))
)

func sqrtBridgeReverse(b []byte) []byte {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return r
}

// sqrtBridgeLE32 encodes n as a 32-byte little-endian buffer.
func sqrtBridgeLE32(n *big.Int) []byte {
	b := make([]byte, 32)
	n.FillBytes(b)
	return sqrtBridgeReverse(b)
}

// sqrtBridgeFacts is the independent mathematical expectation for one
// compressed encoding.
type sqrtBridgeFacts struct {
	sign      int      // RFC sign bit (bit 255 of the encoding)
	y         *big.Int // y reduced modulo p
	u, v      *big.Int // u = y^2-1, v = d*y^2+1 mod p
	square    bool     // whether u/v has a mathematical square root
	evenRoot  *big.Int // canonical even root of u/v (nil when !square)
	xSelected *big.Int // x after applying the sign bit (nil when !square)
	canonical []byte   // expected canonical 32-byte encoding of the point
}

// sqrtBridgeOracle derives the expected curve identity directly from the
// field and encoding definitions, without calling any code under test.
func sqrtBridgeOracle(enc []byte) *sqrtBridgeFacts {
	f := &sqrtBridgeFacts{sign: int(enc[31] >> 7)}

	yRaw := new(big.Int).SetBytes(sqrtBridgeReverse(enc))
	yRaw.And(yRaw, new(big.Int).Set(sqrtBridgeMask255))
	f.y = new(big.Int).Mod(yRaw, sqrtBridgeP)

	y2 := new(big.Int).Mul(f.y, f.y)
	f.u = new(big.Int).Sub(y2, big.NewInt(1))
	f.u.Mod(f.u, sqrtBridgeP)
	f.v = new(big.Int).Add(new(big.Int).Mul(sqrtBridgeD, y2), big.NewInt(1))
	f.v.Mod(f.v, sqrtBridgeP)

	ratio := new(big.Int).Mul(f.u, new(big.Int).ModInverse(f.v, sqrtBridgeP))
	ratio.Mod(ratio, sqrtBridgeP)

	if ratio.Sign() == 0 {
		f.square = true
		f.evenRoot = new(big.Int)
	} else if new(big.Int).Exp(ratio, sqrtBridgeExpQR, sqrtBridgeP).Cmp(big.NewInt(1)) != 0 {
		f.square = false
		return f
	} else {
		r := new(big.Int).Exp(ratio, sqrtBridgeExpRoot, sqrtBridgeP)
		r2 := new(big.Int).Mul(r, r)
		r2.Mod(r2, sqrtBridgeP)
		if r2.Cmp(ratio) != 0 {
			r.Mul(r, sqrtBridgeSM1).Mod(r, sqrtBridgeP)
		}
		if r.Bit(0) == 1 {
			r.Sub(sqrtBridgeP, r) // canonical even representative
		}
		f.square = true
		f.evenRoot = r
	}

	if f.sign == 0 {
		f.xSelected = new(big.Int).Set(f.evenRoot)
	} else {
		// The decoder selects -r when the sign bit is set; -0 stays 0,
		// which is why an x=0 encoding with the sign bit set normalizes.
		f.xSelected = new(big.Int).Mod(new(big.Int).Neg(f.evenRoot), sqrtBridgeP)
	}

	canon := sqrtBridgeLE32(f.y)
	canon[31] |= byte(f.xSelected.Bit(0)) << 7
	f.canonical = canon
	return f
}

// sqrtBridgeAssertChain runs every link of the decoding chain for one
// encoding and asserts it against sqrtBridgeOracle. It returns the decoded
// Point (a sentinel equal to the generator when decoding must fail).
func sqrtBridgeAssertChain(t *testing.T, enc []byte) *Point {
	t.Helper()
	f := sqrtBridgeOracle(enc)
	encHex := hex.EncodeToString(enc)

	// Link 1: the decoder's y parsing and the exact u/v formula. The y
	// element is parsed with the same field.SetBytes call as SetBytes, but
	// u/v are then rebuilt with the package's field operations so that the
	// wiring is checked independently of the Point decoder's branch.
	yEl, err := new(field.Element).SetBytes(enc)
	if err != nil {
		t.Fatalf("field.SetBytes(%s): %v", encHex, err)
	}
	y2 := new(field.Element).Square(yEl)
	uEl := new(field.Element).Subtract(y2, feOne)
	vEl := new(field.Element).Add(new(field.Element).Multiply(y2, d), feOne)

	if got := hex.EncodeToString(uEl.Bytes()); got != hex.EncodeToString(sqrtBridgeLE32(f.u)) {
		t.Errorf("u = %s for %s, independent expectation %s", got, encHex,
			hex.EncodeToString(sqrtBridgeLE32(f.u)))
	}
	if got := hex.EncodeToString(vEl.Bytes()); got != hex.EncodeToString(sqrtBridgeLE32(f.v)) {
		t.Errorf("v = %s for %s, independent expectation %s", got, encHex,
			hex.EncodeToString(sqrtBridgeLE32(f.v)))
	}

	// Link 2: SqrtRatio's flag and canonical root must match the math.
	rootEl, wasSquare := new(field.Element).SqrtRatio(uEl, vEl)
	if (wasSquare == 1) != f.square {
		t.Errorf("SqrtRatio flag=%d for %s but the mathematical ratio is square=%v",
			wasSquare, encHex, f.square)
	}
	if f.square {
		if rootEl.IsNegative() != 0 {
			t.Errorf("SqrtRatio root for %s is not the canonical even representative", encHex)
		}
		if got := hex.EncodeToString(rootEl.Bytes()); got != hex.EncodeToString(sqrtBridgeLE32(f.evenRoot)) {
			t.Errorf("SqrtRatio root=%s for %s, independent root=%s",
				got, encHex, hex.EncodeToString(sqrtBridgeLE32(f.evenRoot)))
		}
	} else {
		// The flag promises no solution: the returned root must not solve
		// u/v, while the library's synthetic convention gives a root of
		// (u/v)*SQRT_M1.
		var r2, check field.Element
		r2.Square(rootEl)
		check.Multiply(&r2, vEl)
		if check.Equal(uEl) == 1 {
			t.Errorf("SqrtRatio(flag=0) root for %s mathematically solves u/v", encHex)
		}
		sm1El, _ := new(field.Element).SetBytes(sqrtBridgeLE32(sqrtBridgeSM1))
		if check.Equal(new(field.Element).Multiply(uEl, sm1El)) != 1 {
			t.Errorf("SqrtRatio(flag=0) root for %s does not match the synthetic (u/v)*SQRT_M1 convention", encHex)
		}
	}

	// Link 3: the compressed-point decoder's acceptance, coordinates and
	// canonical re-encoding. A generator-initialized receiver doubles as
	// the unchanged-sentinel for the failure case.
	p := NewGeneratorPoint()
	out, err := p.SetBytes(enc)
	if f.square {
		if err != nil {
			t.Fatalf("SetBytes rejected mathematically valid encoding %s: %v", encHex, err)
		}
		if out != p {
			t.Errorf("SetBytes did not return its receiver for %s", encHex)
		}
		if got := hex.EncodeToString(p.Bytes()); got != hex.EncodeToString(f.canonical) {
			t.Errorf("re-encoded %s -> %s, independent canonical encoding %s",
				encHex, got, hex.EncodeToString(f.canonical))
		}
		if got := hex.EncodeToString(p.y.Bytes()); got != hex.EncodeToString(sqrtBridgeLE32(f.y)) {
			t.Errorf("decoded y for %s = %s, want %s", encHex, got, hex.EncodeToString(sqrtBridgeLE32(f.y)))
		}
		if got := hex.EncodeToString(p.x.Bytes()); got != hex.EncodeToString(sqrtBridgeLE32(f.xSelected)) {
			t.Errorf("decoded x for %s (sign bit %d) = %s, want %s",
				encHex, f.sign, got, hex.EncodeToString(sqrtBridgeLE32(f.xSelected)))
		}
		checkOnCurve(t, p)
		return p
	}

	if err == nil {
		t.Fatalf("SetBytes accepted encoding %s that has no point on the curve: %s",
			encHex, hex.EncodeToString(p.Bytes()))
	}
	if out != nil {
		t.Errorf("SetBytes returned a non-nil Point alongside an error for %s", encHex)
	}
	if p.Equal(B) != 1 {
		t.Errorf("SetBytes modified its receiver while rejecting %s", encHex)
	}
	return p
}

type sqrtBridgeVector struct {
	name          string
	enc           string
	wantOK        bool
	wantCanonical string
	alias         string
}

// sqrtBridgeVectors are small local vectors. The wantCanonical values were
// produced by the independent math/big oracle (and cross-checked with a
// separate Python big-integer implementation); the published vectors are
// anchored to RFC 8032 and the repository's existing fixtures.
var sqrtBridgeVectors = []sqrtBridgeVector{
	{name: "identity-y1-sign0", enc: "0100000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0100000000000000000000000000000000000000000000000000000000000000"},
	{name: "identity-y1-signbit-set-normalizes", enc: "0100000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0100000000000000000000000000000000000000000000000000000000000000", alias: "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "torsion-y0-sign0", enc: "0000000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0000000000000000000000000000000000000000000000000000000000000000", alias: "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "torsion-y0-sign1", enc: "0000000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0000000000000000000000000000000000000000000000000000000000000080", alias: "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y3-sign0", enc: "0300000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0300000000000000000000000000000000000000000000000000000000000000", alias: "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y3-sign1", enc: "0300000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0300000000000000000000000000000000000000000000000000000000000080", alias: "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y4-sign0", enc: "0400000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0400000000000000000000000000000000000000000000000000000000000000", alias: "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y4-sign1", enc: "0400000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0400000000000000000000000000000000000000000000000000000000000080", alias: "f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y5-sign0", enc: "0500000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0500000000000000000000000000000000000000000000000000000000000000", alias: "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y5-sign1", enc: "0500000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0500000000000000000000000000000000000000000000000000000000000080", alias: "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y6-sign0", enc: "0600000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0600000000000000000000000000000000000000000000000000000000000000", alias: "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y6-sign1", enc: "0600000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0600000000000000000000000000000000000000000000000000000000000080", alias: "f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y9-sign0", enc: "0900000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0900000000000000000000000000000000000000000000000000000000000000", alias: "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y9-sign1", enc: "0900000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0900000000000000000000000000000000000000000000000000000000000080", alias: "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y14-sign0", enc: "0e00000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "0e00000000000000000000000000000000000000000000000000000000000000", alias: "fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y14-sign1", enc: "0e00000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "0e00000000000000000000000000000000000000000000000000000000000080", alias: "fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "small-y18-sign0", enc: "1200000000000000000000000000000000000000000000000000000000000000", wantOK: true, wantCanonical: "1200000000000000000000000000000000000000000000000000000000000000", alias: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"},
	{name: "small-y18-sign1", enc: "1200000000000000000000000000000000000000000000000000000000000080", wantOK: true, wantCanonical: "1200000000000000000000000000000000000000000000000000000000000080", alias: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},
	{name: "nonsquare-y2-sign0", enc: "0200000000000000000000000000000000000000000000000000000000000000", wantOK: false},
	{name: "nonsquare-y2-sign1", enc: "0200000000000000000000000000000000000000000000000000000000000080", wantOK: false},
	{name: "nonsquare-y7-sign0", enc: "0700000000000000000000000000000000000000000000000000000000000000", wantOK: false},
	{name: "nonsquare-y7-sign1", enc: "0700000000000000000000000000000000000000000000000000000000000080", wantOK: false},
	{name: "nonsquare-y11-sign0", enc: "0b00000000000000000000000000000000000000000000000000000000000000", wantOK: false},
	{name: "nonsquare-y11-sign1", enc: "0b00000000000000000000000000000000000000000000000000000000000080", wantOK: false},
	// Same mathematical y ≡ 2 as nonsquare-y2, but in the non-canonical
	// y = p+2 representation used by the existing invalid-encoding fixture.
	{name: "invalid-y-p-plus-2-alias-of-y2", enc: "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", wantOK: false},
	// Published, already-supported legal points.
	{name: "rfc8032-test1-public-key", enc: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", wantOK: true, wantCanonical: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"},
	{name: "rfc8032-test2-public-key", enc: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", wantOK: true, wantCanonical: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"},
	{name: "rfc8032-test3-public-key", enc: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", wantOK: true, wantCanonical: "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"},
	{name: "libsodium-public-key", enc: "3bf918ffc2c955dc895bf145f566fb96623c1cadbe040091175764b5fde322c0", wantOK: true, wantCanonical: "3bf918ffc2c955dc895bf145f566fb96623c1cadbe040091175764b5fde322c0"},
	{name: "low-order-point", enc: "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", wantOK: true, wantCanonical: "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"},
	{name: "rfc8032-generator", enc: "5866666666666666666666666666666666666666666666666666666666666666", wantOK: true, wantCanonical: "5866666666666666666666666666666666666666666666666666666666666666"},
}

// TestSqrtRatioToPointDecodeBridge is the table-driven end-to-end test:
// each vector is checked from the independent field math through
// SqrtRatio's root and flag to Point.SetBytes acceptance, coordinate
// selection and canonical re-encoding, including equivalent
// non-canonical representations.
func TestSqrtRatioToPointDecodeBridge(t *testing.T) {
	// The decoder's hard-coded d must be the public curve constant used by
	// the oracle; this compares constants only, never decoder output.
	if got := sqrtBridgeLEBigForD(d.Bytes()); got.Cmp(sqrtBridgeD) != 0 {
		t.Fatalf("package d does not match the public edwards25519 d constant")
	}

	for _, tc := range sqrtBridgeVectors {
		t.Run(tc.name, func(t *testing.T) {
			enc := decodeHex(tc.enc)
			f := sqrtBridgeOracle(enc)

			if f.square != tc.wantOK {
				t.Fatalf("independent oracle square=%v disagrees with vector wantOK=%v", f.square, tc.wantOK)
			}
			if tc.wantOK && hex.EncodeToString(f.canonical) != tc.wantCanonical {
				t.Fatalf("pinned canonical vector %q disagrees with the independent oracle %q",
					tc.wantCanonical, hex.EncodeToString(f.canonical))
			}

			p := sqrtBridgeAssertChain(t, enc)

			if tc.alias != "" {
				aliasEnc := decodeHex(tc.alias)
				pa := sqrtBridgeAssertChain(t, aliasEnc)
				fa := sqrtBridgeOracle(aliasEnc)
				if fa.square != f.square {
					t.Errorf("equivalent representation %s changes the mathematical square conclusion", tc.alias)
				}
				if tc.wantOK {
					if p.Equal(pa) != 1 {
						t.Errorf("equivalent field representation %s decoded to a different curve point", tc.alias)
					}
					if got := hex.EncodeToString(pa.Bytes()); got != tc.wantCanonical {
						t.Errorf("alias %s re-encoded to %s, want canonical %s",
							tc.alias, got, tc.wantCanonical)
					}
				}
			}
		})
	}
}

// TestCompressedDecodeSqrtSweep extends the bridge to every small y
// coordinate (0..255) with both sign bits. It is deterministic and uses only
// the math/big oracle to build each encoding; the chain assertion then
// checks the field flag, canonical root, sign selection, decode acceptance
// and curve membership. This exercises the root-selection/admission
// correspondence across the full range of small local coordinates rather
// than only the hand-picked table.
func TestCompressedDecodeSqrtSweep(t *testing.T) {
	for y := 0; y < 256; y++ {
		for sign := 0; sign < 2; sign++ {
			enc := sqrtBridgeLE32(big.NewInt(int64(y)))
			enc[31] |= byte(sign) << 7
			t.Run(fmt.Sprintf("y%d-sign%d", y, sign), func(t *testing.T) {
				sqrtBridgeAssertChain(t, enc)
			})
		}
	}
}

// sqrtBridgeLEBigForD interprets the canonical little-endian Bytes() output
// of a field.Element as a big.Int (no sign-bit masking needed).
func sqrtBridgeLEBigForD(b []byte) *big.Int {
	return new(big.Int).SetBytes(sqrtBridgeReverse(b))
}
