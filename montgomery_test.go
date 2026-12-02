// Copyright (c) 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"
	"testing/quick"

	"filippo.io/edwards25519/field"
)

// This file tests the Edwards-to-Montgomery projection (BytesMontgomery)
// against expectations established independently of the library's projection
// code path: the birational map from RFC 7748, Section 4.1 is reimplemented
// here with math/big over the standard RFC 8032 point encoding, and special
// group elements are checked against locally derived values. A projection
// round-trip that only the library itself can verify is not used as evidence
// of correctness.

// feP is the field characteristic 2^255 - 19.
var feP, _ = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)

// referenceMontgomeryU decodes a canonical RFC 8032 Edwards point encoding and
// returns the expected 32-byte RFC 7748 Montgomery u-coordinate, computed as
//
//	u = (1 + y) / (1 - y)  (mod 2^255 - 19)
//
// with the documented convention that the identity (y = 1) maps to zero.
func referenceMontgomeryU(encoding []byte) []byte {
	if len(encoding) != 32 {
		panic("referenceMontgomeryU: invalid encoding length")
	}
	// Decode y: little-endian, with the most significant bit (the x sign)
	// masked out.
	yBytes := make([]byte, 32)
	for i := range 32 {
		yBytes[i] = encoding[31-i]
	}
	yBytes[0] &= 0x7f
	y := new(big.Int).SetBytes(yBytes)

	one := big.NewInt(1)
	num := new(big.Int).Add(one, y)
	num.Mod(num, feP)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, feP)

	var u *big.Int
	if den.Sign() == 0 {
		// y = 1 is the identity, which maps to u = 0 by convention,
		// analogously to X25519.
		u = new(big.Int)
	} else {
		u = new(big.Int).Mul(num, new(big.Int).ModInverse(den, feP))
		u.Mod(u, feP)
	}

	// Encode u as 32 little-endian bytes.
	out := make([]byte, 32)
	u.FillBytes(out)
	for i := range 16 {
		out[i], out[31-i] = out[31-i], out[i]
	}
	return out
}

// Special group elements and their Montgomery projections, derived locally
// from the group law and the birational map:
//
//   - identity (0, 1): u = 0 by convention.
//   - order 2 (0, -1): u = (1 + (-1)) / (1 - (-1)) = 0.
//   - order 4 (±√-1, 0): u = (1 + 0) / (1 - 0) = 1.
//   - generator: u = 9, the Curve25519 base point per RFC 7748, Section 4.1.
var montgomerySpecialPoints = []struct {
	name     string
	encoding string // RFC 8032 Edwards encoding
	wantU    string // RFC 7748 Montgomery u-coordinate
}{
	{
		name:     "Identity",
		encoding: "0100000000000000000000000000000000000000000000000000000000000000",
		wantU:    "0000000000000000000000000000000000000000000000000000000000000000",
	},
	{
		name:     "Order2",
		encoding: "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		wantU:    "0000000000000000000000000000000000000000000000000000000000000000",
	},
	{
		name:     "Order4/PositiveX",
		encoding: "0000000000000000000000000000000000000000000000000000000000000000",
		wantU:    "0100000000000000000000000000000000000000000000000000000000000000",
	},
	{
		name:     "Order4/NegativeX",
		encoding: "0000000000000000000000000000000000000000000000000000000000000080",
		wantU:    "0100000000000000000000000000000000000000000000000000000000000000",
	},
	{
		name:     "Generator",
		encoding: "5866666666666666666666666666666666666666666666666666666666666666",
		wantU:    "0900000000000000000000000000000000000000000000000000000000000000",
	},
}

func TestBytesMontgomerySpecialPoints(t *testing.T) {
	for _, tt := range montgomerySpecialPoints {
		t.Run(tt.name, func(t *testing.T) {
			p, err := (&Point{}).SetBytes(decodeHex(tt.encoding))
			if err != nil {
				t.Fatalf("SetBytes(%q) failed: %v", tt.encoding, err)
			}
			if got := hex.EncodeToString(p.BytesMontgomery()); got != tt.wantU {
				t.Errorf("BytesMontgomery() = %q, want %q", got, tt.wantU)
			}
			// The projection must also agree with the independent
			// math/big reference for the same encoding.
			if want := referenceMontgomeryU(decodeHex(tt.encoding)); !bytes.Equal(p.BytesMontgomery(), want) {
				t.Errorf("BytesMontgomery() = %x, reference map gives %x", p.BytesMontgomery(), want)
			}
		})
	}

	// The two order-4 points project to the same Montgomery value but keep
	// distinct Edwards encodings: the projection forgets the sign of x, not
	// the Edwards identity of the point.
	pos, _ := (&Point{}).SetBytes(decodeHex(montgomerySpecialPoints[2].encoding))
	neg, _ := (&Point{}).SetBytes(decodeHex(montgomerySpecialPoints[3].encoding))
	if bytes.Equal(pos.Bytes(), neg.Bytes()) {
		t.Error("order-4 points unexpectedly share an Edwards encoding")
	}
	if !bytes.Equal(pos.BytesMontgomery(), neg.BytesMontgomery()) {
		t.Error("order-4 points project to different Montgomery values")
	}
}

// TestBytesMontgomeryMappingFormula checks the projection against the
// birational map u = (1 + y) / (1 - y) evaluated independently with math/big
// over the standard encoding, for fixed vectors and random points.
func TestBytesMontgomeryMappingFormula(t *testing.T) {
	check := func(t *testing.T, p *Point) {
		t.Helper()
		checkOnCurve(t, p)
		want := referenceMontgomeryU(p.Bytes())
		if got := p.BytesMontgomery(); !bytes.Equal(got, want) {
			t.Errorf("BytesMontgomery() = %x, reference map gives %x", got, want)
		}
	}

	// Fixed vectors: special group elements, a low-order point of order 8,
	// and a libsodium-generated public key.
	fixed := []string{
		"0100000000000000000000000000000000000000000000000000000000000000", // identity
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
		"0000000000000000000000000000000000000000000000000000000000000000", // order 4
		"0000000000000000000000000000000000000000000000000000000000000080", // order 4
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
		"3bf918ffc2c955dc895bf145f566fb96623c1cadbe040091175764b5fde322c0", // libsodium key
		"5866666666666666666666666666666666666666666666666666666666666666", // generator
	}
	for _, enc := range fixed {
		p, err := (&Point{}).SetBytes(decodeHex(enc))
		if err != nil {
			t.Fatalf("SetBytes(%q) failed: %v", enc, err)
		}
		check(t, p)
	}

	f := func(scalar [64]byte) bool {
		s, _ := NewScalar().SetUniformBytes(scalar[:])
		p := (&Point{}).ScalarBaseMult(s)
		return bytes.Equal(p.BytesMontgomery(), referenceMontgomeryU(p.Bytes()))
	}
	if err := quick.Check(f, quickCheckConfig(32)); err != nil {
		t.Error(err)
	}
}

// TestBytesMontgomeryNegation checks that equivalent projections agree: P and
// -P share a Montgomery u-coordinate, while their Edwards encodings remain
// distinct.
func TestBytesMontgomeryNegation(t *testing.T) {
	f := func(s notZeroScalar) bool {
		p := (&Point{}).ScalarBaseMult((*Scalar)(&s))
		neg := (&Point{}).Negate(p)

		if !bytes.Equal(p.BytesMontgomery(), neg.BytesMontgomery()) {
			t.Errorf("P and -P project differently:\nP:  %x\n-P: %x",
				p.BytesMontgomery(), neg.BytesMontgomery())
			return false
		}
		// The identity is its own negation; every other point in the
		// prime-order subgroup has x != 0, so its negation has a different
		// sign bit and thus a different Edwards encoding.
		if p.Equal(NewIdentityPoint()) != 1 && bytes.Equal(p.Bytes(), neg.Bytes()) {
			t.Error("P and -P unexpectedly share an Edwards encoding")
			return false
		}
		return true
	}
	if err := quick.Check(f, quickCheckConfig(32)); err != nil {
		t.Error(err)
	}
}

// TestBytesMontgomeryGroupOps exercises the full pipeline of coordinate
// import, group operations, and projection output: points imported through
// both SetBytes and SetExtendedCoordinates are combined with the group law,
// and every intermediate projection is checked against the independent
// math/big reference.
func TestBytesMontgomeryGroupOps(t *testing.T) {
	// Two public keys generated with libsodium.js 1.0.18
	// (crypto_sign_keypair().publicKey).
	alice, err := (&Point{}).SetBytes(decodeHex("3bf918ffc2c955dc895bf145f566fb96623c1cadbe040091175764b5fde322c0"))
	if err != nil {
		t.Fatal(err)
	}
	// A second, valid key: 2 * B.
	bob := (&Point{}).Add(B, B)

	check := func(name string, p *Point) {
		t.Helper()
		checkOnCurve(t, p)
		want := referenceMontgomeryU(p.Bytes())
		if got := p.BytesMontgomery(); !bytes.Equal(got, want) {
			t.Errorf("%s: BytesMontgomery() = %x, reference map gives %x", name, got, want)
		}
	}

	// Group operations on imported points.
	check("alice+bob", (&Point{}).Add(alice, bob))
	check("alice-bob", (&Point{}).Subtract(alice, bob))
	check("2*alice", (&Point{}).Double(alice))
	check("8*alice", (&Point{}).MultByCofactor(alice))
	s, _ := NewScalar().SetUniformBytes(decodeHex("4e5abf8a3f5f9b4c9a2e1d0c8b7a69584f3e2d1c0b9a887766554433221100ff4e5abf8a3f5f9b4c9a2e1d0c8b7a69584f3e2d1c0b9a887766554433221100ff"))
	check("s*alice", (&Point{}).ScalarMult(s, alice))
	check("s*alice (slow)", (&Point{}).ScalarMultSlow(s, alice))

	// Import through extended coordinates: rescale the homogeneous
	// coordinates of alice by a nonzero factor, which represents the same
	// affine point and must project to the same Montgomery value.
	X, Y, Z, T := alice.ExtendedCoordinates()
	c, err := new(field.Element).SetBytes(decodeHex("a3b8f2e1d0c9b8a79685746352413029f8e7d6c5b4a39281706f5e4d3c2b1a09"))
	if err != nil {
		t.Fatal(err)
	}
	X.Multiply(X, c)
	Y.Multiply(Y, c)
	Z.Multiply(Z, c)
	T.Multiply(T, c)
	rescaled, err := (&Point{}).SetExtendedCoordinates(X, Y, Z, T)
	if err != nil {
		t.Fatal(err)
	}
	if rescaled.Equal(alice) != 1 {
		t.Error("rescaled extended coordinates do not represent the same point")
	}
	if !bytes.Equal(rescaled.BytesMontgomery(), alice.BytesMontgomery()) {
		t.Error("rescaled point projects to a different Montgomery value")
	}
	check("rescaled alice", rescaled)
}

// TestBytesMontgomeryInputUnchanged checks that the projection and the group
// operations feeding it do not modify their inputs.
func TestBytesMontgomeryInputUnchanged(t *testing.T) {
	p, err := (&Point{}).SetBytes(decodeHex("3bf918ffc2c955dc895bf145f566fb96623c1cadbe040091175764b5fde322c0"))
	if err != nil {
		t.Fatal(err)
	}
	q := (&Point{}).Add(B, B)
	s, _ := NewScalar().SetUniformBytes(decodeHex("4e5abf8a3f5f9b4c9a2e1d0c8b7a69584f3e2d1c0b9a887766554433221100ff4e5abf8a3f5f9b4c9a2e1d0c8b7a69584f3e2d1c0b9a887766554433221100ff"))

	pBytes, qBytes, sBytes := p.Bytes(), q.Bytes(), s.Bytes()

	_ = p.BytesMontgomery()
	r := new(Point)
	r.Add(p, q)
	r.Subtract(p, q)
	r.Double(p)
	r.Negate(p)
	r.ScalarMult(s, p)
	r.ScalarMultSlow(s, p)
	r.MultByCofactor(p)
	r.MultiScalarMult([]*Scalar{s, s}, []*Point{p, q})
	r.VarTimeMultiScalarMult([]*Scalar{s, s}, []*Point{p, q})
	_ = r.BytesMontgomery()

	if !bytes.Equal(p.Bytes(), pBytes) {
		t.Error("projection and group operations modified their point input")
	}
	if !bytes.Equal(q.Bytes(), qBytes) {
		t.Error("group operations modified their point input")
	}
	if !bytes.Equal(s.Bytes(), sBytes) {
		t.Error("group operations modified their scalar input")
	}
}
