// Copyright (c) 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"bytes"
	"encoding/hex"
	"testing"
	"testing/quick"

	"filippo.io/edwards25519/field"
)

// lowOrderPoints is the set of encodings of the eight points of the
// order-8 torsion subgroup, including the identity. They are all canonical
// encodings of valid points on the curve, but none of them is acceptable as a
// long-term public key.
//
// The vectors are the standard ed25519 "small order points" test vectors.
var lowOrderPoints = []string{
	// The identity point (order 1).
	"0100000000000000000000000000000000000000000000000000000000000000",
	// Points of order 8.
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
	"0000000000000000000000000000000000000000000000000000000000000080",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	"0000000000000000000000000000000000000000000000000000000000000000",
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
}

func TestSetBytesStrictAcceptsPrimeOrderPoints(t *testing.T) {
	// The generator and every non-zero multiple of it are non-trivial
	// prime-order points, and must be accepted by both strict entry points.
	check := func(name string, set func(*Point, []byte) (*Point, error)) {
		t.Run(name, func(t *testing.T) {
			f := func(x Scalar) bool {
				// Scalar.Generate can produce zero; skip the identity.
				if x.Equal(NewScalar()) == 1 {
					return true
				}
				want := new(Point).ScalarBaseMult(&x)
				encoding := want.Bytes()

				got, err := set(new(Point), encoding)
				if err != nil {
					t.Errorf("rejected a prime-order point: %v", err)
					return false
				}
				if got.Equal(want) != 1 {
					t.Errorf("decoded point does not match the encoded point")
					return false
				}
				// A successful result re-encodes to the exact input bytes.
				if !bytes.Equal(got.Bytes(), encoding) {
					t.Errorf("re-encoding does not match the input")
					return false
				}
				return true
			}
			if err := quick.Check(f, quickCheckConfig(64)); err != nil {
				t.Error(err)
			}
		})
	}
	check("SetBytesStrict", func(p *Point, b []byte) (*Point, error) {
		return p.SetBytesStrict(b)
	})
	check("SetCanonicalBytes", func(p *Point, b []byte) (*Point, error) {
		return p.SetCanonicalBytes(b)
	})

	// The canonical generator encoding is an explicit, fixed test vector.
	generatorEncoding := hex.EncodeToString(B.Bytes())
	if _, err := new(Point).SetBytesStrict(decodeHex(generatorEncoding)); err != nil {
		t.Errorf("rejected the generator: %v", err)
	}
}

func TestSetBytesStrictRejectsTorsionPoints(t *testing.T) {
	for _, encoding := range lowOrderPoints {
		t.Run(encoding[:8], func(t *testing.T) {
			// Every vector must first be shown to be a canonical encoding of
			// a valid point accepted by the lenient SetBytes.
			loose, err := new(Point).SetBytes(decodeHex(encoding))
			if err != nil {
				t.Fatalf("test vector %v is not accepted by SetBytes: %v", encoding, err)
			}
			if hex.EncodeToString(loose.Bytes()) != encoding {
				t.Fatalf("test vector %v is not canonical", encoding)
			}
			// Sanity check: it really is killed by the cofactor.
			if new(Point).MultByCofactor(loose).Equal(I) != 1 {
				t.Fatalf("test vector %v is not a low-order point", encoding)
			}

			if _, err := new(Point).SetBytesStrict(decodeHex(encoding)); err == nil {
				t.Errorf("SetBytesStrict accepted a non-prime-order point %v", encoding)
			}
			if _, err := new(Point).SetCanonicalBytes(decodeHex(encoding)); err == nil {
				t.Errorf("SetCanonicalBytes accepted a non-prime-order point %v", encoding)
			}
		})
	}
}

func TestSetBytesStrictRejectsNonCanonicalEncodings(t *testing.T) {
	// Every non-canonical encoding accepted by SetBytes must be rejected by
	// SetBytesStrict. The vectors come from TestNonCanonicalPoints.
	type test struct {
		name, encoding, canonical string
	}
	tests := []test{
		{"y=1,sign-",
			"0100000000000000000000000000000000000000000000000000000000000080",
			"0100000000000000000000000000000000000000000000000000000000000000"},
		{"y=p+1,sign-",
			"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			"0100000000000000000000000000000000000000000000000000000000000000"},
		{"y=p,sign+",
			"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"0000000000000000000000000000000000000000000000000000000000000000"},
		{"y=p+18,sign+",
			"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			"1200000000000000000000000000000000000000000000000000000000000000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// SetBytes accepts the non-canonical form and maps it to the same
			// point as the canonical form.
			loose, err := new(Point).SetBytes(decodeHex(tt.encoding))
			if err != nil {
				t.Fatalf("SetBytes rejected test vector: %v", err)
			}
			canonical, err := new(Point).SetBytes(decodeHex(tt.canonical))
			if err != nil {
				t.Fatalf("SetBytes rejected canonical vector: %v", err)
			}
			if loose.Equal(canonical) != 1 {
				t.Fatalf("malformed test vector: encodings map to different points")
			}

			if _, err := new(Point).SetBytesStrict(decodeHex(tt.encoding)); err == nil {
				t.Errorf("SetBytesStrict accepted non-canonical encoding")
			}
			// Note: some canonical targets (such as the identity) still fail
			// the subgroup policy, but they must never fail canonicalization.
			if got := canonical.Bytes(); hex.EncodeToString(got) != tt.canonical {
				t.Errorf("canonical re-encoding mismatch")
			}
		})
	}
}

func TestSetBytesStrictRejectsInvalidEncodings(t *testing.T) {
	// A point that is not on the curve (also has y > p).
	offCurve := "efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"

	cases := map[string][]byte{
		"off-curve point": decodeHex(offCurve),
		"short input":     make([]byte, 31),
		"long input":      make([]byte, 33),
		"nil input":       nil,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := new(Point).SetBytesStrict(in); err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}

func TestSetBytesStrictLeavesReceiverAndInputUntouched(t *testing.T) {
	// The receiver starts as a valid prime-order point and must be unchanged
	// by any failed acceptance, regardless of why it failed.
	receiver := new(Point).Set(dalekScalarBasepoint)
	receiverBefore := receiver.Bytes()

	failures := map[string][]byte{
		"off-curve":     decodeHex("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
		"non-canonical": decodeHex("0100000000000000000000000000000000000000000000000000000000000080"),
		"identity":      I.Bytes(),
		"torsion":       decodeHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
		"wrong-length":  make([]byte, 31),
	}
	for name, in := range failures {
		t.Run(name, func(t *testing.T) {
			inputCopy := bytes.Clone(in)
			out, err := receiver.SetBytesStrict(in)
			if err == nil {
				t.Fatalf("expected %s input to be rejected", name)
			}
			if out != nil {
				t.Errorf("expected nil Point on error")
			}
			if !bytes.Equal(receiver.Bytes(), receiverBefore) {
				t.Errorf("receiver was modified by a rejected %s input", name)
			}
			if !bytes.Equal(in, inputCopy) {
				t.Errorf("input slice was modified by a rejected %s input", name)
			}
		})
	}

	// A zero-value (uninitialized) receiver is also a valid target: a failed
	// call must leave it uninitialized rather than partially populated.
	var zeroReceiver Point
	if _, err := zeroReceiver.SetBytesStrict(I.Bytes()); err == nil {
		t.Fatal("expected identity to be rejected")
	}
	// A failed acceptance must leave the receiver uninitialized rather than
	// partially populated.
	if zeroReceiver.x != (field.Element{}) || zeroReceiver.y != (field.Element{}) {
		t.Error("zero-value receiver was partially initialized")
	}

	// On success the receiver holds exactly the accepted point.
	encoding := B.Bytes()
	if out, err := receiver.SetBytesStrict(encoding); err != nil {
		t.Fatalf("valid public key rejected: %v", err)
	} else if out != receiver {
		t.Error("successful call did not return the receiver")
	} else if receiver.Equal(B) != 1 || !bytes.Equal(receiver.Bytes(), encoding) {
		t.Error("receiver does not match the accepted public key")
	}
}

func TestSetCanonicalBytesRejectsAndPreservesReceiver(t *testing.T) {
	// The alias entry point applies the same policy and the same
	// failure-atomicity guarantees as SetBytesStrict.
	receiver := new(Point).Set(dalekScalarBasepoint)
	before := receiver.Bytes()
	for name, in := range map[string][]byte{
		"identity":      I.Bytes(),
		"torsion":       decodeHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
		"non-canonical": decodeHex("0100000000000000000000000000000000000000000000000000000000000080"),
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := receiver.SetCanonicalBytes(in); err == nil {
				t.Fatalf("expected rejection")
			} else if out != nil {
				t.Fatalf("expected nil Point on error")
			}
			if !bytes.Equal(receiver.Bytes(), before) {
				t.Error("SetCanonicalBytes modified its receiver on error")
			}
		})
	}

	// Both entry points return equivalent results for a valid key.
	enc := dalekScalarBasepoint.Bytes()
	p1, err := new(Point).SetBytesStrict(enc)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := new(Point).SetCanonicalBytes(enc)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Equal(p2) != 1 || !bytes.Equal(p1.Bytes(), enc) {
		t.Error("SetBytesStrict and SetCanonicalBytes diverged")
	}
}

func TestSetBytesStrictMatchesLenientDecodeAndSubsequentOperations(t *testing.T) {
	// For every valid public key, the strict and lenient entries must produce
	// equivalent points, and strict acceptance must not change the behavior of
	// subsequent group operations or canonical output.
	f := func(x Scalar) bool {
		if x.Equal(NewScalar()) == 1 {
			return true
		}
		encoding := new(Point).ScalarBaseMult(&x).Bytes()

		strict, err := new(Point).SetBytesStrict(encoding)
		if err != nil {
			t.Errorf("prime-order point rejected: %v", err)
			return false
		}
		loose, err := new(Point).SetBytes(encoding)
		if err != nil {
			t.Errorf("SetBytes failed: %v", err)
			return false
		}
		if strict.Equal(loose) != 1 {
			t.Errorf("strict and lenient decode diverged")
			return false
		}
		if !bytes.Equal(strict.Bytes(), loose.Bytes()) ||
			!bytes.Equal(strict.Bytes(), encoding) {
			t.Errorf("canonical output diverged")
			return false
		}

		// Follow-up operations on the accepted point behave as on any Point.
		var y Scalar
		y.Add(&x, scOne)
		want := new(Point).ScalarBaseMult(&y)
		got := new(Point).Add(strict, B)
		if got.Equal(want) != 1 {
			t.Errorf("addition on an accepted public key gave the wrong result")
			return false
		}
		checkOnCurve(t, strict, got)
		return true
	}
	if err := quick.Check(f, quickCheckConfig(64)); err != nil {
		t.Error(err)
	}
}

func TestSetBytesStrictSubgroupCheckIsIndependentOfCofactor(t *testing.T) {
	// The cofactor-clearing identity 8P == 8Q alone does not establish
	// subgroup membership: it holds for points differing by torsion. The
	// strict check must distinguish them. Verify, for a prime-order point P
	// and each low-order point T, that P + T is rejected while P is accepted,
	// even though MultByCofactor maps both to the same point.
	prime := new(Point).ScalarBaseMult(dalekScalar)
	for _, encoding := range lowOrderPoints {
		torsion, err := new(Point).SetBytes(decodeHex(encoding))
		if err != nil {
			t.Fatalf("invalid low-order test vector: %v", err)
		}
		// P + O == P is a legitimate prime-order point; only non-trivial
		// torsion components make the sum ineligible.
		if torsion.Equal(I) == 1 {
			continue
		}
		mixed := new(Point).Add(prime, torsion)

		if new(Point).MultByCofactor(mixed).Equal(new(Point).MultByCofactor(prime)) != 1 {
			t.Fatalf("cofactor multiplication failed to identify %v", encoding)
		}
		if _, err := new(Point).SetBytesStrict(prime.Bytes()); err != nil {
			t.Errorf("prime-order point rejected: %v", err)
		}
		if _, err := new(Point).SetBytesStrict(mixed.Bytes()); err == nil {
			t.Errorf("point with a torsion component was accepted")
		}
	}
}

func TestPrimeOrderCriterion(t *testing.T) {
	// The subgroup check used by SetBytesStrict is [l]P == O, implemented via
	// the l = 2^252 + q decomposition in orderMult. Verify it directly against
	// the known point classes, and that the identity (which also satisfies
	// [l]O == O) is rejected separately by the explicit identity check.
	f := func(x Scalar) bool {
		if x.Equal(NewScalar()) == 1 {
			return true
		}
		p := new(Point).ScalarBaseMult(&x)
		if orderMult(p).Equal(I) != 1 {
			t.Errorf("prime-order point failed the [l]P == O criterion")
			return false
		}
		// A prime-order point is not the identity and is not killed by any
		// non-zero torsion scalar in 1..7.
		if p.Equal(I) == 1 {
			t.Errorf("non-zero scalar produced the identity")
			return false
		}
		acc := new(Point).Set(p)
		for i := 1; i <= 7; i++ {
			if acc.Equal(I) == 1 {
				t.Errorf("prime-order point was killed by a torsion scalar")
				return false
			}
			acc.Add(acc, p)
		}
		return true
	}
	if err := quick.Check(f, quickCheckConfig(64)); err != nil {
		t.Error(err)
	}

	// Every non-identity torsion point survives the [l] multiplication, since
	// l is coprime to 8 (l mod 8 == 5), and is therefore rejected.
	for _, encoding := range lowOrderPoints {
		p, err := new(Point).SetBytes(decodeHex(encoding))
		if err != nil {
			t.Fatalf("invalid low-order vector: %v", err)
		}
		if p.Equal(I) == 1 {
			continue
		}
		if orderMult(p).Equal(I) == 1 {
			t.Errorf("torsion point %v unexpectedly killed by [l]", encoding)
		}
		if _, err := new(Point).SetBytesStrict(p.Bytes()); err == nil {
			t.Errorf("torsion point %v accepted as a public key", encoding)
		}
	}

	// The identity satisfies [l]O == O, so it needs an explicit rejection.
	if orderMult(I).Equal(I) != 1 {
		t.Error("[l]O != O")
	}
	if _, err := new(Point).SetBytesStrict(I.Bytes()); err == nil {
		t.Error("identity was accepted as a public key")
	}
}

func TestOrderLowBitsConstant(t *testing.T) {
	// q = l - 2^252 must match the canonical low-252-bit component of the
	// RFC 8032 group order.
	want := "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000000"
	if got := hex.EncodeToString(scalarOrderLowBits.Bytes()); got != want {
		t.Errorf("scalarOrderLowBits = %q, want %q", got, want)
	}
	if isReduced(scalarOrderLowBits.Bytes()) != true {
		t.Error("scalarOrderLowBits is not a reduced scalar")
	}
	// orderMult(B) and orderMult(dalekScalarBasepoint) must be the identity.
	if orderMult(B).Equal(I) != 1 {
		t.Error("[l]B is not the identity")
	}
	if orderMult(dalekScalarBasepoint).Equal(I) != 1 {
		t.Error("[l](dalek*B) is not the identity")
	}
}

func TestStrictAcceptanceIsOptIn(t *testing.T) {
	// The lenient SetBytes keeps its historical behavior: non-canonical
	// encodings and the identity remain accepted, and group operations keep
	// their identity semantics.
	if _, err := new(Point).SetBytes(decodeHex(
		"0100000000000000000000000000000000000000000000000000000000000080")); err != nil {
		t.Errorf("SetBytes regressed on a non-canonical encoding: %v", err)
	}
	if _, err := new(Point).SetBytes(I.Bytes()); err != nil {
		t.Errorf("SetBytes regressed on the identity: %v", err)
	}
	if new(Point).Add(B, I).Equal(B) != 1 {
		t.Error("identity addition semantics changed")
	}
	if new(Point).Subtract(B, B).Equal(I) != 1 {
		t.Error("identity subtraction semantics changed")
	}
}
