// Copyright (c) 2026 The edwards25519 Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519_test

// This file pins the public encoding contract of the material-import entry
// points (Point.SetBytes, Point.SetExtendedCoordinates,
// Scalar.SetCanonicalBytes, Scalar.SetUniformBytes and
// Scalar.SetBytesWithClamping) together with the documented convention that a
// rejected import returns nil and an error and leaves the receiver exactly as
// it was before the call.
//
// Every expectation is expressed as a fixed encoding golden value from
// testdata/import_contract_vectors.json. Those materials were established
// independently of this package's import path: they come from the published
// RFC 8032 test vectors, the repository's own pinned dalek/libsodium vectors,
// and an independent Edwards25519/scalar arithmetic oracle cross-checked with
// the OpenSSL-backed cryptography library. The tests never derive an expected
// group result by calling the import method under test and comparing against
// the same receiver.
//
// The tests thread imported state straight into the group operations that
// Ed25519 verification is built from (ScalarBaseMult, ScalarMult,
// VarTimeDoubleScalarBaseMult and MultiScalarMult), and they repeat the
// verification computation after rejected imports into the very same receiver
// objects, proving that the pre-call mathematical value keeps participating
// in later computations and that rejected material never becomes usable
// state.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

//go:embed testdata/import_contract_vectors.json
var ictMaterialJSON []byte

type ictMaterialFile struct {
	SchemaVersion int `json:"schemaVersion"`
	RFC8032       []struct {
		ID         string `json:"id"`
		Title      string `json:"title"`
		Seed       string `json:"seed"`
		PublicKey  string `json:"publicKey"`
		MessageHex string `json:"messageHex"`
		Signature  string `json:"signature"`
		REncoding  string `json:"rEncoding"`
		SScalar    string `json:"sScalar"`
	} `json:"rfc8032"`
	Pinned struct {
		GeneratorEncoding string `json:"generatorEncoding"`
		IdentityEncoding  string `json:"identityEncoding"`
		DalekScalar       string `json:"dalekScalar"`
		DalekBaseMult     string `json:"dalekBaseMult"`
	} `json:"pinned"`
	Rejection struct {
		PointSetBytes struct {
			PreState         string   `json:"preState"`
			BadMaterials     []string `json:"badMaterials"`
			DownstreamScalar string   `json:"downstreamScalar"`
			DownstreamWant   string   `json:"downstreamWant"`
		} `json:"pointSetBytes"`
		PointSetExtendedCoordinates struct {
			PreState         string `json:"preState"`
			DownstreamScalar string `json:"downstreamScalar"`
			DownstreamWant   string `json:"downstreamWant"`
		} `json:"pointSetExtendedCoordinates"`
		ScalarSetCanonicalBytes struct {
			PreState     string   `json:"preState"`
			BadMaterials []string `json:"badMaterials"`
			BaseMultWant string   `json:"baseMultWant"`
		} `json:"scalarSetCanonicalBytes"`
		ScalarSetUniformBytes struct {
			PreState     string   `json:"preState"`
			BadMaterials []string `json:"badMaterials"`
			BaseMultWant string   `json:"baseMultWant"`
		} `json:"scalarSetUniformBytes"`
		ScalarSetBytesWithClamping struct {
			PreState     string   `json:"preState"`
			BadMaterials []string `json:"badMaterials"`
			BaseMultWant string   `json:"baseMultWant"`
		} `json:"scalarSetBytesWithClamping"`
	} `json:"rejection"`
	ValidImport struct {
		PointSetBytesNonCanonical []struct {
			Encoding  string `json:"encoding"`
			Canonical string `json:"canonical"`
		} `json:"pointSetBytesNonCanonical"`
		ScalarSetCanonical []struct {
			Encoding string `json:"encoding"`
			BaseMult string `json:"baseMult"`
		} `json:"scalarSetCanonical"`
		ScalarSetUniform []struct {
			Input64   string `json:"input64"`
			Reduced32 string `json:"reduced32"`
			BaseMult  string `json:"baseMult"`
		} `json:"scalarSetUniform"`
		ScalarSetBytesWithClamping []struct {
			Input32          string `json:"input32"`
			ClampedReduced32 string `json:"clampedReduced32"`
			BaseMult         string `json:"baseMult"`
		} `json:"scalarSetBytesWithClamping"`
	} `json:"validImport"`
	VerificationGold map[string]struct {
		ChallengeScalar32       string `json:"challengeScalar32"`
		SBaseMult               string `json:"sBaseMult"`
		ChallengeTimesPublicKey string `json:"challengeTimesPublicKey"`
		EquationResult          string `json:"equationResult"`
		ClampedSeedHashScalar32 string `json:"clampedSeedHashScalar32"`
	} `json:"verificationGold"`
}

var ictMaterial = func() *ictMaterialFile {
	var m ictMaterialFile
	if err := json.Unmarshal(ictMaterialJSON, &m); err != nil {
		panic("edwards25519_test: cannot parse embedded testdata/import_contract_vectors.json: " + err.Error())
	}
	return &m
}()

// ictOrder is the Ed25519 group order l as an independent math/big reference.
var ictOrder = func() *big.Int {
	l, ok := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	if !ok {
		panic("edwards25519_test: bad group order constant")
	}
	return new(big.Int).Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
}()

func ictDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("edwards25519_test: invalid hex encoding material %q: %v", s, err)
	}
	return b
}

func ictMustPoint(t *testing.T, encodingHex string) *edwards25519.Point {
	t.Helper()
	p, err := new(edwards25519.Point).SetBytes(ictDecodeHex(t, encodingHex))
	if err != nil {
		t.Fatalf("edwards25519_test: golden point material %q must import: %v", encodingHex, err)
	}
	return p
}

func ictMustScalar(t *testing.T, encodingHex string) *edwards25519.Scalar {
	t.Helper()
	s, err := new(edwards25519.Scalar).SetCanonicalBytes(ictDecodeHex(t, encodingHex))
	if err != nil {
		t.Fatalf("edwards25519_test: golden scalar material %q must import canonically: %v", encodingHex, err)
	}
	return s
}

func ictMustFieldElement(t *testing.T, encodingHex string) *field.Element {
	t.Helper()
	e, err := new(field.Element).SetBytes(ictDecodeHex(t, encodingHex))
	if err != nil {
		t.Fatalf("edwards25519_test: golden field element material %q: %v", encodingHex, err)
	}
	return e
}

func ictAssertHex(t *testing.T, got []byte, wantHex, label string) {
	t.Helper()
	if gotHex := hex.EncodeToString(got); gotHex != wantHex {
		t.Errorf("%s\n  got  %s\n  want %s", label, gotHex, wantHex)
	}
}

// ictLEBig interprets b as a little-endian integer using math/big, an
// independent arithmetic reference for the encoding contracts.
func ictLEBig(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(be)
}

// ictD is the Ed25519 curve parameter d = -121665/121666 mod p, encoded as
// 32-byte little-endian, matching the public curve definition used by the
// package's internal constant.
var ictD = func() *field.Element {
	b, err := hex.DecodeString("a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352")
	if err != nil {
		panic(err)
	}
	e, err := new(field.Element).SetBytes(b)
	if err != nil {
		panic(err)
	}
	return e
}()

// TestICTPointSetBytesRejectionPreservesPreCallState anchors the
// Point.SetBytes contract: malformed length and curve-invalid 32-byte
// encodings are rejected without touching the receiver, and the preserved
// point keeps driving later ScalarMult computations to the independently
// precomputed result.
func TestICTPointSetBytesRejectionPreservesPreCallState(t *testing.T) {
	c := ictMaterial.Rejection.PointSetBytes

	p := ictMustPoint(t, c.PreState)
	ictAssertHex(t, p.Bytes(), c.PreState, "setup: receiver must express the independent pre-call point")

	for i, badHex := range c.BadMaterials {
		bad := ictDecodeHex(t, badHex)
		badCopy := bytes.Clone(bad)
		label := fmt.Sprintf("Point.SetBytes bad material #%d (hex %.40s...)", i, badHex)

		returned, err := p.SetBytes(bad)
		if err == nil {
			t.Errorf("%s: rejected material was accepted", label)
			continue
		}
		if returned != nil {
			t.Errorf("%s: expected nil point on error, got non-nil", label)
		}
		if !bytes.Equal(bad, badCopy) {
			t.Errorf("%s: the input encoding buffer was modified", label)
		}
		ictAssertHex(t, p.Bytes(), c.PreState, label+": receiver encoding changed after rejection")
		if p.Equal(ictMustPoint(t, c.PreState)) != 1 {
			t.Errorf("%s: receiver no longer equals the pre-call mathematical point", label)
		}
	}

	// The original point is still the one participating in the subsequent
	// group computation; the golden output was established from the
	// pre-import state by the independent oracle.
	s := ictMustScalar(t, c.DownstreamScalar)
	out := new(edwards25519.Point).ScalarMult(s, p)
	ictAssertHex(t, out.Bytes(), c.DownstreamWant,
		"ScalarMult with the Point.SetBytes receiver after every rejection")

	// The receiver remains usable for a later legal import.
	valid := ictMustPoint(t, ictMaterial.Pinned.DalekBaseMult)
	if ret, err := p.SetBytes(valid.Bytes()); err != nil || ret != p {
		t.Fatalf("legal import after rejection sequence failed: ret=%p err=%v", ret, err)
	}
	ictAssertHex(t, p.Bytes(), ictMaterial.Pinned.DalekBaseMult,
		"receiver after a subsequent legal Point.SetBytes")
}

// TestICTPointSetExtendedCoordinatesRejectionPreservesPreCallState anchors
// the SetExtendedCoordinates contract, including coordinates that satisfy the
// curve equation only partially (the XY == TZ check).
func TestICTPointSetExtendedCoordinatesRejectionPreservesPreCallState(t *testing.T) {
	c := ictMaterial.Rejection.PointSetExtendedCoordinates

	ref := ictMustPoint(t, c.PreState)
	X, Y, Z, T := ref.ExtendedCoordinates()

	r := new(edwards25519.Point)
	if ret, err := r.SetExtendedCoordinates(X, Y, Z, T); err != nil || ret != r {
		t.Fatalf("valid extended coordinates must import: ret=%p receiver=%p err=%v", ret, r, err)
	}
	ictAssertHex(t, r.Bytes(), c.PreState, "setup: SetExtendedCoordinates must express the golden point")

	one := ictMustFieldElement(t, ictMaterial.Pinned.IdentityEncoding) // field element 1
	zero := new(field.Element)

	badCoordinateSets := []struct {
		name       string
		X, Y, Z, T *field.Element
	}{
		{"all-coordinates-one", one, one, one, one},
		{"curve-equation-but-bad-xy-tz", X, Y, Z, new(field.Element).Add(T, one)},
		{"degenerate-zero-z-and-t", one, one, zero, zero},
	}
	for _, bc := range badCoordinateSets {
		t.Run(bc.name, func(t *testing.T) {
			returned, err := r.SetExtendedCoordinates(bc.X, bc.Y, bc.Z, bc.T)
			if err == nil {
				t.Fatalf("invalid extended coordinates %q were accepted", bc.name)
			}
			if returned != nil {
				t.Fatalf("invalid extended coordinates %q returned non-nil point", bc.name)
			}
			ictAssertHex(t, r.Bytes(), c.PreState,
				"receiver after rejected SetExtendedCoordinates "+bc.name)
		})
	}

	s := ictMustScalar(t, c.DownstreamScalar)
	out := new(edwards25519.Point).ScalarMult(s, r)
	ictAssertHex(t, out.Bytes(), c.DownstreamWant,
		"ScalarMult with the SetExtendedCoordinates receiver after rejection")
}

// TestICTScalarSetCanonicalBytesRejectionPreservesPreCallState anchors the
// canonical 32-byte little-endian contract: wrong lengths and encodings at or
// above l are rejected and the old scalar keeps driving ScalarBaseMult.
func TestICTScalarSetCanonicalBytesRejectionPreservesPreCallState(t *testing.T) {
	c := ictMaterial.Rejection.ScalarSetCanonicalBytes

	s := ictMustScalar(t, c.PreState)
	ictAssertHex(t, s.Bytes(), c.PreState, "setup: receiver must express the independent pre-call scalar")

	for i, badHex := range c.BadMaterials {
		bad := ictDecodeHex(t, badHex)
		badCopy := bytes.Clone(bad)
		label := fmt.Sprintf("Scalar.SetCanonicalBytes bad material #%d (hex %.40s...)", i, badHex)

		returned, err := s.SetCanonicalBytes(bad)
		if err == nil {
			t.Errorf("%s: non-canonical/illegal material was accepted", label)
			continue
		}
		if returned != nil {
			t.Errorf("%s: expected nil scalar on error, got non-nil", label)
		}
		if !bytes.Equal(bad, badCopy) {
			t.Errorf("%s: the input encoding buffer was modified", label)
		}
		ictAssertHex(t, s.Bytes(), c.PreState, label+": scalar encoding changed after rejection")
		if s.Equal(ictMustScalar(t, c.PreState)) != 1 {
			t.Errorf("%s: receiver no longer equals the pre-call scalar", label)
		}
	}

	out := new(edwards25519.Point).ScalarBaseMult(s)
	ictAssertHex(t, out.Bytes(), c.BaseMultWant,
		"ScalarBaseMult with the Scalar.SetCanonicalBytes receiver after every rejection")

	if ret, err := s.SetCanonicalBytes(ictDecodeHex(t, c.PreState)); err != nil || ret != s {
		t.Fatalf("legal canonical import after rejection sequence failed: ret=%p err=%v", ret, err)
	}
	ictAssertHex(t, s.Bytes(), c.PreState, "scalar after a subsequent legal canonical import")
}

// TestICTScalarSetUniformBytesRejectionPreservesPreCallState covers the
// 64-byte wide interpretation: only the length is validated, so every wrong
// length is rejected without mutating the receiver, while 64-byte material is
// always reduced modulo l on the legal path.
func TestICTScalarSetUniformBytesRejectionPreservesPreCallState(t *testing.T) {
	c := ictMaterial.Rejection.ScalarSetUniformBytes

	s := ictMustScalar(t, c.PreState)
	ictAssertHex(t, s.Bytes(), c.PreState, "setup: receiver must express the independent pre-call scalar")

	for i, badHex := range c.BadMaterials {
		bad := ictDecodeHex(t, badHex)
		label := fmt.Sprintf("Scalar.SetUniformBytes wrong-length material #%d (len=%d)", i, len(bad))

		returned, err := s.SetUniformBytes(bad)
		if err == nil {
			t.Errorf("%s: wrong-length input was accepted", label)
			continue
		}
		if returned != nil {
			t.Errorf("%s: expected nil scalar on error, got non-nil", label)
		}
		ictAssertHex(t, s.Bytes(), c.PreState, label+": scalar encoding changed after rejection")
	}

	out := new(edwards25519.Point).ScalarBaseMult(s)
	ictAssertHex(t, out.Bytes(), c.BaseMultWant,
		"ScalarBaseMult with the Scalar.SetUniformBytes receiver after wrong-length rejections")
}

// TestICTScalarSetBytesWithClampingRejectionPreservesPreCallState covers the
// RFC 8032 clamping entry point: it accepts exactly 32 bytes and applies the
// documented bit rules plus wide reduction; wrong lengths must leave the
// receiver (here scalar one) unchanged, and its base multiple is B.
func TestICTScalarSetBytesWithClampingRejectionPreservesPreCallState(t *testing.T) {
	c := ictMaterial.Rejection.ScalarSetBytesWithClamping

	s := ictMustScalar(t, c.PreState) // canonical encoding of scalar 1
	ictAssertHex(t, s.Bytes(), c.PreState, "setup: receiver must be scalar 1 before the calls")

	for i, badHex := range c.BadMaterials {
		bad := ictDecodeHex(t, badHex)
		label := fmt.Sprintf("Scalar.SetBytesWithClamping wrong-length material #%d (len=%d)", i, len(bad))

		returned, err := s.SetBytesWithClamping(bad)
		if err == nil {
			t.Errorf("%s: wrong-length input was accepted", label)
			continue
		}
		if returned != nil {
			t.Errorf("%s: expected nil scalar on error, got non-nil", label)
		}
		ictAssertHex(t, s.Bytes(), c.PreState, label+": scalar encoding changed after rejection")
	}

	out := new(edwards25519.Point).ScalarBaseMult(s)
	ictAssertHex(t, out.Bytes(), c.BaseMultWant,
		"ScalarBaseMult(1) must be the canonical generator after clamping-import rejections")
}

// TestICTValidImportsMatchEachEncodingContract exercises every legal import
// path with method-specific material and checks the resulting group value
// against independent golden results. The wide and clamping interpretations
// are additionally checked against math/big reference arithmetic.
func TestICTValidImportsMatchEachEncodingContract(t *testing.T) {
	m := ictMaterial.ValidImport

	t.Run("Point.SetBytes accepts the documented non-canonical encodings", func(t *testing.T) {
		for i, tc := range m.PointSetBytesNonCanonical {
			p := new(edwards25519.Point)
			ret, err := p.SetBytes(ictDecodeHex(t, tc.Encoding))
			if err != nil {
				t.Fatalf("non-canonical case %d: legal encoding rejected: %v", i, err)
			}
			if ret != p {
				t.Fatalf("non-canonical case %d: SetBytes must return its receiver", i)
			}
			ictAssertHex(t, p.Bytes(), tc.Canonical,
				fmt.Sprintf("non-canonical case %d must canonicalize per RFC 8032", i))
			if p.Equal(edwards25519.NewIdentityPoint()) != 1 {
				t.Errorf("non-canonical case %d must decode to the identity point", i)
			}
			checkOnCurvePublic(t, p)
		}
	})

	t.Run("Point.SetExtendedCoordinates round-trips published points", func(t *testing.T) {
		for _, rc := range ictMaterial.RFC8032 {
			ref := ictMustPoint(t, rc.PublicKey)
			X, Y, Z, T := ref.ExtendedCoordinates()
			p := new(edwards25519.Point)
			ret, err := p.SetExtendedCoordinates(X, Y, Z, T)
			if err != nil {
				t.Fatalf("%s: valid extended coordinates rejected: %v", rc.ID, err)
			}
			if ret != p {
				t.Fatalf("%s: SetExtendedCoordinates must return its receiver", rc.ID)
			}
			ictAssertHex(t, p.Bytes(), rc.PublicKey, rc.ID+": extended coordinates must reproduce the public encoding")
			checkOnCurvePublic(t, p)
		}
	})

	t.Run("Scalar.SetCanonicalBytes round-trips and drives base multiplication", func(t *testing.T) {
		for i, tc := range m.ScalarSetCanonical {
			s := new(edwards25519.Scalar)
			ret, err := s.SetCanonicalBytes(ictDecodeHex(t, tc.Encoding))
			if err != nil {
				t.Fatalf("canonical case %d: legal encoding rejected: %v", i, err)
			}
			if ret != s {
				t.Fatalf("canonical case %d: SetCanonicalBytes must return its receiver", i)
			}
			ictAssertHex(t, s.Bytes(), tc.Encoding,
				fmt.Sprintf("canonical case %d: bytes->scalar->bytes must be identity", i))
			p := new(edwards25519.Point).ScalarBaseMult(s)
			ictAssertHex(t, p.Bytes(), tc.BaseMult,
				fmt.Sprintf("canonical case %d: ScalarBaseMult golden group result", i))
		}
	})

	t.Run("Scalar.SetUniformBytes is the 64-byte little-endian value mod l", func(t *testing.T) {
		for i, tc := range m.ScalarSetUniform {
			in := ictDecodeHex(t, tc.Input64)
			s := new(edwards25519.Scalar)
			ret, err := s.SetUniformBytes(in)
			if err != nil {
				t.Fatalf("uniform case %d: legal 64-byte input rejected: %v", i, err)
			}
			if ret != s {
				t.Fatalf("uniform case %d: SetUniformBytes must return its receiver", i)
			}
			ictAssertHex(t, s.Bytes(), tc.Reduced32,
				fmt.Sprintf("uniform case %d: reduced scalar encoding", i))
			// Independent math/big statement of the wide-reduction contract.
			want := new(big.Int).Mod(ictLEBig(in), ictOrder)
			if got := ictLEBig(s.Bytes()); got.Cmp(want) != 0 {
				t.Errorf("uniform case %d: scalar = %s, independent big.Int mod l = %s", i, got, want)
			}
			p := new(edwards25519.Point).ScalarBaseMult(s)
			ictAssertHex(t, p.Bytes(), tc.BaseMult,
				fmt.Sprintf("uniform case %d: ScalarBaseMult golden group result", i))
		}
	})

	t.Run("Scalar.SetBytesWithClamping applies the RFC 8032 bit rules then reduces", func(t *testing.T) {
		for i, tc := range m.ScalarSetBytesWithClamping {
			in := ictDecodeHex(t, tc.Input32)
			s := new(edwards25519.Scalar)
			ret, err := s.SetBytesWithClamping(in)
			if err != nil {
				t.Fatalf("clamping case %d: legal 32-byte input rejected: %v", i, err)
			}
			if ret != s {
				t.Fatalf("clamping case %d: SetBytesWithClamping must return its receiver", i)
			}
			ictAssertHex(t, s.Bytes(), tc.ClampedReduced32,
				fmt.Sprintf("clamping case %d: clamped-and-reduced scalar encoding", i))

			clamped := bytes.Clone(in)
			clamped[0] &= 248
			clamped[31] &= 63
			clamped[31] |= 64
			want := new(big.Int).Mod(ictLEBig(clamped), ictOrder)
			if got := ictLEBig(s.Bytes()); got.Cmp(want) != 0 {
				t.Errorf("clamping case %d: scalar = %s, independent clamped big.Int mod l = %s", i, got, want)
			}

			p := new(edwards25519.Point).ScalarBaseMult(s)
			ictAssertHex(t, p.Bytes(), tc.BaseMult,
				fmt.Sprintf("clamping case %d: ScalarBaseMult golden group result", i))
		}

		// The first clamping material is the first 32 bytes of SHA-512 of the
		// RFC 8032 Test 1 seed: clamping and reducing it and multiplying by B
		// must reproduce the published RFC public key.
		first := m.ScalarSetBytesWithClamping[0]
		derived := new(edwards25519.Point).ScalarBaseMult(ictMustScalar(t, first.ClampedReduced32))
		ictAssertHex(t, derived.Bytes(), ictMaterial.RFC8032[0].PublicKey,
			"clamped SHA-512(RFC seed) scalar must derive the published RFC public key")
	})
}

// TestICTEd25519VerificationThreadAcrossRejectedImports is the end-to-end
// thread: published RFC 8032 material is imported through the public encoding
// APIs, the Ed25519 verification group equation is evaluated through three
// different group-computation entry points, and rejected imports are then
// driven into the very same public-key point and signature-scalar receivers.
// The equation must still reproduce the published R encoding afterwards.
func TestICTEd25519VerificationThreadAcrossRejectedImports(t *testing.T) {
	for _, rc := range ictMaterial.RFC8032 {
		t.Run(rc.ID, func(t *testing.T) {
			seed := ictDecodeHex(t, rc.Seed)
			pubBytes := ictDecodeHex(t, rc.PublicKey)
			msg := ictDecodeHex(t, rc.MessageHex)
			sig := ictDecodeHex(t, rc.Signature)
			rBytes := ictDecodeHex(t, rc.REncoding)

			// Anchor the transcribed public materials with an independent,
			// complete Ed25519 implementation from the Go standard library.
			if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig) {
				t.Fatal("crypto/ed25519.Verify rejects the published RFC 8032 signature material")
			}
			if got := ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg); !bytes.Equal(got, sig) {
				t.Fatal("crypto/ed25519.Sign did not reproduce the published RFC 8032 signature")
			}

			// Import the verification materials through the contract under test.
			A := ictMustPoint(t, rc.PublicKey)
			if _, err := new(edwards25519.Point).SetBytes(rBytes); err != nil {
				t.Fatalf("published R encoding must import as a point: %v", err)
			}
			S := ictMustScalar(t, rc.SScalar)

			// k = SHA-512(R || A || M) reduced modulo l, exactly the Ed25519
			// challenge derivation, imported through the 64-byte wide path.
			challengeInput := bytes.NewBuffer(nil)
			challengeInput.Write(rBytes)
			challengeInput.Write(pubBytes)
			challengeInput.Write(msg)
			digest := sha512.Sum512(challengeInput.Bytes())
			k, err := new(edwards25519.Scalar).SetUniformBytes(digest[:])
			if err != nil {
				t.Fatalf("challenge digest import failed: %v", err)
			}
			kNeg := new(edwards25519.Scalar).Negate(k)

			gold := ictMaterial.VerificationGold[rc.ID]
			ictAssertHex(t, k.Bytes(), gold.ChallengeScalar32, rc.ID+": reduced challenge scalar")

			// Path 1: v = (-k)*A + S*B via the variable-time double-base
			// multiplication used by verification-style checks.
			gotDouble := new(edwards25519.Point).
				VarTimeDoubleScalarBaseMult(kNeg, A, S)
			ictAssertHex(t, gotDouble.Bytes(), rc.REncoding,
				rc.ID+": VarTimeDoubleScalarBaseMult equation must yield published R")

			// Path 2: explicit S*B - k*A.
			sBase := new(edwards25519.Point).ScalarBaseMult(S)
			kTimesA := new(edwards25519.Point).ScalarMult(k, A)
			gotExplicit := new(edwards25519.Point).Subtract(sBase, kTimesA)
			ictAssertHex(t, gotExplicit.Bytes(), rc.REncoding,
				rc.ID+": ScalarBaseMult/ScalarMult/Subtract equation must yield published R")
			ictAssertHex(t, sBase.Bytes(), gold.SBaseMult, rc.ID+": independent golden S*B")
			ictAssertHex(t, kTimesA.Bytes(), gold.ChallengeTimesPublicKey, rc.ID+": independent golden k*A")

			// Path 3: the same equation as a two-term multi-scalar multiplication.
			gotMulti := new(edwards25519.Point).MultiScalarMult(
				[]*edwards25519.Scalar{S, kNeg},
				[]*edwards25519.Point{edwards25519.NewGeneratorPoint(), A})
			ictAssertHex(t, gotMulti.Bytes(), rc.REncoding,
				rc.ID+": MultiScalarMult equation must yield published R")
			checkOnCurvePublic(t, gotDouble, gotExplicit, gotMulti, sBase, kTimesA, A)

			// Now reject cryptographic material into the exact receivers that
			// hold the pre-call public key and signature scalar.
			badPoint := ictDecodeHex(t,
				ictMaterial.Rejection.PointSetBytes.BadMaterials[4]) // curve-invalid y = p+2 encoding
			if out, err := A.SetBytes(badPoint); err == nil || out != nil {
				t.Errorf("%s: curve-invalid point import must be rejected (out=%v err=%v)", rc.ID, out, err)
			}
			if out, err := A.SetBytes([]byte{1, 2, 3}); err == nil || out != nil {
				t.Errorf("%s: wrong-length point import must be rejected (out=%v err=%v)", rc.ID, out, err)
			}
			badScalar := ictDecodeHex(t,
				ictMaterial.Rejection.ScalarSetCanonicalBytes.BadMaterials[4]) // exactly l, non-canonical
			if out, err := S.SetCanonicalBytes(badScalar); err == nil || out != nil {
				t.Errorf("%s: non-canonical scalar import must be rejected (out=%v err=%v)", rc.ID, out, err)
			}
			if out, err := S.SetCanonicalBytes([]byte{1, 2, 3}); err == nil || out != nil {
				t.Errorf("%s: wrong-length scalar import must be rejected (out=%v err=%v)", rc.ID, out, err)
			}

			// The original objects still express the pre-call mathematical state.
			ictAssertHex(t, A.Bytes(), rc.PublicKey, rc.ID+": public key after rejected imports")
			ictAssertHex(t, S.Bytes(), rc.SScalar, rc.ID+": signature scalar after rejected imports")
			if A.Equal(ictMustPoint(t, rc.PublicKey)) != 1 {
				t.Errorf("%s: public key receiver changed by rejected imports", rc.ID)
			}
			if S.Equal(ictMustScalar(t, rc.SScalar)) != 1 {
				t.Errorf("%s: signature scalar receiver changed by rejected imports", rc.ID)
			}

			// ...and they still participate in the subsequent verification
			// computation, reproducing the published R.
			after := new(edwards25519.Point).Subtract(
				new(edwards25519.Point).ScalarBaseMult(S),
				new(edwards25519.Point).ScalarMult(k, A))
			ictAssertHex(t, after.Bytes(), rc.REncoding,
				rc.ID+": verification equation after rejected imports must still yield published R")
			checkOnCurvePublic(t, after)

			// Rejected attempts must not poison the receivers: a subsequent
			// legal import replaces the state and the objects stay usable.
			if ret, err := A.SetBytes(rBytes); err != nil || ret != A {
				t.Fatalf("%s: legal R import into public-key receiver after rejection failed: %v", rc.ID, err)
			}
			ictAssertHex(t, A.Bytes(), rc.REncoding, rc.ID+": public-key receiver after legal re-import of R")

			oneScalar := ictDecodeHex(t, ictMaterial.Pinned.IdentityEncoding) // canonical encoding of scalar 1
			if ret, err := S.SetCanonicalBytes(oneScalar); err != nil || ret != S {
				t.Fatalf("%s: legal scalar import after rejection failed: %v", rc.ID, err)
			}
			ictAssertHex(t, S.Bytes(), ictMaterial.Pinned.IdentityEncoding,
				rc.ID+": scalar receiver after legal re-import of scalar 1")
		})
	}
}

// checkOnCurvePublic validates the curve and cofactor equation of points
// through the public ExtendedCoordinates API, so the external test package
// does not depend on internal representation.
func checkOnCurvePublic(t *testing.T, points ...*edwards25519.Point) {
	t.Helper()
	for i, p := range points {
		X, Y, Z, T := p.ExtendedCoordinates()
		var lhs, rhs field.Element
		xx := new(field.Element).Square(X)
		yy := new(field.Element).Square(Y)
		zz := new(field.Element).Square(Z)
		tt := new(field.Element).Square(T)
		// -X^2 + Y^2 = Z^2 + d*T^2
		lhs.Subtract(yy, xx)
		rhs.Multiply(ictD, tt).Add(&rhs, zz)
		if lhs.Equal(&rhs) != 1 {
			t.Errorf("point %d is not on the Edwards curve (extended coordinate equation failed)", i)
		}
		// X*Y = T*Z
		lhs.Multiply(X, Y)
		rhs.Multiply(T, Z)
		if lhs.Equal(&rhs) != 1 {
			t.Errorf("point %d fails the XY = TZ extended-coordinate relation", i)
		}
	}
}
