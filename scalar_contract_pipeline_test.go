// Copyright (c) 2026 The edwards25519 contributors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

// This file adds end-to-end contract tests for the scalar arithmetic that
// sits between wide signature material and the group-order operations used
// in signing:
//
//	64-byte wide random material --SetUniformBytes--> scalar mod l
//	scalar ---------------------- MultiplyAdd -------> scalar mod l
//	scalar ---------------------- Invert ------------> scalar mod l
//
// Correctness is established against independent mathematical expectations,
// not against the library's own operations cancelling each other:
//
//   - the Edwards25519 group order
//     l = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 §5.1);
//   - pinned local vectors computed offline with arbitrary-precision integer
//     arithmetic (Python int / math/big), including full 64-byte inputs whose
//     high chunks carry weight;
//   - the published RFC 8032 Test 1 signature and its scalar relations.
//
// Every library result is checked against both a pinned golden encoding and a
// fresh math/big evaluation of the same modular expression. Round-trip
// re-encoding alone is never used as the correctness oracle.

import (
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
)

// scalarContractL returns the prime order l of the edwards25519 group.
func scalarContractL() *big.Int {
	l, ok := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	if !ok {
		panic("scalarContractL: invalid group-order constant")
	}
	return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
}

// scalarContractMustDecodeHex decodes a hex vector or fails the test.
func scalarContractMustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("scalar contract vector %q is not valid hex: %v", s, err)
	}
	return b
}

// scalarContractLEBig interprets b as an unsigned little-endian integer, the
// wire/encoding convention used by Scalar.Bytes and SetUniformBytes.
func scalarContractLEBig(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[i] = b[len(b)-1-i]
	}
	return new(big.Int).SetBytes(be)
}

// scalarContractLEHex encodes x modulo l as a canonical 32-byte little-endian
// hex string, matching hex.EncodeToString(Scalar.Bytes()).
func scalarContractLEHex(x *big.Int) string {
	l := scalarContractL()
	x = new(big.Int).Mod(x, l)
	var be [32]byte
	x.FillBytes(be[:])
	var le [32]byte
	for i := 0; i < 32; i++ {
		le[i] = be[31-i]
	}
	return hex.EncodeToString(le[:])
}

// scalarContractAssert checks a library scalar result three ways: it must be
// canonical, equal the pinned golden wire encoding (when non-empty), and equal
// the independent math/big residue of wantBig modulo l.
func scalarContractAssert(t *testing.T, label string, s *Scalar, wantBig *big.Int, wantGolden string) {
	t.Helper()
	if s == nil {
		t.Fatalf("%s: nil Scalar result", label)
	}
	got := s.Bytes()
	gotHex := hex.EncodeToString(got)
	if len(got) != 32 {
		t.Fatalf("%s: Scalar.Bytes() length = %d, want 32", label, len(got))
	}
	if !isReduced(got) {
		t.Errorf("%s: result is not a canonical reduced scalar: %s", label, gotHex)
	}
	if wantGolden != "" && gotHex != wantGolden {
		t.Errorf("%s: library = %s\n          golden  = %s", label, gotHex, wantGolden)
	}
	if wantBig != nil {
		if oracleHex := scalarContractLEHex(wantBig); gotHex != oracleHex {
			t.Errorf("%s: library = %s\n          math/big = %s", label, gotHex, oracleHex)
		}
	}
}

// The golden constants and tables below were generated independently of the
// library with arbitrary-precision arithmetic over l and the published RFC
// 8032 Test 1 vector. The hex strings are little-endian wire encodings, i.e.
// the same orientation as hex.EncodeToString(Scalar.Bytes()).

const scalarContractZero32Hex = "0000000000000000000000000000000000000000000000000000000000000000"
const scalarContractOne32Hex = "0100000000000000000000000000000000000000000000000000000000000000"

// scalarContractOrderEncodingHex is the 32-byte little-endian encoding of l
// itself, which is not a canonical scalar (canonical scalars are < l).
const scalarContractOrderEncodingHex = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"

const scalarContractRFCSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
const scalarContractRFCPublicKeyHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
const scalarContractRFCRHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
const scalarContractRFCSHex = "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
const scalarContractRFCSignatureHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

// Golden reduced forms of the RFC 8032 Test 1 clamped private scalar a and
// the 64-byte nonce hash r = SHA-512(SHA-512(seed)[32:]).
const scalarContractRFCClampedAHex = "7c2cac12e69be96ae9065065462385e8fcff2768d980c0a3a520f006904de90f"
const scalarContractRFCReducedRHex = "f38907308c893deaf244787db4af53682249107418afc2edc58f75ac58a07404"

// A fixed 64-byte "wide random material" vector: SHA-512 of a documented label.
const scalarContractMixWideHex = "59843312fc122a70040365e7f877aea83eae6948959daeeafbbf0335ee46aba8fed590cd1b5a8394e9e123d4c861d7a00bf5e1fe15c36175b7ddb7eed28df422"

// The exact 64-byte nonce hash input from RFC 8032 Test 1 (empty message).
const scalarContractRFCNonceWideHex = "b6b19cd8e0426f5983fa112d89a143aa97dab8bc5deb8d5b6253c928b65272f4044098c2a990039cde5b6a4818df0bfb6e40dc5dee54248032962323e701352d"

// scalarContractWideVectors pins reduction of complete 64-byte inputs against
// l. The cases cover zero/one, every decomposition boundary (bits 168 and
// 336), the 256-bit boundary between the low and high 32 bytes, the top bit
// of the 512-bit input, all-ones, exact multiples of l, and two
// protocol-shaped hashes.
var scalarContractWideVectors = []struct {
	name    string
	wide    string
	reduced string
}{
	{"zero", "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"low_byte_bit0", "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000"},
	{"bit168_chunk_boundary", "00000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000100000000000000000000"},
	{"bit256_upper32_boundary", "00000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000", "1d95988d7431ecd670cf7d73f45befc6feffffffffffffffffffffffffffff0f"},
	{"bit336_high_chunk", "00000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000", "edd3f55c1a631258d69c2764812a39e3d97e9a3286d0156210b2feffffffff0f"},
	{"bit511_top_bit", "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080", "77f1c8d07e3a0cfe0e98be05c38a76f232dffa0be93976e71e4d18be8da0cc09"},
	{"all_512_bits_one", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "000f9c44e31106a447938568a71b0ed065bef517d273ecce3d9a307c1b419903"},
	{"group_order_l", "edd3f55c1a631258d69cf7a2def9de14000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"group_order_plus_one", "eed3f55c1a631258d69cf7a2def9de14000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000", "0100000000000000000000000000000000000000000000000000000000000000"},
	{"two_group_order", "daa7ebb934c624b0ac39ef45bdf3bd29000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000", "0000000000000000000000000000000000000000000000000000000000000000"},
	{"sha512_label_mix", scalarContractMixWideHex, "fe508b678e3affb178f22b98afa66be1229136de7235aa302eb7165b0d5b3d09"},
	{"rfc8032_test1_nonce_r", scalarContractRFCNonceWideHex, scalarContractRFCReducedRHex},
}

// scalarContractPipelineGolden is the fixed chain
//
//	a = reduce(W_mix), b = reduce(W_rfc), c = 1
//	u    = MultiplyAdd(a, b, c)   // a*b + c mod l
//	invU = Invert(u)
//	v    = MultiplyAdd(u, invU, a) // u*u^-1 + a = 1 + a mod l
//	invV = Invert(v)
//	out  = MultiplyAdd(invV, u, a)
//
// with every stage precomputed independently.
var scalarContractPipelineGolden = struct {
	AWide, BWide, CWide   string
	A, B, C               string
	U, InvU, V, InvV, Out string
}{
	AWide: scalarContractMixWideHex,
	BWide: scalarContractRFCNonceWideHex,
	CWide: "eed3f55c1a631258d69cf7a2def9de14000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000",
	A:     "fe508b678e3affb178f22b98afa66be1229136de7235aa302eb7165b0d5b3d09",
	B:     scalarContractRFCReducedRHex,
	C:     scalarContractOne32Hex,
	U:     "417ccca9409f02a6800ebdf9b020aeddfb67ce959598863392c5100ab3cc2a0c",
	InvU:  "192417aa3b59012dc5fcaba28e3cea5907508f1f17915041c98f9bd4b89f3e0b",
	V:     "ff508b678e3affb178f22b98afa66be1229136de7235aa302eb7165b0d5b3d09",
	InvV:  "ada98d537a89a97547f8d522c3cc24e2fdea56c0401c2ca3592b2096dbc4420e",
	Out:   "9073aeaddf59f3bacad84b37eb729411b8e14dad001c4427cac7881751ac8606",
}

// scalarContractReuseStageHex pins the reused-receiver chain:
// r1 = u, r2 = u+a, r3 = (u+a)*b, r4 = Invert(r3).
var scalarContractReuseStageHex = []string{
	"417ccca9409f02a6800ebdf9b020aeddfb67ce959598863392c5100ab3cc2a0c",
	"52f961b4b476efff2264f1ee81cd3aaa1ef9047408ce3064c07c2765c0276805",
	"1bc76362ac2f3ace60468a702f61c859ed1bdde9fe1e48e8baf5fa38ecea4c0b",
	"dccc081fccdca407a721040f39a2e69e9a2b997dad4aaca554436606b36c500c",
}

const scalarContractAliasQHex = "7602efa3c4cef1d6f14b5b7c6ddb680942baaceb628483a66322da882367b900"
const scalarContractAliasQInvHex = "5f19da5d7f0196e481641eaded4f36a7450156ba05e1c96e9471d7a8e8a4200e"

// scalarContractInvertVectors pins inversion against independent modular
// inverses, including the library's preserved special convention
// Invert(0) == 0 (no error).
var scalarContractInvertVectors = []struct {
	name string
	in   string
	want string
}{
	{"zero_special_convention", scalarContractZero32Hex, scalarContractZero32Hex},
	{"one", scalarContractOne32Hex, scalarContractOne32Hex},
	{"group_order_minus_one", "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", "ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"},
	{"two_pow_168", "0000000000000000000000000000000000000000000100000000000000000000", "3c9b972057002ed28bfc873f5ec3d6de512bfd4fa8db2f6f201aabbe36fa8f03"},
	{"rfc8032_nonce_r", scalarContractRFCReducedRHex, "8c80e3dfd960f39865df258e7211fe067a2cb442d03380acec028369910bf50c"},
	{"pipeline_u", scalarContractPipelineGolden.U, scalarContractPipelineGolden.InvU},
}

// TestScalarContractWideReductionGolden feeds complete 64-byte inputs through
// SetUniformBytes and checks the reduced scalar against pinned vectors and an
// independent math/big evaluation of x mod l. It also locks the canonical
// encoding contract: output is reduced, re-importable, and re-encodes to the
// same bytes; malformed or non-canonical imports fail without touching the
// receiver.
func TestScalarContractWideReductionGolden(t *testing.T) {
	l := scalarContractL()

	for _, tc := range scalarContractWideVectors {
		t.Run(tc.name, func(t *testing.T) {
			wide := scalarContractMustDecodeHex(t, tc.wide)
			if len(wide) != 64 {
				t.Fatalf("vector %s: wide input length = %d, want 64", tc.name, len(wide))
			}

			s := NewScalar()
			returned, err := s.SetUniformBytes(wide)
			if err != nil {
				t.Fatalf("SetUniformBytes returned unexpected error: %v", err)
			}
			if returned != s {
				t.Fatal("SetUniformBytes did not return its receiver")
			}

			want := new(big.Int).Mod(scalarContractLEBig(wide), l)
			scalarContractAssert(t, "SetUniformBytes", s, want, tc.reduced)

			// The pinned expectation itself must be a canonical scalar encoding.
			golden := scalarContractMustDecodeHex(t, tc.reduced)
			if len(golden) != 32 || !isReduced(golden) {
				t.Fatalf("golden reduced vector %s is not a canonical 32-byte scalar", tc.name)
			}

			// Canonical output still denotes the same scalar: import the exact
			// bytes emitted by Bytes and require an identical, stable encoding.
			reimported, err := NewScalar().SetCanonicalBytes(s.Bytes())
			if err != nil {
				t.Fatalf("SetCanonicalBytes(Bytes()) failed: %v", err)
			}
			if reimported.Equal(s) != 1 {
				t.Error("canonical bytes -> Scalar round-trip changed the scalar value")
			}
			if got := hex.EncodeToString(reimported.Bytes()); got != tc.reduced {
				t.Errorf("re-encoded canonical scalar = %s, want golden %s", got, tc.reduced)
			}
		})
	}

	// Wrong-length wide inputs must be rejected and leave the receiver unchanged.
	reference, err := NewScalar().SetCanonicalBytes(scalarContractMustDecodeHex(t, scalarContractOne32Hex))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 31, 32, 63, 65} {
		recv := NewScalar().Set(reference)
		out, err := recv.SetUniformBytes(make([]byte, n))
		if err == nil {
			t.Errorf("SetUniformBytes(%d bytes): expected error, got nil", n)
		}
		if out != nil {
			t.Errorf("SetUniformBytes(%d bytes): expected nil result on error", n)
		}
		if recv.Equal(reference) != 1 {
			t.Errorf("SetUniformBytes(%d bytes) modified the receiver on error", n)
		}
	}

	// Encodings of l itself and of 2^255 are outside the canonical scalar
	// contract and must be rejected with the receiver untouched.
	for _, bad := range []string{
		scalarContractOrderEncodingHex,
		"0000000000000000000000000000000000000000000000000000000000000080", // 2^255, most-significant byte last
	} {
		recv := NewScalar().Set(reference)
		if _, err := recv.SetCanonicalBytes(scalarContractMustDecodeHex(t, bad)); err == nil {
			t.Errorf("SetCanonicalBytes accepted non-canonical encoding %s", bad)
		}
		if recv.Equal(reference) != 1 {
			t.Errorf("SetCanonicalBytes modified the receiver after rejecting %s", bad)
		}
	}
}

// TestScalarContractFullInputWeight protects the contribution of every region
// of the complete 64-byte input. A reduction that silently discarded the high
// 32 bytes or mis-split the 168/336-bit decomposition would disagree with the
// independent modular residue and with the exact additive weight of each bit.
func TestScalarContractFullInputWeight(t *testing.T) {
	l := scalarContractL()

	// Single-bit inputs at the low byte, both chunk boundaries, the 256-bit
	// boundary between the low and high halves, the third chunk start, and
	// the very top bit of the 512-bit wide integer.
	for _, bit := range []int{0, 7, 167, 168, 255, 256, 335, 336, 511} {
		t.Run(fmt.Sprintf("single_bit_%d", bit), func(t *testing.T) {
			var wide [64]byte
			wide[bit/8] |= 1 << (uint(bit) % 8)

			s, err := NewScalar().SetUniformBytes(wide[:])
			if err != nil {
				t.Fatalf("SetUniformBytes: %v", err)
			}
			want := new(big.Int).Mod(new(big.Int).Lsh(big.NewInt(1), uint(bit)), l)
			scalarContractAssert(t, fmt.Sprintf("2^%d mod l", bit), s, want, "")

			// The result must carry exactly the additive weight 2^bit mod l.
			got := scalarContractLEBig(s.Bytes())
			if got.Cmp(want) != 0 {
				t.Errorf("bit %d weight wrong: got %s, want %s", bit, scalarContractLEHex(got), scalarContractLEHex(want))
			}
		})
	}

	// Paired mutation of a fixed protocol-shaped vector: clearing versus
	// setting one high-region bit changes the reduced scalar by exactly
	// 2^bit mod l. This ties the full input weight to the scalar that later
	// enters the combined arithmetic.
	base := scalarContractMustDecodeHex(t, scalarContractMixWideHex)
	for _, bit := range []int{256, 336, 511} {
		t.Run(fmt.Sprintf("paired_mutation_bit_%d", bit), func(t *testing.T) {
			clear := append([]byte(nil), base...)
			set := append([]byte(nil), base...)
			clear[bit/8] &^= 1 << (uint(bit) % 8)
			set[bit/8] |= 1 << (uint(bit) % 8)

			s0, err := NewScalar().SetUniformBytes(clear)
			if err != nil {
				t.Fatal(err)
			}
			s1, err := NewScalar().SetUniformBytes(set)
			if err != nil {
				t.Fatal(err)
			}
			scalarContractAssert(t, "cleared", s0,
				new(big.Int).Mod(scalarContractLEBig(clear), l), "")
			scalarContractAssert(t, "set", s1,
				new(big.Int).Mod(scalarContractLEBig(set), l), "")

			delta := new(big.Int).Sub(scalarContractLEBig(s1.Bytes()), scalarContractLEBig(s0.Bytes()))
			delta.Mod(delta, l)
			wantDelta := new(big.Int).Mod(new(big.Int).Lsh(big.NewInt(1), uint(bit)), l)
			if delta.Cmp(wantDelta) != 0 {
				t.Errorf("high bit %d did not propagate with full weight: delta=%s want=%s",
					bit, scalarContractLEHex(delta), scalarContractLEHex(wantDelta))
			}
		})
	}
}

// TestScalarContractPipelineMulAddInvert runs the complete signature-shaped
// scalar pipeline from wide material through MultiplyAdd and Invert, checking
// every stage against both the offline golden vector and math/big modular
// arithmetic.
func TestScalarContractPipelineMulAddInvert(t *testing.T) {
	g := scalarContractPipelineGolden
	l := scalarContractL()

	reduceGolden := func(label, wideHex, wantHex string) *Scalar {
		t.Helper()
		s, err := NewScalar().SetUniformBytes(scalarContractMustDecodeHex(t, wideHex))
		if err != nil {
			t.Fatalf("%s: SetUniformBytes: %v", label, err)
		}
		if got := hex.EncodeToString(s.Bytes()); got != wantHex {
			t.Fatalf("%s: reduced scalar = %s, golden = %s", label, got, wantHex)
		}
		return s
	}

	a := reduceGolden("a", g.AWide, g.A)
	b := reduceGolden("b", g.BWide, g.B)
	c := reduceGolden("c", g.CWide, g.C)

	aBig := scalarContractLEBig(a.Bytes())
	bBig := scalarContractLEBig(b.Bytes())
	cBig := scalarContractLEBig(c.Bytes())

	// Independent evaluation of the same chain in math/big.
	uBig := new(big.Int).Mod(
		new(big.Int).Add(new(big.Int).Mul(aBig, bBig), cBig), l)
	invUBig := new(big.Int).ModInverse(uBig, l)
	if invUBig == nil {
		t.Fatal("independent inverse of u does not exist (u == 0 mod l)")
	}
	vBig := new(big.Int).Mod(
		new(big.Int).Add(new(big.Int).Mul(uBig, invUBig), aBig), l)
	invVBig := new(big.Int).ModInverse(vBig, l)
	if invVBig == nil {
		t.Fatal("independent inverse of v does not exist (v == 0 mod l)")
	}
	outBig := new(big.Int).Mod(
		new(big.Int).Add(new(big.Int).Mul(invVBig, uBig), aBig), l)

	u := NewScalar().MultiplyAdd(a, b, c)
	scalarContractAssert(t, "u = a*b + c", u, uBig, g.U)

	invU := NewScalar().Invert(u)
	scalarContractAssert(t, "invU = u^-1", invU, invUBig, g.InvU)

	v := NewScalar().MultiplyAdd(u, invU, a)
	scalarContractAssert(t, "v = u*invU + a", v, vBig, g.V)
	// The independent chain gives v == 1 + a mod l; the pinned golden must
	// agree with that group-order identity rather than with a library add.
	if g.V != scalarContractLEHex(new(big.Int).Add(aBig, big.NewInt(1))) {
		t.Fatalf("pinned V %s is not 1+a mod l (%s)", g.V,
			scalarContractLEHex(new(big.Int).Add(aBig, big.NewInt(1))))
	}

	invV := NewScalar().Invert(v)
	scalarContractAssert(t, "invV = v^-1", invV, invVBig, g.InvV)

	out := NewScalar().MultiplyAdd(invV, u, a)
	scalarContractAssert(t, "out = invV*u + a", out, outBig, g.Out)
}

// TestScalarContractReuseAndAliasing verifies that reusing legitimate Scalar
// objects (receiver reuse across stages, repeated imports into one object,
// copies via Set, and full argument/receiver aliasing) does not change the
// mathematical result; each reused execution is still checked against the
// independent oracle and the pinned stages.
func TestScalarContractReuseAndAliasing(t *testing.T) {
	l := scalarContractL()

	mixWide := scalarContractMustDecodeHex(t, scalarContractMixWideHex)
	rfcWide := scalarContractMustDecodeHex(t, scalarContractRFCNonceWideHex)

	// (a) One receiver drives the staged chain r1..r4, with the first operand
	// aliasing the receiver of MultiplyAdd/Add/Multiply and Invert called on
	// the receiver itself.
	r := NewScalar()
	a, err := r.SetUniformBytes(mixWide) // a == r
	if err != nil {
		t.Fatal(err)
	}
	aKeep := NewScalar().Set(a) // independent copy of the reduced mix scalar
	aBig := scalarContractLEBig(aKeep.Bytes())

	b := NewScalar()
	if _, err := b.SetUniformBytes(rfcWide); err != nil {
		t.Fatal(err)
	}
	bBig := scalarContractLEBig(b.Bytes())
	one, err := NewScalar().SetCanonicalBytes(scalarContractMustDecodeHex(t, scalarContractOne32Hex))
	if err != nil {
		t.Fatal(err)
	}

	uBig := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(aBig, bBig), big.NewInt(1)), l)
	r2Big := new(big.Int).Mod(new(big.Int).Add(uBig, aBig), l)
	r3Big := new(big.Int).Mod(new(big.Int).Mul(r2Big, bBig), l)
	r4Big := new(big.Int).ModInverse(r3Big, l)
	if r4Big == nil {
		t.Fatal("reuse chain r3 is zero; cannot invert")
	}

	// r = a*b + 1; receiver r aliases the x argument (currently holding a).
	r.MultiplyAdd(r, b, one)
	scalarContractAssert(t, "reuse r1 = a*b+1", r, uBig, scalarContractReuseStageHex[0])

	// r = r + aKeep; receiver aliases the first Add argument.
	r.Add(r, aKeep)
	scalarContractAssert(t, "reuse r2 = u+a", r, r2Big, scalarContractReuseStageHex[1])

	// r = r*b; receiver aliases the first Multiply argument.
	r.Multiply(r, b)
	scalarContractAssert(t, "reuse r3 = (u+a)*b", r, r3Big, scalarContractReuseStageHex[2])

	// r = r^-1 with receiver and argument the same object.
	r.Invert(r)
	scalarContractAssert(t, "reuse r4 = Invert(r3)", r, r4Big, scalarContractReuseStageHex[3])

	// (b) Reusing one object for successive wide imports yields each new
	// reduction correctly, and previously copied values are unaffected.
	rep := NewScalar()
	if _, err := rep.SetUniformBytes(mixWide); err != nil {
		t.Fatal(err)
	}
	first := NewScalar().Set(rep)
	if _, err := rep.SetUniformBytes(rfcWide); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(rep.Bytes()); got != scalarContractPipelineGolden.B {
		t.Errorf("reused import: second reduction = %s, want %s", got, scalarContractPipelineGolden.B)
	}
	if got := hex.EncodeToString(first.Bytes()); got != scalarContractPipelineGolden.A {
		t.Errorf("copied first reduction changed after receiver reuse: got %s, want %s",
			got, scalarContractPipelineGolden.A)
	}
	// Mutating the reused object must not touch the saved copy.
	rep.Add(rep, one)
	if first.Equal(aKeep) != 1 {
		t.Error("mutation of reused object affected an earlier Set copy")
	}

	// (c) All three MultiplyAdd arguments and the receiver alias one scalar:
	// q = q*q + q, followed by q = Invert(q).
	q := NewScalar().Set(aKeep)
	q.MultiplyAdd(q, q, q)
	qBig := new(big.Int).Mod(new(big.Int).Add(new(big.Int).Mul(aBig, aBig), aBig), l)
	scalarContractAssert(t, "aliased q = a*a+a", q, qBig, scalarContractAliasQHex)

	q.Invert(q)
	qInvBig := new(big.Int).ModInverse(qBig, l)
	if qInvBig == nil {
		t.Fatal("aliased q is zero; cannot invert")
	}
	scalarContractAssert(t, "aliased Invert(q)", q, qInvBig, scalarContractAliasQInvHex)

	// (d) Set copies the value and can retarget a destination repeatedly.
	dst := NewScalar()
	dst.Set(aKeep)
	if dst.Equal(aKeep) != 1 {
		t.Error("Set did not copy the source scalar")
	}
	dst.Set(b)
	if dst.Equal(aKeep) == 1 {
		t.Error("Set did not overwrite the destination with the new value")
	}
	if got := hex.EncodeToString(dst.Bytes()); got != scalarContractPipelineGolden.B {
		t.Errorf("Set(b) encoding = %s, want %s", got, scalarContractPipelineGolden.B)
	}
}

// TestScalarContractInvertSpecialConvention pins inversion against independent
// modular inverses (including the Fermat exponent l-2 evaluated by math/big)
// and preserves the library's documented special convention that inverting
// zero yields zero rather than an error.
func TestScalarContractInvertSpecialConvention(t *testing.T) {
	l := scalarContractL()
	expLMinus2 := new(big.Int).Sub(l, big.NewInt(2))

	for _, tc := range scalarContractInvertVectors {
		t.Run(tc.name, func(t *testing.T) {
			in, err := NewScalar().SetCanonicalBytes(scalarContractMustDecodeHex(t, tc.in))
			if err != nil {
				t.Fatalf("invalid canonical input %s: %v", tc.in, err)
			}

			got := NewScalar().Invert(in)
			if got == nil {
				t.Fatal("Invert returned nil")
			}
			gotHex := hex.EncodeToString(got.Bytes())
			if gotHex != tc.want {
				t.Errorf("Invert(%s) = %s\n           golden = %s", tc.in, gotHex, tc.want)
			}
			if !isReduced(got.Bytes()) {
				t.Errorf("inverse %s is not canonical", gotHex)
			}

			inBig := scalarContractLEBig(scalarContractMustDecodeHex(t, tc.in))
			if inBig.Sign() == 0 {
				// Preserve the special convention documented on Scalar.Invert:
				// "If t is zero, Invert returns zero."
				if gotHex != scalarContractZero32Hex {
					t.Errorf("Invert(0) = %s, want the preserved zero convention", gotHex)
				}
				return
			}

			wantInv := new(big.Int).ModInverse(inBig, l)
			if wantInv == nil {
				t.Fatalf("no modular inverse for %s", tc.in)
			}
			if oracleHex := scalarContractLEHex(wantInv); gotHex != oracleHex {
				t.Errorf("Invert(%s) = %s\n          math/big inverse = %s", tc.in, gotHex, oracleHex)
			}

			// Independent check of the group-order exponent contract used by
			// the library's exponentiation-based inversion: x^(l-2) == x^-1.
			fermat := new(big.Int).Exp(inBig, expLMinus2, l)
			if fermat.Cmp(wantInv) != 0 {
				t.Errorf("x^(l-2) and ModInverse disagree for %s", tc.in)
			}
			if oracleHex := scalarContractLEHex(fermat); gotHex != oracleHex {
				t.Errorf("Invert(%s) = %s\n          x^(l-2) = %s", tc.in, gotHex, oracleHex)
			}
		})
	}

	// The zero value is a valid zero element; Invert with receiver and
	// argument aliasing that zero must return the receiver encoding zero.
	var zero Scalar
	returned := zero.Invert(&zero)
	if returned != &zero {
		t.Error("Invert on zero receiver did not return the receiver")
	}
	if got := hex.EncodeToString(zero.Bytes()); got != scalarContractZero32Hex {
		t.Errorf("aliased Invert(0) = %s, want zero (special convention)", got)
	}
}

// TestScalarContractRFC8032Test1ScalarContract anchors the reduction and
// combined arithmetic to the public RFC 8032 Section 7.1 Test 1 signature.
// The wide hash material is reduced with the Edwards group order, the
// resulting scalars reproduce the published R and A points by scalar base
// multiplication, and the signing relation S = r + k*a mod l (evaluated by
// the library's MultiplyAdd and independently by math/big) reproduces the
// published S byte for byte.
func TestScalarContractRFC8032Test1ScalarContract(t *testing.T) {
	l := scalarContractL()

	seed := scalarContractMustDecodeHex(t, scalarContractRFCSeedHex)
	if len(seed) != 32 {
		t.Fatalf("RFC seed length = %d, want 32", len(seed))
	}
	seedHash := sha512.Sum512(seed)

	// a = clamp(SHA-512(seed)[0:32]) then reduce mod l, exactly as RFC 8032
	// Section 5.1.5 and Scalar.SetBytesWithClamping specify.
	a, err := NewScalar().SetBytesWithClamping(seedHash[:32])
	if err != nil {
		t.Fatalf("SetBytesWithClamping: %v", err)
	}
	aHex := hex.EncodeToString(a.Bytes())
	if aHex != scalarContractRFCClampedAHex {
		t.Errorf("clamped/reduced a = %s, pinned = %s", aHex, scalarContractRFCClampedAHex)
	}
	clamped := append([]byte(nil), seedHash[:32]...)
	clamped[0] &= 248
	clamped[31] &= 63
	clamped[31] |= 64
	aBig := new(big.Int).Mod(scalarContractLEBig(clamped), l)
	if scalarContractLEHex(aBig) != aHex {
		t.Errorf("clamped a: library=%s math/big=%s", aHex, scalarContractLEHex(aBig))
	}

	// r = reduce(SHA-512(SHA-512(seed)[32:])), the 64-byte nonce material for
	// the empty-message test vector.
	nonceHash := sha512.Sum512(seedHash[32:])
	r, err := NewScalar().SetUniformBytes(nonceHash[:])
	if err != nil {
		t.Fatalf("SetUniformBytes(nonce): %v", err)
	}
	rHex := hex.EncodeToString(r.Bytes())
	if rHex != scalarContractRFCReducedRHex {
		t.Errorf("nonce r = %s, pinned = %s", rHex, scalarContractRFCReducedRHex)
	}
	rBig := new(big.Int).Mod(scalarContractLEBig(nonceHash[:]), l)
	if scalarContractLEHex(rBig) != rHex {
		t.Errorf("nonce r: library=%s math/big=%s", rHex, scalarContractLEHex(rBig))
	}

	// The reduced scalars must be the exact RFC scalars: [r]B and [a]B are
	// the published R and public key A encodings.
	rPoint := new(Point).ScalarBaseMult(r)
	if got := hex.EncodeToString(rPoint.Bytes()); got != scalarContractRFCRHex {
		t.Errorf("[r]B = R = %s, published RFC R = %s", got, scalarContractRFCRHex)
	}
	aPoint := new(Point).ScalarBaseMult(a)
	aEnc := aPoint.Bytes()
	if got := hex.EncodeToString(aEnc); got != scalarContractRFCPublicKeyHex {
		t.Errorf("[a]B = A = %s, published RFC A = %s", got, scalarContractRFCPublicKeyHex)
	}
	rEnc := rPoint.Bytes()

	// k = reduce(SHA-512(R || A || M)) with M empty; the full 64-byte digest
	// is the wide input to the group-order reduction.
	challengeInput := make([]byte, 0, 64)
	challengeInput = append(challengeInput, rEnc...)
	challengeInput = append(challengeInput, aEnc...)
	challengeHash := sha512.Sum512(challengeInput)
	k, err := NewScalar().SetUniformBytes(challengeHash[:])
	if err != nil {
		t.Fatalf("SetUniformBytes(challenge): %v", err)
	}
	kBig := new(big.Int).Mod(scalarContractLEBig(challengeHash[:]), l)
	if kHex := hex.EncodeToString(k.Bytes()); kHex != scalarContractLEHex(kBig) {
		t.Errorf("challenge k: library=%s math/big=%s", kHex, scalarContractLEHex(kBig))
	}

	// S = r + k*a mod l via the library's combined multiply-add.
	s := NewScalar().MultiplyAdd(k, a, r)
	sHex := hex.EncodeToString(s.Bytes())
	if sHex != scalarContractRFCSHex {
		t.Errorf("S = %s\npublished RFC S = %s", sHex, scalarContractRFCSHex)
	}
	sBig := new(big.Int).Mod(
		new(big.Int).Add(rBig, new(big.Int).Mul(kBig, aBig)), l)
	if oracleHex := scalarContractLEHex(sBig); sHex != oracleHex {
		t.Errorf("S: library=%s math/big=%s", sHex, oracleHex)
	}

	// The assembled signature must equal the complete published RFC vector.
	signature := append(append([]byte(nil), rEnc...), s.Bytes()...)
	if got := hex.EncodeToString(signature); got != scalarContractRFCSignatureHex {
		t.Errorf("assembled signature = %s\nRFC published    = %s", got, scalarContractRFCSignatureHex)
	}
}
