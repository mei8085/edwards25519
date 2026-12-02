// Copyright (c) 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"errors"
	"testing"
	"testing/quick"
)

// TestBatchMultiScalarMultCorrectness checks that each group evaluates to its
// own linear combination, independently of the other groups, and that group
// boundaries are preserved.
func TestBatchMultiScalarMultCorrectness(t *testing.T) {
	f := func(x, y, z, w Scalar) bool {
		// Three independent groups with different shapes, sharing the
		// basepoint and some scalars on purpose.
		groups := []LinearCombination{
			{{&x, B}, {&y, B}},          // x*B + y*B
			{{&z, B}, {&w, B}, {&x, B}}, // z*B + w*B + x*B
			{{&w, B}},                   // w*B
		}
		out := make([]*Point, len(groups))
		for i := range out {
			out[i] = new(Point)
		}

		got, err := BatchMultiScalarMult(groups, out)
		if err != nil {
			t.Error(err)
			return false
		}
		if len(got) != len(groups) {
			t.Errorf("returned %d outputs for %d groups", len(got), len(groups))
			return false
		}

		var check Point
		// Group 0: (x + y) * B
		var s Scalar
		check.ScalarBaseMult(s.Add(&x, &y))
		if got[0].Equal(&check) != 1 {
			t.Error("group 0 result mismatch")
			return false
		}
		// Group 1: (z + w + x) * B
		s.Add(&z, &w).Add(&s, &x)
		check.ScalarBaseMult(&s)
		if got[1].Equal(&check) != 1 {
			t.Error("group 1 result mismatch")
			return false
		}
		// Group 2: w * B
		check.ScalarBaseMult(&w)
		if got[2].Equal(&check) != 1 {
			t.Error("group 2 result mismatch")
			return false
		}

		for _, p := range got {
			checkOnCurve(t, p)
		}
		return true
	}
	if err := quick.Check(f, quickCheckConfig(32)); err != nil {
		t.Error(err)
	}
}

// TestBatchMultiScalarMultMatchesPrimitive cross-checks the batch API against
// direct MultiScalarMult calls, including empty groups.
func TestBatchMultiScalarMultMatchesPrimitive(t *testing.T) {
	f := func(x, y Scalar) bool {
		groups := []LinearCombination{
			{{&x, B}, {&y, B}},
			{}, // empty group: the empty sum
		}
		out := []*Point{new(Point), new(Point)}

		if _, err := BatchMultiScalarMult(groups, out); err != nil {
			t.Error(err)
			return false
		}

		var want Point
		want.MultiScalarMult([]*Scalar{&x, &y}, []*Point{B, B})
		if out[0].Equal(&want) != 1 {
			t.Error("non-empty group does not match MultiScalarMult")
			return false
		}
		// The empty sum is the identity point.
		if out[1].Equal(NewIdentityPoint()) != 1 {
			t.Error("empty group did not evaluate to the identity point")
			return false
		}
		checkOnCurve(t, out...)
		return true
	}
	if err := quick.Check(f, quickCheckConfig(32)); err != nil {
		t.Error(err)
	}
}

// TestBatchMultiScalarMultEmptyGroupIdentity fixes the empty-sum contract with
// a deterministic, all-zero scalar case as well.
func TestBatchMultiScalarMultEmptyGroupIdentity(t *testing.T) {
	var zero Scalar
	groups := []LinearCombination{
		{},
		{{&zero, B}}, // a zero term must equal the empty sum
	}
	out := []*Point{new(Point), new(Point)}
	if _, err := BatchMultiScalarMult(groups, out); err != nil {
		t.Fatal(err)
	}
	for i, p := range out {
		if p.Equal(NewIdentityPoint()) != 1 {
			t.Errorf("group %d is not the identity point", i)
		}
		checkOnCurve(t, p)
	}
}

// TestBatchMultiScalarMultRejection checks that every invalid input is
// rejected with a recognizable sentinel error, and that the rejection is
// atomic: no output receiver is modified.
func TestBatchMultiScalarMultRejection(t *testing.T) {
	// Pre-existing receiver values that must survive any rejection.
	sentinel := new(Point).ScalarBaseMult(dalekScalar)

	mkOutputs := func(n int) []*Point {
		out := make([]*Point, n)
		for i := range out {
			out[i] = new(Point).Set(sentinel)
		}
		return out
	}

	tests := []struct {
		name    string
		groups  []LinearCombination
		outputs func() []*Point
		// safeOutputs reports the receivers whose pre-call value can be
		// compared afterwards (i.e. initialized, non-nil points).
		safeOutputs func(out []*Point) []*Point
		want        error
	}{
		{
			name:        "empty batch",
			groups:      nil,
			outputs:     func() []*Point { return nil },
			safeOutputs: func([]*Point) []*Point { return nil },
			want:        ErrEmptyBatch,
		},
		{
			name:        "too few outputs",
			groups:      []LinearCombination{{{dalekScalar, B}}},
			outputs:     func() []*Point { return []*Point{} },
			safeOutputs: func([]*Point) []*Point { return nil },
			want:        ErrOutputCount,
		},
		{
			name:        "too many outputs",
			groups:      []LinearCombination{{{dalekScalar, B}}},
			outputs:     func() []*Point { return mkOutputs(2) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrOutputCount,
		},
		{
			name:        "nil group",
			groups:      []LinearCombination{nil},
			outputs:     func() []*Point { return mkOutputs(1) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrNilGroup,
		},
		{
			name:        "nil output receiver",
			groups:      []LinearCombination{{{dalekScalar, B}}},
			outputs:     func() []*Point { return []*Point{nil} },
			safeOutputs: func([]*Point) []*Point { return nil },
			want:        ErrNilOutput,
		},
		{
			name:        "nil scalar in term",
			groups:      []LinearCombination{{{nil, B}}},
			outputs:     func() []*Point { return mkOutputs(1) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrNilTerm,
		},
		{
			name:        "nil point in term",
			groups:      []LinearCombination{{{dalekScalar, nil}}},
			outputs:     func() []*Point { return mkOutputs(1) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrNilTerm,
		},
		{
			name: "uninitialized point in later group",
			// The first group is valid; the batch must still be rejected as a
			// whole and the first receiver must not be written.
			groups: []LinearCombination{
				{{dalekScalar, B}},
				{{dalekScalar, new(Point)}},
			},
			outputs:     func() []*Point { return mkOutputs(2) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrUninitializedPoint,
		},
		{
			name: "uninitialized point among valid terms",
			groups: []LinearCombination{
				{{dalekScalar, B}, {dalekScalar, new(Point)}},
			},
			outputs:     func() []*Point { return mkOutputs(1) },
			safeOutputs: func(out []*Point) []*Point { return out },
			want:        ErrUninitializedPoint,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := tt.outputs()
			got, err := BatchMultiScalarMult(tt.groups, out)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("error %v does not wrap %v", err, tt.want)
			}
			if got != nil {
				t.Errorf("expected nil results on rejection, got %v", got)
			}
			// Every receiver that held a valid point before the call must
			// still hold that exact point after the rejection.
			for _, p := range tt.safeOutputs(out) {
				if p.Equal(sentinel) != 1 {
					t.Error("an output receiver was modified by a rejected batch")
				}
			}
		})
	}
}

// TestBatchMultiScalarMultRejectedWithoutPanic ensures uninitialized points,
// which would panic the underlying primitive, are intercepted as errors.
func TestBatchMultiScalarMultRejectedWithoutPanic(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("BatchMultiScalarMult panicked instead of returning an error: %v", r)
		}
	}()
	groups := []LinearCombination{{{dalekScalar, new(Point)}}}
	if _, err := BatchMultiScalarMult(groups, []*Point{new(Point)}); !errors.Is(err, ErrUninitializedPoint) {
		t.Fatalf("expected ErrUninitializedPoint, got %v", err)
	}
}

// TestBatchMultiScalarMultAliasing covers the shared-object semantics: input
// points/scalars may be shared freely, and an output receiver may alias an
// input point, just like the rest of the package.
func TestBatchMultiScalarMultAliasing(t *testing.T) {
	// Output aliases the single input point.
	p := NewGeneratorPoint()
	groups := []LinearCombination{{{dalekScalar, p}}}
	out := []*Point{p}
	if _, err := BatchMultiScalarMult(groups, out); err != nil {
		t.Fatal(err)
	}
	var want Point
	want.ScalarBaseMult(dalekScalar)
	if p.Equal(&want) != 1 {
		t.Error("aliased receiver produced the wrong result")
	}
	checkOnCurve(t, p)

	// The same point and scalar objects are shared across groups and terms.
	q := NewGeneratorPoint()
	groups = []LinearCombination{
		{{dalekScalar, q}, {dalekScalar, q}},
		{{dalekScalar, q}},
	}
	r1, r2 := new(Point), new(Point)
	if _, err := BatchMultiScalarMult(groups, []*Point{r1, r2}); err != nil {
		t.Fatal(err)
	}
	var doubled Point
	var two Scalar
	two.Add(dalekScalar, dalekScalar)
	doubled.ScalarBaseMult(&two)
	if r1.Equal(&doubled) != 1 {
		t.Error("shared-object group 0 mismatch")
	}
	if r2.Equal(&want) != 1 {
		t.Error("shared-object group 1 mismatch")
	}
	checkOnCurve(t, r1, r2, q)
}

// TestBatchMultiScalarMultZeroReceivers verifies zero-value (uninitialized)
// output receivers are valid, as they are for the single-expression APIs.
func TestBatchMultiScalarMultZeroReceivers(t *testing.T) {
	var p0, p1 Point
	groups := []LinearCombination{
		{{dalekScalar, B}},
		{},
	}
	if _, err := BatchMultiScalarMult(groups, []*Point{&p0, &p1}); err != nil {
		t.Fatal(err)
	}
	var want Point
	want.ScalarBaseMult(dalekScalar)
	if p0.Equal(&want) != 1 {
		t.Error("zero receiver did not receive the computed point")
	}
	if p1.Equal(NewIdentityPoint()) != 1 {
		t.Error("zero receiver for an empty group is not identity")
	}
	checkOnCurve(t, &p0, &p1)
}

func BenchmarkBatchMultiScalarMult(b *testing.B) {
	groups := []LinearCombination{
		{{dalekScalar, B}, {dalekScalar, B}},
		{{dalekScalar, B}},
		{},
	}
	out := make([]*Point, len(groups))
	for i := range out {
		out[i] = new(Point)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := BatchMultiScalarMult(groups, out); err != nil {
			b.Fatal(err)
		}
	}
}
