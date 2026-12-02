// Copyright (c) 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package edwards25519

import (
	"errors"
	"fmt"

	"filippo.io/edwards25519/field"
)

// This file implements grouped, all-or-nothing batch evaluation of Edwards
// linear combinations on top of the existing single-expression primitives.

// Sentinel errors returned by BatchMultiScalarMult. They are always wrapped
// with the position of the offending element, so callers can use errors.Is to
// recognize a rejection categorically and errors.As / the wrapped message to
// locate the invalid input.
var (
	// ErrEmptyBatch is returned if no groups (and therefore no output
	// receivers) are submitted.
	ErrEmptyBatch = errors.New("edwards25519: empty batch")

	// ErrOutputCount is returned if the number of output receivers does not
	// match the number of groups.
	ErrOutputCount = errors.New("edwards25519: outputs count does not match groups count")

	// ErrNilGroup is returned if one of the group slices is nil. (An empty,
	// non-nil group is valid and evaluates to the identity point.)
	ErrNilGroup = errors.New("edwards25519: nil group")

	// ErrNilOutput is returned if one of the output Point receivers is nil.
	ErrNilOutput = errors.New("edwards25519: nil output point")

	// ErrNilTerm is returned if a group contains a nil term, or a term whose
	// Scalar or Point pointer is nil.
	ErrNilTerm = errors.New("edwards25519: nil term in group")

	// ErrUninitializedPoint is returned if a term references a Point that was
	// never set to a valid curve point. The zero value of Point is not a valid
	// point and is only usable as a receiver.
	ErrUninitializedPoint = errors.New("edwards25519: uninitialized Point in group")
)

// A Term is a single scalar/point pair (s, P) within a linear combination.
type Term struct {
	Scalar *Scalar
	Point  *Point
}

// LinearCombination is a group of Terms evaluated as the Edwards linear
// combination
//
//	sum(Terms[i].Scalar * Terms[i].Point)
//
// An empty, non-nil LinearCombination is valid and evaluates to the identity
// point, matching the empty-sum convention of MultiScalarMult.
//
// Terms are allowed to share Scalar and Point values with each other and with
// the batch's output receivers, matching the aliasing semantics of the rest of
// the package, where every argument and receiver is allowed to alias.
type LinearCombination []Term

// isInitialized reports whether p holds a valid (initialized) curve point. It
// mirrors the zero-value check performed by checkInitialized, but instead of
// panicking it lets the caller turn an uninitialized input into a
// distinguishable rejection.
func isInitialized(p *Point) bool {
	return !(p.x == (field.Element{}) && p.y == (field.Element{}))
}

// validateBatch checks every input of a batch without touching any output
// receiver. It returns nil only if the whole batch is well-formed, in which
// case BatchMultiScalarMult can proceed without any further validation.
func validateBatch(groups []LinearCombination, outputs []*Point) error {
	if len(groups) == 0 {
		return ErrEmptyBatch
	}
	if len(outputs) != len(groups) {
		return fmt.Errorf("%w: got %d outputs for %d groups",
			ErrOutputCount, len(outputs), len(groups))
	}
	for i, group := range groups {
		if group == nil {
			return fmt.Errorf("%w at group %d", ErrNilGroup, i)
		}
		if outputs[i] == nil {
			return fmt.Errorf("%w at group %d", ErrNilOutput, i)
		}
		for j, term := range group {
			if term.Scalar == nil || term.Point == nil {
				return fmt.Errorf("%w %d, term %d", ErrNilTerm, i, j)
			}
			if !isInitialized(term.Point) {
				return fmt.Errorf("%w at group %d, term %d",
					ErrUninitializedPoint, i, j)
			}
		}
	}
	return nil
}

// BatchMultiScalarMult evaluates a batch of independent Edwards linear
// combinations in a single, all-or-nothing call.
//
// Each group g is evaluated independently as
//
//	outputs[g] = sum(groups[g][i].Scalar * groups[g][i].Point)
//
// and group boundaries are preserved exactly: no term ever contributes to a
// different group's result. outputs must contain one receiver per group, in the
// same order. An empty, non-nil group evaluates to the identity point.
//
// Every input is validated before any group is computed. If any group or output
// is invalid, BatchMultiScalarMult returns a wrapped sentinel error (see the
// Err* variables) and none of the output receivers are modified, so points that
// were already written before the call keep their previous value. On success it
// returns the outputs slice, now holding one result per group.
//
// As with the rest of the package, terms, groups, and output receivers are all
// allowed to alias: a term's Point or Scalar may be shared across terms and
// groups, and an output receiver may alias a Point used as an input. The
// per-group evaluation is delegated to MultiScalarMult, which retains its own
// calling convention and constant-time execution characteristics; the extra
// work performed here is input validation whose cost depends only on the
// number of groups and terms.
func BatchMultiScalarMult(groups []LinearCombination, outputs []*Point) ([]*Point, error) {
	if err := validateBatch(groups, outputs); err != nil {
		// Validation happens before any receiver is touched, so a rejected
		// batch leaves every pre-existing output point untouched.
		return nil, err
	}

	// All validation is done; from here on the inputs satisfy every
	// precondition of MultiScalarMult, which is invoked once per group so that
	// each result corresponds to exactly its own group's expression.
	scalars := make([]*Scalar, 0, 2)
	points := make([]*Point, 0, 2)
	for i, group := range groups {
		scalars = scalars[:0]
		points = points[:0]
		for _, term := range group {
			scalars = append(scalars, term.Scalar)
			points = append(points, term.Point)
		}
		// An empty group reaches MultiScalarMult with empty slices, which is
		// defined to yield the identity point (the empty sum).
		outputs[i].MultiScalarMult(scalars, points)
	}

	return outputs, nil
}
