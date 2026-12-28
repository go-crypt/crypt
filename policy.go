// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"fmt"
	"maps"
	"slices"

	"github.com/go-crypt/crypt/algorithm"
)

// Policy describes which digests are acceptable. It's intended for digests from an untrusted source, for example when
// importing them from another system, where the source would otherwise control the resources used to match a password.
//
// The first PolicyRule which applies to the algorithm and variant of a digest decides if it's acceptable. A digest which
// no rule applies to is not acceptable, so an empty Policy rejects everything.
type Policy []PolicyRule

// PolicyRule describes the acceptable properties of the digests for a single algorithm. The values are compared to the
// algorithm.Description of the digest.
type PolicyRule struct {
	// Algorithm is the name of the algorithm this rule applies to i.e. the AlgName constant of the algorithm package.
	Algorithm string

	// Variants are the names of the variants this rule applies to. The rule applies to every variant if it's empty.
	Variants []string

	// Parameters are the acceptable values of the cost parameters. These must be exactly the parameters the digest has. A
	// digest with a parameter that's absent here is rejected rather than being left without a limit, as is a digest
	// without a parameter that's present here.
	Parameters map[algorithm.Parameter]PolicyRange

	// SaltLength is the acceptable length of the salt.
	SaltLength PolicyRange

	// KeyLength is the acceptable length of the key.
	KeyLength PolicyRange
}

// PolicyRange is an inclusive range. The zero value only contains 0, use [math.MaxUint64] as the Max for a range which
// intentionally has no upper limit.
type PolicyRange struct {
	Min, Max uint64
}

// Check returns an error which wraps ErrDigestPolicy if the digest is not acceptable. It does not perform any key
// derivation.
func (p Policy) Check(digest algorithm.Digest) (err error) {
	if digest = algorithm.UnwrapDigest(digest); digest == nil {
		return ErrDigestNil
	}

	description := digest.Describe()

	for _, rule := range p {
		if rule.applies(description) {
			return rule.check(description)
		}
	}

	return fmt.Errorf("%w: algorithm '%s' with variant '%s' is not allowed", ErrDigestPolicy, description.Algorithm, description.Variant)
}

func (r PolicyRule) applies(description algorithm.Description) bool {
	return r.Algorithm == description.Algorithm && (len(r.Variants) == 0 || slices.Contains(r.Variants, description.Variant))
}

func (r PolicyRule) check(description algorithm.Description) (err error) {
	for _, parameter := range slices.Sorted(maps.Keys(description.Parameters)) {
		limit, ok := r.Parameters[parameter]
		if !ok {
			return fmt.Errorf("%w: %s parameter '%s' has no limit in the policy", ErrDigestPolicy, r.Algorithm, parameter)
		}

		if err = limit.check(r.Algorithm, string(parameter), description.Parameters[parameter]); err != nil {
			return err
		}
	}

	for _, parameter := range slices.Sorted(maps.Keys(r.Parameters)) {
		if _, ok := description.Parameters[parameter]; !ok {
			return fmt.Errorf("%w: %s parameter '%s' is required by the policy but the digest does not have it", ErrDigestPolicy, r.Algorithm, parameter)
		}
	}

	if err = r.SaltLength.check(r.Algorithm, "salt length", uint64(description.SaltLength)); err != nil { //nolint:gosec // G115: a length is never negative.
		return err
	}

	return r.KeyLength.check(r.Algorithm, "key length", uint64(description.KeyLength)) //nolint:gosec // G115: a length is never negative.
}

func (r PolicyRange) check(name, property string, value uint64) (err error) {
	if value < r.Min || value > r.Max {
		return fmt.Errorf("%w: %s %s must be between %d and %d but is '%d'", ErrDigestPolicy, name, property, r.Min, r.Max, value)
	}

	return nil
}
