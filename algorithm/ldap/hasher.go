// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"fmt"
	"slices"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/random"
)

// New returns a *ldap.Hasher with the additional opts applied if any.
func New(opts ...Opt) (hasher *Hasher, err error) {
	hasher = &Hasher{}

	if err = hasher.WithOptions(opts...); err != nil {
		return nil, err
	}

	if err = hasher.Validate(); err != nil {
		return nil, err
	}

	return hasher, nil
}

// Hasher is a crypt.Hash for the RFC2307 userPassword schemes which can be initialized via ldap.New using a functional
// options pattern. It should only be used when a system doesn't support a password hashing algorithm.
type Hasher struct {
	variant Variant

	bytesSalt int
}

// WithOptions applies the provided functional options provided as a ldap.Opt to the ldap.Hasher.
func (h *Hasher) WithOptions(opts ...Opt) (err error) {
	return algorithm.ApplyOptions(h, opts...)
}

// Hash performs the hashing operation and returns either a algorithm.Digest or an error.
func (h *Hasher) Hash(password string) (digest algorithm.Digest, err error) {
	h.defaults()

	var salt []byte

	if h.variant.Salted() {
		if salt, err = random.Bytes(h.bytesSalt); err != nil {
			return nil, fmt.Errorf(algorithm.ErrFmtHasherHash, AlgName, fmt.Errorf("%w: %v", algorithm.ErrSaltReadRandomBytes, err))
		}
	}

	return h.HashWithSalt(password, salt)
}

// HashWithSalt overloads the Hash method allowing the user to provide a salt. It's recommended instead to configure the
// salt size and let this be a random value generated using crypto/rand. The salt must be empty for the variants without a
// salt.
func (h *Hasher) HashWithSalt(password string, salt []byte) (digest algorithm.Digest, err error) {
	h.defaults()

	minimum, maximum := 0, 0

	if h.variant.Salted() {
		minimum, maximum = SaltLengthMin, SaltLengthMax
	}

	if s := len(salt); s < minimum || s > maximum {
		return nil, fmt.Errorf(algorithm.ErrFmtHasherHash, AlgName, fmt.Errorf("%w: salt bytes must have a length of between %d and %d but has a length of %d", algorithm.ErrSaltInvalid, minimum, maximum, s))
	}

	return &Digest{variant: h.variant, salt: slices.Clone(salt), key: key(h.variant, []byte(password), salt)}, nil
}

// MustHash overloads the Hash method and panics if the error is not nil. It's recommended if you use this option to
// utilize the Validate method first or handle the panic appropriately.
func (h *Hasher) MustHash(password string) (digest algorithm.Digest) {
	var err error

	if digest, err = h.Hash(password); err != nil {
		panic(err)
	}

	return digest
}

// Validate checks the settings/parameters for this ldap.Hasher and returns an error.
func (h *Hasher) Validate() (err error) {
	h.defaults()

	return nil
}

// NeedsRehash returns false only if the provided algorithm.Digest is a ldap.Digest with the same variant and salt length
// this ldap.Hasher would produce. It implements algorithm.RehashChecker.
func (h *Hasher) NeedsRehash(digest algorithm.Digest) (needed bool) {
	d, ok := algorithm.UnwrapDigestAs[Digest](digest)
	if !ok {
		return true
	}

	h.defaults()

	return d.variant != h.variant || h.variant.Salted() && len(d.salt) != h.bytesSalt
}

func (h *Hasher) defaults() {
	if h.variant == VariantNone {
		h.variant = variantDefault
	}

	if h.bytesSalt == 0 {
		h.bytesSalt = algorithm.SaltLengthDefault
	}
}

var (
	_ algorithm.RehashChecker = (*Hasher)(nil)
)
