// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"fmt"
	"math"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/random"
	"github.com/go-crypt/crypt/internal/validate"
)

// scrypt RFC7914: https://www.rfc-editor.org/rfc/rfc7914.html.

// New returns a new scrypt.Hasher with the provided functional options applied.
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

// NewScrypt returns a new scrypt.Hasher which uses scrypt.VariantScrypt.
func NewScrypt(opts ...Opt) (hasher *Hasher, err error) {
	return New(append([]Opt{WithVariant(VariantScrypt)}, opts...)...)
}

// NewYescrypt returns a new scrypt.Hasher which uses scrypt.VariantYescrypt.
func NewYescrypt(opts ...Opt) (hasher *Hasher, err error) {
	return New(append([]Opt{WithVariant(VariantYescrypt)}, opts...)...)
}

// NewGostYescrypt returns a new scrypt.Hasher which uses scrypt.VariantGostYescrypt.
func NewGostYescrypt(opts ...Opt) (hasher *Hasher, err error) {
	return New(append([]Opt{WithVariant(VariantGostYescrypt)}, opts...)...)
}

// Hasher is a crypt.Hash for scrypt which can be initialized via New using a functional options pattern.
type Hasher struct {
	variant Variant

	ln, r, k, p, bytesSalt int

	d bool
}

// WithOptions defines the options for this scrypt.Hasher.
func (h *Hasher) WithOptions(opts ...Opt) (err error) {
	return algorithm.ApplyOptions(h, opts...)
}

// Hash performs the hashing operation and returns either a Digest or an error.
func (h *Hasher) Hash(password string) (digest algorithm.Digest, err error) {
	h.defaults()

	if digest, err = h.hash(password); err != nil {
		return nil, fmt.Errorf(algorithm.ErrFmtHasherHash, AlgName, err)
	}

	return digest, nil
}

func (h *Hasher) hash(password string) (digest algorithm.Digest, err error) {
	h.defaults()

	var salt []byte

	if salt, err = random.Bytes(h.bytesSalt); err != nil {
		return nil, fmt.Errorf("%w: %v", algorithm.ErrSaltReadRandomBytes, err)
	}

	return h.hashWithSalt(password, salt)
}

// HashWithSalt overloads the Hash method allowing the user to provide a salt. It's recommended instead to configure the
// salt size and let this be a random value generated using crypto/rand.
func (h *Hasher) HashWithSalt(password string, salt []byte) (digest algorithm.Digest, err error) {
	h.defaults()

	if digest, err = h.hashWithSalt(password, salt); err != nil {
		return nil, fmt.Errorf(algorithm.ErrFmtHasherHash, AlgName, err)
	}

	return digest, nil
}

func (h *Hasher) hashWithSalt(password string, salt []byte) (digest algorithm.Digest, err error) {
	if s, maximum := len(salt), h.variant.saltLengthMax(); s > maximum || s < SaltLengthMin {
		return nil, fmt.Errorf("%w: salt bytes must have a length of between %d and %d but has a length of %d", algorithm.ErrSaltInvalid, SaltLengthMin, maximum, s)
	}

	d := &Digest{
		variant: h.variant,
		ln:      h.ln,
		r:       h.r,
		p:       h.p,
		salt:    salt,
	}

	d.defaults()

	if d.key, err = d.variant.KeyFunc()([]byte(password), d.salt, d.n(), d.r, d.p, h.k); err != nil {
		return nil, fmt.Errorf("%w: %v", algorithm.ErrKeyDerivation, err)
	}

	return d, nil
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

// Validate checks the settings/parameters for this Hash and returns an error.
func (h *Hasher) Validate() (err error) {
	h.defaults()

	if err = h.validate(); err != nil {
		return fmt.Errorf(algorithm.ErrFmtHasherValidation, AlgName, err)
	}

	return nil
}

// NeedsRehash returns false only if the provided algorithm.Digest is a scrypt.Digest with the same variant, ln, r, p,
// key length, and salt length this scrypt.Hasher would produce. It implements algorithm.RehashChecker.
func (h *Hasher) NeedsRehash(digest algorithm.Digest) (needed bool) {
	d, ok := algorithm.UnwrapDigestAs[Digest](digest)
	if !ok {
		return true
	}

	h.defaults()

	c := &Digest{
		variant: h.variant,
		ln:      h.ln,
		r:       h.r,
		p:       h.p,
	}

	c.defaults()

	if d.variant != c.variant || d.ln != c.ln || d.r != c.r || d.p != c.p {
		return true
	}

	return len(d.key) != h.k || len(d.salt) != h.bytesSalt
}

func (h *Hasher) validate() (err error) {
	// The unset parameters are checked using the defaults the digest is created with.
	d := &Digest{variant: h.variant, ln: h.ln, r: h.r, p: h.p}

	d.defaults()

	// The yescrypt variant does not support parallelism and does not encode it, so any other value would fail during
	// hashing.
	if h.variant == VariantYescrypt && h.p > ParallelismMin {
		return fmt.Errorf("%w: parameter 'p' must be 1 for the yescrypt variant but is set to '%d'", algorithm.ErrParameterInvalid, h.p)
	}

	if h.variant == VariantYescrypt {
		if err = validateYescrypt(algorithm.ErrParameterInvalid, d.ln, d.r); err != nil {
			return err
		}
	}

	if h.variant == VariantGostYescrypt {
		if err = validateGostYescrypt(algorithm.ErrParameterInvalid, d.ln, d.r, d.p, h.k); err != nil {
			return err
		}

		if err = validate.Range(algorithm.ErrParameterInvalid, "salt length", h.bytesSalt, SaltLengthMin, h.variant.saltLengthMax()); err != nil {
			return err
		}
	}

	rp := uint64(d.r) * uint64(d.p) //nolint:gosec // G115: validated to be positive.

	if rp >= 1<<30 {
		return fmt.Errorf("%w: parameters 'r' and 'p' must be less than %d when multiplied but they are '%d'", algorithm.ErrParameterInvalid, 1<<30, rp)
	}

	mp := KeyLengthMax / (128 * d.r)

	if err = validate.Range(algorithm.ErrParameterInvalid, "p", d.p, ParallelismMin, mp); err != nil {
		return err
	}

	nr := math.MaxInt / 128 / d.r

	if n := uint64(1) << d.ln; n > uint64(nr) { //nolint:gosec // G115: validated to be positive.
		return fmt.Errorf("%w: parameter 'ln' when raised to the power of 2 must be less than or equal to %d (%d / r) but it is set to '%d' which is equal to '%d'", algorithm.ErrParameterInvalid, nr, math.MaxInt/128, d.ln, n)
	}

	pr := math.MaxInt / 128 / d.p

	if pr < BlockSizeMax && d.r > pr {
		return fmt.Errorf("%w: parameter 'r' when parameter 'p' is %d must be less than %d (%d / p) but it is set to '%d'", algorithm.ErrParameterInvalid, d.p, pr, math.MaxInt/128, d.r)
	}

	return nil
}

func (h *Hasher) defaults() {
	if h.d {
		return
	}

	h.d = true

	if h.variant == VariantNone {
		h.variant = variantDefault
	}

	if h.k == 0 {
		h.k = algorithm.KeyLengthDefault
	}

	if h.bytesSalt == 0 {
		h.bytesSalt = algorithm.SaltLengthDefault
	}
}

var (
	_ algorithm.RehashChecker = (*Hasher)(nil)
)
