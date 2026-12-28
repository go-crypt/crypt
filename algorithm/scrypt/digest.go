// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"crypto/subtle"
	"fmt"
	"math"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
	"github.com/go-crypt/crypt/internal/validate"
)

type source = origin.Origin

// Digest is a scrypt.Digest which handles scrypt hashes.
type Digest struct {
	source

	variant Variant

	ln, r, p int

	salt, key []byte
}

// Match returns true if the string password matches the current scrypt.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current scrypt.Digest.
func (d *Digest) MatchBytes(passwordBytes []byte) (match bool) {
	match, _ = d.MatchBytesAdvanced(passwordBytes)

	return match
}

// MatchAdvanced is the same as Match except if there is an error it returns that as well.
func (d *Digest) MatchAdvanced(password string) (match bool, err error) {
	if match, err = d.MatchBytesAdvanced([]byte(password)); err != nil {
		return match, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, err)
	}

	return match, nil
}

// MatchBytesAdvanced is the same as MatchBytes except if there is an error it returns that as well.
func (d *Digest) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid)
	}

	var key []byte

	if key, err = d.variant.KeyFunc()(passwordBytes, d.salt, d.n(), d.r, d.p, len(d.key)); err != nil {
		return false, err
	}

	return subtle.ConstantTimeCompare(d.key, key) == 1, nil
}

// Encode returns the exact encoded digest this scrypt.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this scrypt.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	native := algorithm.FormatMCF

	if d.variant == VariantScrypt {
		native = algorithm.FormatPHC
	}

	return origin.EncodeAs(d, d.source, format, native, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	return d.variant.Encode(d.ln, d.r, d.p, d.salt, d.key)
}

// WithOrigin returns a copy of this Digest with the encoded digest it was decoded from. It's only for internal use.
func (d *Digest) WithOrigin(encoded origin.Encoded) algorithm.Digest {
	c := *d

	c.SetOrigin(encoded)

	return &c
}

// String returns the same value as Encode.
func (d *Digest) String() string {
	return d.Encode()
}

// Key returns the key which is the final result of this digest.
func (d *Digest) Key() (key []byte) {
	return d.key
}

// Salt returns the salt used to generate this digest.
func (d *Digest) Salt() (salt []byte) {
	return d.salt
}

func (d *Digest) n() (n int) {
	return 1 << d.ln
}

func (d *Digest) validate() (err error) {
	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oLN, d.ln, IterationsMin, IterationsMax); err != nil {
		return err
	}

	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oR, d.r, BlockSizeMin, BlockSizeMax); err != nil {
		return err
	}

	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oP, d.p, ParallelismMin, ParallelismMax); err != nil {
		return err
	}

	rp := uint64(d.r) * uint64(d.p) //nolint:gosec // G115: validated to be positive.

	if rp >= 1<<30 {
		return fmt.Errorf("%w: parameters 'r' and 'p' must be less than %d when multiplied but they are '%d'", algorithm.ErrEncodedHashInvalidOptionValue, 1<<30, rp)
	}

	mp := KeyLengthMax / (128 * d.r)

	if d.p > mp {
		return fmt.Errorf(algorithm.ErrFmtInvalidIntParameter, algorithm.ErrEncodedHashInvalidOptionValue, oP, ParallelismMin, "", mp, d.p)
	}

	nr := math.MaxInt / 128 / d.r

	// This must not use the n method, as the value overflows an int on 32-bit platforms before it can be compared.
	if n := uint64(1) << d.ln; n > uint64(nr) { //nolint:gosec // G115: validated to be positive.
		return fmt.Errorf("%w: parameter '%s' when raised to the power of 2 must be less than or equal to %d (%d / r) but it is set to '%d' which is equal to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, oLN, nr, math.MaxInt/128, d.ln, n)
	}

	pr := math.MaxInt / 128 / d.p

	if pr < BlockSizeMax && d.r > pr {
		return fmt.Errorf("%w: parameter '%s' when parameter '%s' is %d must be less than %d (%d / p) but it is set to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, oR, oP, d.p, pr, math.MaxInt/128, d.r)
	}

	if d.variant == VariantYescrypt || d.variant == VariantGostYescrypt {
		return validateYescrypt(algorithm.ErrEncodedHashInvalidOptionValue, d.ln, d.r)
	}

	return nil
}

// Describe returns the algorithm.Description of this scrypt.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{
			algorithm.ParameterCost:        uint64(d.ln), //nolint:gosec // G115: validated to be positive.
			algorithm.ParameterMemory:      d.memory(),
			algorithm.ParameterBlockSize:   uint64(d.r), //nolint:gosec // G115: validated to be positive.
			algorithm.ParameterParallelism: uint64(d.p), //nolint:gosec // G115: validated to be positive.
		},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

// memory returns the memory used to compute the key in KiB rounded up. The validation ensures the value of N is not more
// than an int can represent, and that the total can't overflow.
func (d *Digest) memory() uint64 {
	n, r, p := uint64(d.n()), uint64(d.r), uint64(d.p) //nolint:gosec // G115: validated to be positive.

	// These are all in units of 128 bytes. The cost table has N elements with a size of r, and there are p blocks which also
	// have a size of r.
	units := (n + p) * r

	switch d.variant {
	case VariantYescrypt, VariantGostYescrypt:
		// The working buffer, and the 12 KiB substitution boxes.
		units += max(r, 2) + 96
	default:
		// The working buffer.
		units += 2 * r
	}

	return (units + 7) / 8
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantScrypt, VariantYescrypt, VariantGostYescrypt:
		break
	default:
		d.variant = variantDefault
	}

	if d.ln < IterationsMin {
		d.ln = IterationsDefault
	}

	if d.r < BlockSizeMin {
		d.r = BlockSizeDefault
	}

	if d.p < ParallelismMin {
		d.p = ParallelismDefault
	}
}
