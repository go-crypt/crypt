// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package shacrypt

import (
	"crypto/subtle"
	"fmt"
	"strings"

	xcrypt "github.com/go-crypt/x/crypt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

type source = origin.Origin

// Digest is a digest which handles SHA-crypt hashes like SHA256 or SHA512.
type Digest struct {
	source

	variant Variant

	iterations int
	salt, key  []byte
}

// Match returns true if the string password matches the current shacrypt.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current shacrypt.Digest.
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

	return subtle.ConstantTimeCompare(d.key, xcrypt.KeySHACrypt(d.variant.HashFunc(), passwordBytes, d.salt, d.iterations)) == 1, nil
}

// Encode returns the exact encoded digest this shacrypt.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this shacrypt.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	return origin.EncodeAs(d, d.source, format, algorithm.FormatMCF, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	switch d.iterations {
	case IterationsDefaultOmitted:
		return strings.ReplaceAll(fmt.Sprintf(EncodingFmtRoundsOmitted,
			d.variant.Prefix(),
			d.salt, d.key,
		), "\n", "")
	default:
		return strings.ReplaceAll(fmt.Sprintf(EncodingFmt,
			d.variant.Prefix(), d.iterations,
			d.salt, d.key,
		), "\n", "")
	}
}

// WithOrigin returns a copy of this Digest with the encoded digest it was decoded from. It's only for internal use.
func (d *Digest) WithOrigin(encoded origin.Encoded) algorithm.Digest {
	c := *d

	c.SetOrigin(encoded)

	return &c
}

// String returns the storable format of the shacrypt.Digest hash utilizing [fmt.Sprintf] and shacrypt.EncodingFmt.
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

// Describe returns the algorithm.Description of this shacrypt.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{
			algorithm.ParameterIterations: uint64(d.iterations), //nolint:gosec // G115: validated to be positive.
		},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantSHA256, VariantSHA512:
		break
	default:
		d.variant = variantDefault
	}

	if d.iterations == 0 {
		d.iterations = d.variant.DefaultIterations()
	}
}
