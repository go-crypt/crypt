// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package bcrypt

import (
	"bytes"
	"crypto/subtle"
	"fmt"

	"github.com/go-crypt/x/bcrypt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

type source = origin.Origin

// Digest is a digest which handles bcrypt hashes.
type Digest struct {
	source

	variant Variant

	version string

	iterations int

	salt, key []byte
}

// Match returns true if the string password matches the current bcrypt.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current bcrypt.Digest.
func (d *Digest) MatchBytes(passwordBytes []byte) (match bool) {
	match, _ = d.MatchBytesAdvanced(passwordBytes)

	return match
}

// MatchAdvanced is the same as Match except if there is an error it returns that as well.
func (d *Digest) MatchAdvanced(password string) (match bool, err error) {
	return d.MatchBytesAdvanced([]byte(password))
}

// MatchBytesAdvanced is the same as MatchBytes except if there is an error it returns that as well.
func (d *Digest) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid))
	}

	if d.variant == VariantStandard && d.version == AlgIdentifierVerX && !isASCII(passwordBytes) {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: the %s version can't be verified for passwords containing non-ASCII bytes", algorithm.ErrPasswordInvalid, AlgIdentifierVerX))
	}

	input := d.variant.EncodeInput(passwordBytes, d.salt)

	if d.variant == VariantStandard && d.version == AlgIdentifierUnversioned {
		input = repeatInput(input)
	}

	var key []byte

	if key, err = bcrypt.Key(input, d.salt, d.iterations); err != nil {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: %v", algorithm.ErrKeyDerivation, err))
	}

	return subtle.ConstantTimeCompare(d.key, key) == 1, nil
}

// Encode returns the exact encoded digest this bcrypt.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this bcrypt.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	native := algorithm.FormatMCF

	if d.variant == VariantSHA256 {
		native = algorithm.FormatPHC
	}

	return origin.EncodeAs(d, d.source, format, native, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	version := d.version

	if version == "" {
		version = AlgIdentifier
	}

	return d.variant.Encode(d.iterations, version, bcrypt.Base64Encode(d.salt), d.key)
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

// Describe returns the algorithm.Description of this bcrypt.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	identifier := d.variant.Prefix()

	if d.variant == VariantStandard && d.version != "" {
		identifier = d.version
	}

	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: identifier,
		Parameters: map[algorithm.Parameter]uint64{
			algorithm.ParameterCost: uint64(d.iterations), //nolint:gosec // G115: validated to be from 4 to 31.
		},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantNone:
		d.variant = VariantStandard
	case VariantStandard, VariantSHA256:
		break
	default:
		d.variant = variantDefault
	}

	if d.iterations < IterationsMin {
		d.iterations = IterationsDefault
	}
}

// repeatInput returns the input for the unversioned identifier. The key schedule repeats the input until it has 72 bytes, and
// for every other version this includes a NUL terminator which is always added by the bcrypt package. As it's only added
// after the input, repeating the input to the maximum length beforehand results in the NUL terminator not being used.
func repeatInput(input []byte) []byte {
	if len(input) == 0 || len(input) >= PasswordInputSizeMax {
		return input
	}

	return bytes.Repeat(input, PasswordInputSizeMax/len(input)+1)[:PasswordInputSizeMax]
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return false
		}
	}

	return true
}
