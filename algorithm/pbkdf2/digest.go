// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package pbkdf2

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/go-crypt/x/pbkdf2"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/encoding"
	"github.com/go-crypt/crypt/internal/origin"
)

type source = origin.Origin

// Digest is a pbkdf2.Digest which handles PBKDF2 hashes.
type Digest struct {
	source

	variant Variant

	iterations int
	t          int
	salt, key  []byte
}

// Match returns true if the string password matches the current pbkdf2.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current pbkdf2.Digest.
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

	return subtle.ConstantTimeCompare(d.key, pbkdf2.Key(passwordBytes, d.salt, d.iterations, d.t, d.variant.HashFunc())) == 1, nil
}

// Encode returns the exact encoded digest this pbkdf2.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this pbkdf2.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	switch format {
	case algorithm.FormatPHC:
		return d.phc(), nil
	case algorithm.FormatLDAP:
		return d.ldap(), nil
	}

	return origin.EncodeAs(d, d.source, format, algorithm.FormatMCF, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	return fmt.Sprintf(EncodingFmt,
		d.variant.Prefix(),
		d.iterations,
		encoding.Base64RawAdaptedEncoding.EncodeToString(d.salt), encoding.Base64RawAdaptedEncoding.EncodeToString(d.key),
	)
}

func (d *Digest) ldap() string {
	prefix := "$" + d.variant.Prefix() + "$"

	return "{" + strings.ToUpper(d.variant.Prefix()) + "}" + strings.TrimPrefix(d.canonical(), prefix)
}

func (d *Digest) phc() string {
	identifier := d.variant.Prefix()

	// The hash function is always part of the identifier in this format.
	if d.variant == VariantSHA1 {
		identifier = AlgIdentifierSHA1
	}

	return fmt.Sprintf(EncodingFmtPHC,
		identifier,
		d.iterations, len(d.key),
		base64.RawStdEncoding.EncodeToString(d.salt), base64.RawStdEncoding.EncodeToString(d.key),
	)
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

// Describe returns the algorithm.Description of this pbkdf2.Digest.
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
	case VariantSHA1, VariantSHA224, VariantSHA256, VariantSHA384, VariantSHA512:
		break
	default:
		d.variant = variantDefault
	}

	if d.iterations < IterationsMin {
		d.iterations = d.variant.DefaultIterations()
	}

	if d.t == 0 {
		d.t = d.variant.HashFunc()().Size()
	}
}
