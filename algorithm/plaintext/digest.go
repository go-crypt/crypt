// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package plaintext

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"unicode/utf8"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

// NewDigest creates a new plaintext.Digest using the plaintext.Variant.
func NewDigest(password string) (digest Digest) {
	digest = Digest{
		variant: VariantPlainText,
		key:     []byte(password),
	}

	return digest
}

// NewBase64Digest creates a new plaintext.Digest using the Base64 plaintext.Variant.
func NewBase64Digest(password string) (digest Digest) {
	digest = Digest{
		variant: VariantBase64,
		key:     []byte(password),
	}

	return digest
}

type source = origin.Origin

// Digest is an algorithm.Digest which handles plaintext matching.
type Digest struct {
	source

	variant Variant

	key []byte
}

// Match returns true if the string password matches the current plaintext.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current plaintext.Digest.
func (d *Digest) MatchBytes(passwordBytes []byte) (match bool) {
	match, _ = d.MatchBytesAdvanced(passwordBytes)

	return match
}

// MatchAdvanced is the same as Match except if there is an error it returns that as well.
func (d *Digest) MatchAdvanced(password string) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid))
	}

	return d.MatchBytesAdvanced([]byte(password))
}

// MatchBytesAdvanced is the same as MatchBytes except if there is an error it returns that as well.
func (d *Digest) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid))
	}

	return subtle.ConstantTimeCompare(d.key, passwordBytes) == 1, nil
}

// Encode returns the exact encoded digest this plaintext.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this plaintext.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	// The key is not encoded in this format, so it must be a value which is not changed by encoding/json or removed when it's
	// stored as text.
	if format == algorithm.FormatLDAP && utf8.Valid(d.key) && !bytes.ContainsAny(d.key, "\r\n") {
		return "{CLEARTEXT}" + string(d.key), nil
	}

	return origin.EncodeAs(d, d.source, format, algorithm.FormatPHC, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	return fmt.Sprintf(EncodingFmt, d.variant.Prefix(), d.variant.Encode(d.key))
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

// Key returns the raw unencoded key which is the final result of this digest.
func (d *Digest) Key() (key []byte) {
	return d.key
}

// Salt returns the raw unencoded salt used to generate this digest.
func (d *Digest) Salt() (salt []byte) {
	return nil
}

// Describe returns the algorithm.Description of this plaintext.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.Prefix(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{},
		KeyLength:  len(d.key),
	}
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantPlainText, VariantBase64:
		break
	default:
		d.variant = VariantPlainText
	}
}
