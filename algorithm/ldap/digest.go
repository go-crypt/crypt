// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"slices"

	"github.com/go-crypt/x/ldap"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

type source = origin.Origin

// Digest is a ldap.Digest which handles the RFC2307 userPassword schemes.
type Digest struct {
	source

	variant Variant

	salt, key []byte
}

// Match returns true if the string password matches the current ldap.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current ldap.Digest.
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

	return subtle.ConstantTimeCompare(d.key, key(d.variant, passwordBytes, d.salt)) == 1, nil
}

// Encode returns the exact encoded digest this ldap.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this ldap.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	return origin.EncodeAs(d, d.source, format, algorithm.FormatLDAP, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	return fmt.Sprintf(EncodingFmt, d.variant.Prefix(), base64.StdEncoding.EncodeToString(slices.Concat(d.key, d.salt)))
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

// Describe returns the algorithm.Description of this ldap.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

// key returns only the hash, as the salt is appended to it by ldap.Key.
func key(variant Variant, password, salt []byte) []byte {
	hashFunc := variant.HashFunc()

	return ldap.Key(hashFunc, password, salt)[:hashFunc().Size()]
}
