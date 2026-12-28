// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package argon2

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/go-crypt/x/argon2"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/math"
	"github.com/go-crypt/crypt/internal/origin"
)

type source = origin.Origin

// Digest is a digest which handles Argon2 hashes like Argon2id, Argon2i, and Argon2d.
type Digest struct {
	source

	variant Variant

	v uint8

	m, t, p uint32

	salt, key []byte
}

// Match returns true if the string password matches the current argon2.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current argon2.Digest.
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

	return subtle.ConstantTimeCompare(d.key, d.variant.KeyFunc()(passwordBytes, d.salt, d.t, d.m, d.p, uint32(len(d.key)))) == 1, nil //nolint:gosec // G115: the decoder and the hasher limit the length of the key.
}

// Encode returns the exact encoded digest this argon2.Digest was decoded from. If it was not decoded this is the same as
// using EncodeAs with algorithm.FormatCanonical.
func (d *Digest) Encode() string {
	return origin.Encode(d.source, d.canonical())
}

// EncodeAs returns the encoded form of this argon2.Digest in a specific algorithm.Format. It returns an error which wraps
// algorithm.ErrFormatUnsupported if this digest can't be represented in the format.
func (d *Digest) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	if format == algorithm.FormatLDAP {
		return "{ARGON2}" + d.canonical(), nil
	}

	return origin.EncodeAs(d, d.source, format, algorithm.FormatPHC, AlgName, d.canonical())
}

func (d *Digest) canonical() string {
	return strings.ReplaceAll(fmt.Sprintf(EncodingFmt,
		d.variant.Prefix(), argon2.Version,
		d.m, d.t, d.p,
		base64.RawStdEncoding.EncodeToString(d.salt), base64.RawStdEncoding.EncodeToString(d.key),
	), "\n", "")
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
	return d.salt
}

// Describe returns the algorithm.Description of this argon2.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{
			algorithm.ParameterIterations:  uint64(d.t),
			algorithm.ParameterMemory:      uint64(d.m),
			algorithm.ParameterParallelism: uint64(d.p),
		},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantID, VariantI, VariantD:
		break
	default:
		d.variant = variantDefault
	}

	if d.t < IterationsMin {
		d.t = IterationsDefault
	}

	if d.p < ParallelismMin {
		d.p = ParallelismDefault
	}

	if d.m < MemoryMin {
		d.m = MemoryDefault
	}

	/*
	   Memory size m MUST be an integer number of kibibytes from 8*p to
	   2^(32)-1.  The actual number of blocks is m', which is m rounded
	   down to the nearest multiple of 4*p.
	*/

	pM := d.p * MemoryRoundingParallelismMultiplier

	d.m = math.RoundDownToNearestMultiple(d.m, pM)
}
