// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package pbkdf2

import (
	"encoding/base64"
	"fmt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/encoding"
)

// Format is an algorithm.Format which is specific to a pbkdf2.Digest.
type Format int

const (
	// FormatCiscoType8 is the Cisco type 8 format. It requires the SHA256 variant with 20000 iterations, a 32 byte key, and
	// a salt which is 14 characters of the crypt alphabet.
	FormatCiscoType8 Format = iota + 1

	// FormatCiscoASA is the Cisco ASA format. It requires the SHA512 variant with a 16 byte key and a 16 byte salt.
	FormatCiscoASA
)

const (
	encodingFmtCiscoType8 = "$8$%s$%s"
	encodingFmtCiscoASA   = "$sha512$%d$%s$%s"

	iterationsCiscoType8 = 20000
	keyLengthCiscoType8  = 32
	lengthCiscoASA       = 16
)

// Encode implements algorithm.Format.
func (f Format) Encode(digest algorithm.Digest) (encodedDigest string, err error) {
	d, ok := algorithm.UnwrapDigestAs[Digest](digest)

	switch {
	case !ok:
		break
	case f == FormatCiscoType8 && d.variant == VariantSHA256 && d.iterations == iterationsCiscoType8 && len(d.key) == keyLengthCiscoType8 && encoding.IsCiscoSalt(d.salt):
		return fmt.Sprintf(encodingFmtCiscoType8, d.salt, encoding.Base64RawCryptEncoding.EncodeToString(d.key)), nil
	case f == FormatCiscoASA && d.variant == VariantSHA512 && len(d.key) == lengthCiscoASA && len(d.salt) == lengthCiscoASA:
		return fmt.Sprintf(encodingFmtCiscoASA, d.iterations, base64.StdEncoding.EncodeToString(d.salt), base64.StdEncoding.EncodeToString(d.key)), nil
	}

	return "", fmt.Errorf("%w: the digest can't be represented in the %s format", algorithm.ErrFormatUnsupported, f)
}

// String implements [fmt.Stringer].
func (f Format) String() string {
	switch f {
	case FormatCiscoType8:
		return "cisco type 8"
	case FormatCiscoASA:
		return "cisco asa"
	default:
		return "unknown"
	}
}
