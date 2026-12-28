// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"fmt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/encoding"
)

// Format is an algorithm.Format which is specific to a scrypt.Digest.
type Format int

const (
	// FormatCiscoType9 is the Cisco type 9 format. It requires the scrypt variant with an ln of 14, r of 1, p of 1, a 32
	// byte key, and a salt which is 14 characters of the crypt alphabet.
	FormatCiscoType9 Format = iota + 1
)

const (
	encodingFmtCiscoType9 = "$9$%s$%s"

	iterationsCiscoType9 = 14
	keyLengthCiscoType9  = 32
)

// Encode implements algorithm.Format.
func (f Format) Encode(digest algorithm.Digest) (encodedDigest string, err error) {
	d, ok := algorithm.UnwrapDigestAs[Digest](digest)

	if ok && f == FormatCiscoType9 && d.variant == VariantScrypt && d.ln == iterationsCiscoType9 && d.r == 1 && d.p == 1 && len(d.key) == keyLengthCiscoType9 && encoding.IsCiscoSalt(d.salt) {
		return fmt.Sprintf(encodingFmtCiscoType9, d.salt, encoding.Base64RawCryptEncoding.EncodeToString(d.key)), nil
	}

	return "", fmt.Errorf("%w: the digest can't be represented in the %s format", algorithm.ErrFormatUnsupported, f)
}

// String implements [fmt.Stringer].
func (f Format) String() string {
	switch f {
	case FormatCiscoType9:
		return "cisco type 9"
	default:
		return "unknown"
	}
}
