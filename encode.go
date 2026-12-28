// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"errors"

	"github.com/go-crypt/crypt/algorithm"
)

// Encode returns the encoded digest in the first of the provided formats which is supported by the algorithm of the digest,
// so the formats should be in order of preference. The error wraps algorithm.ErrFormatUnsupported if none of them are, which
// can be avoided by having algorithm.FormatCanonical or algorithm.FormatOriginal last. If no formats are provided then
// algorithm.FormatOriginal is used.
func Encode(digest algorithm.Digest, formats ...algorithm.Format) (encodedDigest string, err error) {
	if digest = algorithm.UnwrapDigest(digest); digest == nil {
		return "", ErrDigestNil
	}

	if len(formats) == 0 {
		return digest.Encode(), nil
	}

	for _, format := range formats {
		if encodedDigest, err = digest.EncodeAs(format); err == nil || !errors.Is(err, algorithm.ErrFormatUnsupported) {
			return encodedDigest, err
		}
	}

	return "", err
}
