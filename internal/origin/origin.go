// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package origin is an internal package which retains the encoded digest that a digest was decoded from.
package origin

import (
	"fmt"
	"strings"

	"github.com/go-crypt/crypt/algorithm"
)

// Origin is embedded in a digest to retain the encoded digest it was decoded from.
type Origin struct {
	encoded string
}

// Encoded is the parameter of SetOrigin. As this type is internal the method can't be used outside of this module.
type Encoded string

// SetOrigin sets the encoded digest.
func (o *Origin) SetOrigin(encoded Encoded) {
	o.encoded = string(encoded)
}

// Set the encoded digest which the digest was decoded from. This has no effect if the digest doesn't support it, or if the
// encoded digest has a line break, as these are ignored by the base64 decoders but are not safe to store.
func Set(digest algorithm.Digest, encoded string) {
	if strings.ContainsAny(encoded, "\r\n") {
		return
	}

	if d, ok := digest.(interface{ SetOrigin(encoded Encoded) }); ok {
		d.SetOrigin(Encoded(encoded))
	}
}

// With returns the digest with the encoded digest it was decoded from. This is a copy, as the digest may be from a decoder
// outside of this module which is able to use the same one more than once. The digest is returned as is in the same cases
// that Set has no effect.
func With(digest algorithm.Digest, encoded string) algorithm.Digest {
	if strings.ContainsAny(encoded, "\r\n") {
		return digest
	}

	if d, ok := digest.(interface {
		WithOrigin(encoded Encoded) algorithm.Digest
	}); ok {
		return d.WithOrigin(Encoded(encoded))
	}

	return digest
}

// Encode returns the encoded digest that was decoded, or the canonical value if there is none.
func Encode(o Origin, canonical string) string {
	if o.encoded == "" {
		return canonical
	}

	return o.encoded
}

// EncodeAs returns the encoded digest for the format, where native is the format of the canonical value. A format which is
// not an algorithm.StandardFormat encodes the digest itself.
func EncodeAs(digest algorithm.Digest, o Origin, format algorithm.Format, native algorithm.StandardFormat, name, canonical string) (encoded string, err error) {
	if format == nil {
		return Encode(o, canonical), nil
	}

	standard, ok := format.(algorithm.StandardFormat)
	if !ok {
		return format.Encode(digest)
	}

	switch standard {
	case algorithm.FormatOriginal:
		return Encode(o, canonical), nil
	case algorithm.FormatCanonical, native:
		return canonical, nil
	case algorithm.FormatLDAP:
		if native == algorithm.FormatMCF {
			return "{CRYPT}" + canonical, nil
		}
	}

	return "", fmt.Errorf("%w: %s can't be encoded in the %s format", algorithm.ErrFormatUnsupported, name, standard)
}
