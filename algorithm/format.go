// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package algorithm

// Format encodes a Digest in a particular format. The StandardFormat values cover the common formats, and this can be
// implemented to support specialized formats using the Describe, Salt, and Key methods of the Digest.
type Format interface {
	// Encode returns the encoded digest. It must return an error which wraps ErrFormatUnsupported if the Digest can't be
	// represented in this format, which allows another format to be used instead.
	Encode(digest Digest) (encodedDigest string, err error)
}

// FormatFunc is a function which implements Format.
type FormatFunc func(digest Digest) (encodedDigest string, err error)

// Encode implements Format.
func (f FormatFunc) Encode(digest Digest) (encodedDigest string, err error) {
	return f(digest)
}

// StandardFormat is a Format which is implemented by the algorithm of the Digest.
type StandardFormat int

const (
	// FormatOriginal is the exact encoded digest the Digest was decoded from. It's the same as FormatCanonical for a Digest
	// which was not decoded, for example the result of a Hash.
	FormatOriginal StandardFormat = iota

	// FormatCanonical is the format a Hash of the same algorithm produces. Every Digest supports this.
	FormatCanonical

	// FormatPHC is the PHC string format.
	FormatPHC

	// FormatMCF is the Modular Crypt Format.
	FormatMCF

	// FormatLDAP is the RFC2307 userPassword format used by LDAP directories. The algorithms which have the FormatMCF format
	// use the {CRYPT} scheme if they don't have a more specific one, which requires the directory to support the algorithm.
	FormatLDAP
)

// Encode implements Format.
func (f StandardFormat) Encode(digest Digest) (encodedDigest string, err error) {
	return digest.EncodeAs(f)
}

// String implements [fmt.Stringer].
func (f StandardFormat) String() string {
	switch f {
	case FormatOriginal:
		return "original"
	case FormatCanonical:
		return "canonical"
	case FormatPHC:
		return "phc"
	case FormatMCF:
		return "mcf"
	case FormatLDAP:
		return "ldap"
	default:
		return "unknown"
	}
}
