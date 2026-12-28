// SPDX-FileCopyrightText: 2025 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"encoding/base64"
	"fmt"

	"github.com/go-crypt/x/scrypt"
	"github.com/go-crypt/x/yescrypt"
)

// NewVariant converts an identifier string to a scrypt.Variant.
func NewVariant(identifier string) (variant Variant) {
	switch identifier {
	case AlgName:
		return VariantScrypt
	case AlgNameYescrypt, AlgIdentifierYescrypt:
		return VariantYescrypt
	case AlgNameGostYescrypt, AlgIdentifierGostYescrypt:
		return VariantGostYescrypt
	default:
		return VariantNone
	}
}

// Variant is a variant of the scrypt.Digest.
type Variant int

const (
	// VariantNone is the default variant of Scrypt.
	VariantNone Variant = iota

	// VariantScrypt is the variant which is standard scrypt.
	VariantScrypt

	// VariantYescrypt is the variant which is yescrypt.
	VariantYescrypt

	// VariantGostYescrypt is the variant which combines yescrypt with the GOST R 34.11-2012 hash function.
	VariantGostYescrypt
)

// String implements the [fmt.Stringer] returning a string representation of the scrypt.Variant.
func (v Variant) String() (variant string) {
	switch v {
	case VariantScrypt:
		return AlgIdentifier
	case VariantYescrypt:
		return AlgIdentifierYescrypt
	case VariantGostYescrypt:
		return AlgIdentifierGostYescrypt
	default:
		return
	}
}

// Prefix returns the scrypt.Variant prefix identifier.
func (v Variant) Prefix() (prefix string) {
	return v.String()
}

// KeyFunc returns the internal HMAC algorithm.HashFunc.
func (v Variant) KeyFunc() KeyFunc {
	switch v {
	case VariantScrypt:
		return scrypt.Key
	case VariantYescrypt:
		return yescrypt.Key
	case VariantGostYescrypt:
		return keyGostYescrypt
	default:
		return nil
	}
}

// Encode formats the variant encoded bcrypt.Digest.
func (v Variant) Encode(ln, r, p int, salt, key []byte) (f string) {
	switch v {
	case VariantScrypt:
		return fmt.Sprintf(EncodingFmt, v.Prefix(), ln, r, p, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
	case VariantYescrypt, VariantGostYescrypt:
		return fmt.Sprintf(EncodingFmtYescrypt, v.Prefix(), yescrypt.EncodeSetting(0, ln, r), yescrypt.Encode64(salt), yescrypt.Encode64(key))
	default:
		return
	}
}

// KeyFunc represents the KeyFunc used by scrypt implementations.
type KeyFunc func(password []byte, salt []byte, N int, r int, p int, keyLen int) (key []byte, err error)

// saltLengthMax returns the maximum length of the salt in bytes.
func (v Variant) saltLengthMax() int {
	switch v {
	case VariantGostYescrypt:
		return saltLengthMaxGostYescrypt
	default:
		return SaltLengthMax
	}
}
