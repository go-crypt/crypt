// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"crypto/md5"  //nolint:gosec
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"crypto/sha512"
	"strings"

	"github.com/go-crypt/crypt/algorithm"
)

// Variant is a variant of the ldap.Digest.
type Variant int

const (
	// VariantNone is a variant of the ldap.Digest which is unknown.
	VariantNone Variant = iota

	// VariantMD5 is a variant of the ldap.Digest which uses MD5 without a salt.
	VariantMD5

	// VariantSMD5 is a variant of the ldap.Digest which uses MD5 with a salt.
	VariantSMD5

	// VariantSHA is a variant of the ldap.Digest which uses SHA-1 without a salt.
	VariantSHA

	// VariantSSHA is a variant of the ldap.Digest which uses SHA-1 with a salt.
	VariantSSHA

	// VariantSHA256 is a variant of the ldap.Digest which uses SHA-256 without a salt.
	VariantSHA256

	// VariantSSHA256 is a variant of the ldap.Digest which uses SHA-256 with a salt.
	VariantSSHA256

	// VariantSHA384 is a variant of the ldap.Digest which uses SHA-384 without a salt.
	VariantSHA384

	// VariantSSHA384 is a variant of the ldap.Digest which uses SHA-384 with a salt.
	VariantSSHA384

	// VariantSHA512 is a variant of the ldap.Digest which uses SHA-512 without a salt.
	VariantSHA512

	// VariantSSHA512 is a variant of the ldap.Digest which uses SHA-512 with a salt.
	VariantSSHA512
)

var variants = []Variant{
	VariantMD5, VariantSMD5, VariantSHA, VariantSSHA, VariantSHA256, VariantSSHA256, VariantSHA384, VariantSSHA384,
	VariantSHA512, VariantSSHA512,
}

// NewVariant converts a variant name or scheme i.e. ssha or {SSHA} to a ldap.Variant. It's not case-sensitive.
func NewVariant(identifier string) (variant Variant) {
	for _, v := range variants {
		if strings.EqualFold(identifier, v.String()) || strings.EqualFold(identifier, v.Prefix()) {
			return v
		}
	}

	return VariantNone
}

// String implements the [fmt.Stringer] returning a string representation of the ldap.Variant.
func (v Variant) String() (variant string) {
	switch v {
	case VariantMD5:
		return "md5"
	case VariantSMD5:
		return "smd5"
	case VariantSHA:
		return "sha"
	case VariantSSHA:
		return "ssha"
	case VariantSHA256:
		return "sha256"
	case VariantSSHA256:
		return "ssha256"
	case VariantSHA384:
		return "sha384"
	case VariantSSHA384:
		return "ssha384"
	case VariantSHA512:
		return "sha512"
	case VariantSSHA512:
		return "ssha512"
	default:
		return
	}
}

// Prefix returns the ldap.Variant prefix identifier, which is the scheme including the braces.
func (v Variant) Prefix() (prefix string) {
	if name := v.String(); name != "" {
		return "{" + strings.ToUpper(name) + "}"
	}

	return
}

// Salted returns true if the ldap.Variant has a salt.
func (v Variant) Salted() bool {
	switch v {
	case VariantSMD5, VariantSSHA, VariantSSHA256, VariantSSHA384, VariantSSHA512:
		return true
	default:
		return false
	}
}

// HashFunc returns the internal algorithm.HashFunc.
func (v Variant) HashFunc() algorithm.HashFunc {
	switch v {
	case VariantMD5, VariantSMD5:
		return md5.New
	case VariantSHA, VariantSSHA:
		return sha1.New
	case VariantSHA256, VariantSSHA256:
		return sha256.New
	case VariantSHA384, VariantSSHA384:
		return sha512.New384
	case VariantSHA512, VariantSSHA512:
		return sha512.New
	default:
		return nil
	}
}
