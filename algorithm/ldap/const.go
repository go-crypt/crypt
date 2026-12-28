// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

const (
	// EncodingFmt is the encoding format for this algorithm.
	EncodingFmt = "%s%s"

	// AlgName is the name for this algorithm.
	AlgName = "ldap"

	// SaltLengthMin is the minimum salt length accepted when hashing.
	SaltLengthMin = 4

	// SaltLengthMax is the maximum salt length accepted when hashing.
	SaltLengthMax = 1024

	variantDefault = VariantSSHA512
)
