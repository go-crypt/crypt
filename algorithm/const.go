// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package algorithm

const (
	// DigestSHA1 is the name for SHA1 digests.
	DigestSHA1 = "sha1"

	// DigestSHA224 is the name for SHA224 digests.
	DigestSHA224 = "sha224"

	// DigestSHA256 is the name for SHA256 digests.
	DigestSHA256 = "sha256"

	// DigestSHA384 is the name for SHA384 digests.
	DigestSHA384 = "sha384"

	// DigestSHA512 is the name for SHA512 digests.
	DigestSHA512 = "sha512"
)

const (
	// SaltLengthDefault is the default salt size for most implementations.
	SaltLengthDefault = 16

	// KeyLengthDefault is the default key size for most implementations.
	KeyLengthDefault = 32
)
