// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"errors"

	"github.com/go-crypt/crypt/internal/encoding"
)

const (
	// Delimiter for all storage formats.
	Delimiter = encoding.DelimiterStr
)

const (
	// StorageFormatPrefixLDAPCrypt is a prefix used by OpenLDAP for crypt format encoded digests.
	StorageFormatPrefixLDAPCrypt = "{CRYPT}"

	// StorageFormatPrefixLDAPArgon2 is a prefix used by OpenLDAP for argon2 format encoded digests.
	StorageFormatPrefixLDAPArgon2 = "{ARGON2}"

	// StorageFormatPrefixLDAPClearText is a prefix used by LDAP for passwords which are not hashed.
	StorageFormatPrefixLDAPClearText = "{CLEARTEXT}"
)

const (
	// StorageFormatPrefixCiscoType8 is the prefix of Cisco type 8 digests, which are PBKDF2 with HMAC-SHA-256.
	StorageFormatPrefixCiscoType8 = "$8$"

	// StorageFormatPrefixCiscoType9 is the prefix of Cisco type 9 digests, which are scrypt.
	StorageFormatPrefixCiscoType9 = "$9$"

	// StorageFormatPrefixCiscoASA is the prefix of Cisco ASA digests, which are PBKDF2 with HMAC-SHA-512.
	StorageFormatPrefixCiscoASA = "$sha512$"
)

var (
	// ErrDigestNil is returned by the crypt.Digest matcher methods and Policy.Check when there is no algorithm.Digest.
	ErrDigestNil = errors.New("crypt.Digest does not wrap an algorithm.Digest")

	// ErrDigestPolicy is returned when a digest is not acceptable according to a Policy.
	ErrDigestPolicy = errors.New("digest is not allowed by the policy")
)
