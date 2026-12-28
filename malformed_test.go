// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

func TestDecodeRejectsMalformedDigests(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	key := func(n int) string { return strings.Repeat("A", n) }

	testCases := []struct {
		name string
		have string
		err  error
	}{
		{"Argon2WithoutVersion", "$argon2id$k=1$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32, algorithm.ErrEncodedHashInvalidVersion},
		{"Argon2IterationsAboveMaximum", "$argon2id$v=19$m=65536,t=4294967295,p=4$" + testSalt16 + "$" + testKey32, algorithm.ErrEncodedHashInvalidOptionValue},
		{"BcryptKeyCharacter", "$2b$12$" + key(52) + "!", algorithm.ErrEncodedHashKeyEncoding},
		{"BcryptSHA256Version", "$bcrypt-sha256$v=2,t=zz,r=12$" + key(22) + "$" + key(31), algorithm.ErrEncodedHashInvalidOptionValue},
		{"BcryptSHA256KeyCharacter", "$bcrypt-sha256$v=2,t=2b,r=12$" + key(22) + "$" + key(30) + "!", algorithm.ErrEncodedHashKeyEncoding},
		{"SHA256KeyLength", "$5$saltsalt$" + key(42), algorithm.ErrEncodedHashKeyEncoding},
		{"SHA512KeyEmpty", "$6$saltsalt$", algorithm.ErrEncodedHashKeyEncoding},
		{"SHA512KeyShort", "$6$saltsalt$x", algorithm.ErrEncodedHashKeyEncoding},
		{"SHA512KeyLong", "$6$saltsalt$" + key(87), algorithm.ErrEncodedHashKeyEncoding},
		{"SHA512KeyCharacter", "$6$saltsalt$" + key(85) + "+", algorithm.ErrEncodedHashKeyEncoding},
		{"SHA512SaltNewline", "$6$sa\nlt$" + key(86), algorithm.ErrEncodedHashSaltEncoding},
		{"SHA512SaltColon", "$6$sa:lt$" + key(86), algorithm.ErrEncodedHashSaltEncoding},
		{"SHA512SaltLong", "$6$" + key(17) + "$" + key(86), algorithm.ErrEncodedHashSaltEncoding},
		{"MD5KeyLength", "$1$saltsalt$" + key(21), algorithm.ErrEncodedHashKeyEncoding},
		{"MD5SaltLong", "$1$saltsalts$" + key(22), algorithm.ErrEncodedHashSaltEncoding},
		{"MD5SunKeyLength", "$md5$saltsalt$$" + key(23), algorithm.ErrEncodedHashKeyEncoding},
		{"MD5SunExtraData", "$md5$saltsalt$extra$" + key(22), algorithm.ErrEncodedHashInvalidFormat},
		{"SHA1KeyLength", "$sha1$480000$saltsalt$" + key(27), algorithm.ErrEncodedHashKeyEncoding},
		{"YescryptSalt", "$y$j75$!!!!$u5x/j193MQ09wbFaRGYr0AH/A/jh3kunjuhYRVRNkmC", algorithm.ErrEncodedHashSaltEncoding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.Decode(tc.have)

			assert.Nil(t, digest)
			assert.ErrorIs(t, err, tc.err)
		})
	}
}
