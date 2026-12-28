// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm/argon2"
	"github.com/go-crypt/crypt/algorithm/shacrypt"
)

func TestDecoderIdentifiers(t *testing.T) {
	assert.Empty(t, NewDecoder().Identifiers())
	assert.Empty(t, (&Decoder{}).Identifiers())

	decoder := NewDecoder()

	require.NoError(t, shacrypt.RegisterDecoder(decoder))
	require.NoError(t, argon2.RegisterDecoderArgon2id(decoder))

	identifiers := decoder.Identifiers()
	assert.Equal(t, []string{"5", "6", "argon2id"}, identifiers)

	identifiers[0] = "modified"

	assert.Equal(t, []string{"5", "6", "argon2id"}, decoder.Identifiers())

	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	assert.Equal(t, []string{
		"1", "2", "2a", "2b", "2x", "2y", "5", "6", "argon2d", "argon2i", "argon2id", "base64", "bcrypt-sha256", "gy",
		"md5", "pbkdf2", "pbkdf2-sha1", "pbkdf2-sha224", "pbkdf2-sha256", "pbkdf2-sha384", "pbkdf2-sha512", "plaintext", "scrypt",
		"sha1", "y", "{MD5}", "{SHA256}", "{SHA384}", "{SHA512}", "{SHA}", "{SMD5}", "{SSHA256}", "{SSHA384}", "{SSHA512}",
		"{SSHA}",
	}, decoder.Identifiers())
}
