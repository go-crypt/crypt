// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

func TestDecodeLDAP(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	testCases := []struct {
		name, have, password, expected string
	}{
		{"SSHA", "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==", "hashcat", "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw=="},
		{"LowerCase", "{ssha}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==", "hashcat", "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw=="},
		{"ClearText", "{CLEARTEXT}pass$word", "pass$word", "$plaintext$pass$word"},
		{"ClearTextMixedCase", "{ClearText}Pass$Word", "Pass$Word", "$plaintext$Pass$Word"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.Decode(tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.have, digest.Encode())

			canonical, err := digest.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, canonical)
			assert.True(t, digest.Match(tc.password))
			assert.False(t, digest.Match("invalid"))

			// These are not suitable for new implementations so they must not be in the default decoder.
			_, err = Decode(tc.have)
			assert.Error(t, err)
		})
	}

	_, err = decoder.DecodeWithPolicy(testCases[0].have, testPolicy())
	assert.ErrorIs(t, err, ErrDigestPolicy)

	_, err = decoder.Decode("${SSHA}$FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==")
	assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidFormat)
}

func TestNormalizeLDAPIgnoresCase(t *testing.T) {
	const argon2id = "$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32

	for have, expected := range map[string]string{
		"{crypt}$1$saltsalt$KEY":   "$1$saltsalt$KEY",
		"{Crypt}$1$saltsalt$KEY":   "$1$saltsalt$KEY",
		"{argon2}" + argon2id:      argon2id,
		"{crypt}{argon2}$a":        "$a",
		"{pbkdf2-Sha256}1000$aB$C": "$pbkdf2-sha256$1000$aB$C",
		"{pbkdf2}1000$aB$C":        "$pbkdf2$1000$aB$C",
		"{cleartext}":              "$plaintext$",
		"{cryptx}$1$":              "{cryptx}$1$",
		"{crypt":                   "{crypt",
	} {
		assert.Equal(t, expected, Normalize(have), have)
	}
}
