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

// The digests with the password 'hashcat' are the published hashcat examples, and those with the password 'password' were
// generated with the Python hashlib module.
func TestDecodeCisco(t *testing.T) {
	testCases := []struct {
		name, have, password, identifier, prefix string
	}{
		{"Type5", "$1$38652870$DUjsu4TTlTsOe/xxZ05uf/", "hashcat", "1", "$1$38652870$"},
		{"Type8", "$8$84486783037343$pYNyVrtyMalQrZLxRi7ZLQS1Fl.jkYCgASUi5P8JNb2", "hashcat", "pbkdf2-sha256", "$pbkdf2-sha256$20000$"},
		{"Type8Letters", "$8$dsYGNam3K1SIJO$DZ56Yv3lYgsn3RkNlyIDkTK6vREySohdZjD2fyOucUU", "password", "pbkdf2-sha256", "$pbkdf2-sha256$20000$"},
		{"Type9", "$9$87023684531115$phio0TBQwaO7KZ8toQFyGFyDvyOzidaypRWN0uKX0hU", "hashcat", "scrypt", "$scrypt$ln=14,r=1,p=1$"},
		{"Type9Letters", "$9$nhEmQVczB7dqsO$pzV8MaG7iiGL3fKHd/dQKS5n3Dvzr8QQ5nMJKyaDJcE", "password", "scrypt", "$scrypt$ln=14,r=1,p=1$"},
		{"ASA", "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+g==", "password", "pbkdf2-sha512", "$pbkdf2-sha512$5000$"},
	}

	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.Decode(tc.have)
			require.NoError(t, err)

			assert.True(t, digest.Match(tc.password))
			assert.False(t, digest.Match("invalid"))
			assert.Equal(t, tc.identifier, digest.Describe().Identifier)
			assert.Equal(t, tc.have, digest.Encode())

			canonical, err := digest.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(canonical, tc.prefix), canonical)

			again, err := decoder.Decode(canonical)
			require.NoError(t, err)
			assert.True(t, again.Match(tc.password))
			assert.Equal(t, digest.Describe(), again.Describe())
		})
	}
}

func TestDecodeCiscoInvalid(t *testing.T) {
	key := strings.Repeat(".", 43)

	for name, have := range map[string]string{
		"Type8SaltEmpty":    "$8$$" + key,
		"Type8KeyShort":     "$8$84486783037343$" + key[1:],
		"Type8KeyCharacter": "$8$84486783037343$" + key[1:] + "+",
		"Type8Parts":        "$8$84486783037343$" + key + "$",
		"Type9KeyLong":      "$9$87023684531115$" + key + ".",
		"Type9Juniper":      "$9$jSkmTFn9pORz3IcSr8LGDi",
		"Type8KeyBits":      "$8$84486783037343$" + key[1:] + "/",
		"Type8KeyLineBreak": "$8$84486783037343$" + key[:20] + "\r\n" + key[20:],
		"Type9KeyBits":      "$9$87023684531115$" + key[1:] + "/",
		"ASASalt":           "$sha512$5000$!$LBKWUL8vHh8XZOKqak4L+g==",
		"ASASaltEmpty":      "$sha512$5000$$LBKWUL8vHh8XZOKqak4L+g==",
		"ASAKey":            "$sha512$5000$AAAA$!",
		"ASAKeyOneByte":     "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LA==",
		"ASAKeyShort":       "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L",
		"ASAKeyLong":        "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+gAA",
		"ASAKeyBits":        "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+h==",
		"ASAKeyLineBreak":   "$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKq\nak4L+g==",
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, have, Normalize(have))

			digest, err := Decode(have)

			assert.Nil(t, digest)
			assert.Error(t, err)
		})
	}

	_, err := Decode("$sha512$0$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+g==")
	assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidOptionValue)
}

func TestDecodeCiscoCustomDecoder(t *testing.T) {
	const have = "$8$84486783037343$pYNyVrtyMalQrZLxRi7ZLQS1Fl.jkYCgASUi5P8JNb2"

	var received string

	decoder := NewDecoder()

	require.NoError(t, decoder.RegisterDecodeFunc("8", func(encodedDigest string) (algorithm.Digest, error) {
		received = encodedDigest

		return Decode(encodedDigest)
	}))
	require.NoError(t, decoder.RegisterDecodePrefix(StorageFormatPrefixCiscoType8, "8"))

	for _, prefix := range []string{"", StorageFormatPrefixLDAPCrypt, "{crypt}"} {
		received = ""

		digest, err := decoder.Decode(prefix + have)
		require.NoError(t, err, prefix)

		assert.Equal(t, have, received, prefix)
		assert.True(t, digest.Match("hashcat"), prefix)
	}
}

func TestDecodeLDAPCryptRegisteredPrefix(t *testing.T) {
	const have = "$md5,rounds=1000$saltsalt$$keykeykeykeykeykeykeyk"

	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	expected, err := decoder.Decode(have)
	require.NoError(t, err)

	actual, err := decoder.Decode(StorageFormatPrefixLDAPCrypt + have)
	require.NoError(t, err)

	assert.Equal(t, expected.Describe(), actual.Describe())
	assert.Equal(t, expected.Key(), actual.Key())

	// Only the crypt formats are valid in this scheme.
	require.NoError(t, decoder.RegisterDecodePrefix("{OTHER}", "plaintext"))

	_, err = decoder.Decode(StorageFormatPrefixLDAPCrypt + "{OTHER}$plaintext$password")
	assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidFormat)
}

func TestNormalizeDoesNotSplitOtherFormats(t *testing.T) {
	delimiters := strings.Repeat("$", 10000)

	// This doesn't use Normalize as the regexp package sometimes allocates.
	assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = normalizeCisco("$unknown$salt$key") }))
	assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = normalizeCisco(delimiters) }))
	assert.Equal(t, "$8"+delimiters, Normalize("$8"+delimiters))
}
