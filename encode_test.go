// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/algorithm/argon2"
	"github.com/go-crypt/crypt/algorithm/pbkdf2"
	"github.com/go-crypt/crypt/algorithm/plaintext"
	"github.com/go-crypt/crypt/algorithm/scrypt"
)

func TestEncodeOriginal(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	key := func(n int) string { return strings.Repeat("A", n) }

	for _, have := range []string{
		"$6$rounds=5000$saltsalt$" + key(86),
		"$6$rounds=10$saltsalt$" + key(86),
		"{CRYPT}$6$saltsalt$" + key(86),
		"{PBKDF2-SHA256}1000$" + testSalt16 + "$" + testKey32,
		"$pbkdf2-sha1$1000$" + testSalt16 + "$" + key(27),
		"$pbkdf2-sha256$i=1000$" + testSalt16 + "$" + testKey32,
		"$md5,rounds=0$saltsalt$$" + key(22),
		"$8$84486783037343$pYNyVrtyMalQrZLxRi7ZLQS1Fl.jkYCgASUi5P8JNb2",
		"{ssha}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==",
		"$argon2id$v=19$t=3,m=65536,p=4$" + testSalt16 + "$" + testKey32,
	} {
		t.Run(have, func(t *testing.T) {
			digest, err := decoder.Decode(have)
			require.NoError(t, err)

			assert.Equal(t, have, digest.Encode())
			assert.Equal(t, have, digest.String())

			for _, format := range []algorithm.Format{nil, algorithm.FormatOriginal} {
				encoded, err := digest.EncodeAs(format)
				require.NoError(t, err)
				assert.Equal(t, have, encoded)
			}

			encoded, err := digest.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.NotEqual(t, have, encoded)

			// The canonical format must be stable.
			again, err := decoder.Decode(encoded)
			require.NoError(t, err)

			canonical, err := again.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, encoded, canonical)
			assert.Equal(t, digest.Describe(), again.Describe())
		})
	}
}

func TestEncodeOriginalLineBreak(t *testing.T) {
	// The base64 decoder ignores line breaks but these must not be returned.
	digest, err := Decode("$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32 + "\r\n")
	require.NoError(t, err)

	assert.Equal(t, "$argon2id$v=19$m=65536,t=3,p=4$"+testSalt16+"$"+testKey32, digest.Encode())
}

func TestEncodeFormats(t *testing.T) {
	key := func(n int) string { return strings.Repeat("A", n) }

	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	testCases := []struct {
		name, have string
		phc, mcf   bool
	}{
		{"Argon2", "$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32, true, false},
		{"Bcrypt", "$2b$12$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm", false, true},
		{"BcryptSHA256", "$bcrypt-sha256$v=2,t=2b,r=12$3XCpXfcQBjcbXFHTLcbFju$AXNZ1B7NPTf7XyCqUKcvIUOB5eKKZ4C", true, false},
		{"LDAP", "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==", false, false},
		{"MD5Crypt", "$1$saltsalt$" + key(22), false, true},
		{"PBKDF2", "$pbkdf2-sha256$1000$" + testSalt16 + "$" + testKey32, true, true},
		{"PlainText", "$plaintext$password", true, false},
		{"Scrypt", "$scrypt$ln=16,r=8,p=1$" + testSalt16 + "$" + testKey32, true, false},
		{"Yescrypt", "$y$j9T$saltsaltsaltsalt$Uxvkjnhdr/2B6SINV1mXACdXVbd5kc899ms5aqhxMQD", false, true},
		{"SHA1Crypt", "$sha1$480000$saltsalt$" + key(28), false, true},
		{"SHACrypt", "$6$saltsalt$" + key(86), false, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.Decode(tc.have)
			require.NoError(t, err)

			for format, supported := range map[algorithm.StandardFormat]bool{
				algorithm.FormatPHC: tc.phc, algorithm.FormatMCF: tc.mcf, algorithm.FormatCanonical: true, algorithm.StandardFormat(99): false,
			} {
				encoded, err := Encode(digest, format)

				if supported {
					require.NoError(t, err, format)

					again, err := decoder.Decode(encoded)
					require.NoError(t, err, format)
					assert.Equal(t, digest.Describe(), again.Describe(), format)
				} else {
					assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported, format)
					assert.Empty(t, encoded)
				}
			}

			encoded, err := Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, tc.name != "PBKDF2", encoded == tc.have)
		})
	}
}

func TestEncode(t *testing.T) {
	hasher, err := pbkdf2.New(pbkdf2.WithVariant(pbkdf2.VariantSHA1), pbkdf2.WithIterations(100000))
	require.NoError(t, err)

	digest := hasher.MustHash("password")

	encoded, err := Encode(NewNullDigest(digest))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(encoded, "$pbkdf2$100000$"))

	encoded, err = Encode(NewNullDigest(digest), algorithm.FormatPHC)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(encoded, "$pbkdf2-sha1$i=100000,l="))

	for _, empty := range []algorithm.Digest{nil, (*Digest)(nil), &Digest{}, NewNullDigest(nil)} {
		_, err = Encode(empty, algorithm.FormatCanonical)
		assert.ErrorIs(t, err, ErrDigestNil)
	}

	_, err = Digest{}.EncodeAs(algorithm.FormatCanonical)
	assert.ErrorIs(t, err, ErrDigestNil)

	encoded, err = NullDigest{}.EncodeAs(algorithm.FormatCanonical)
	assert.NoError(t, err)
	assert.Empty(t, encoded)

	assert.Equal(t, "original canonical phc mcf ldap unknown", fmt.Sprint(algorithm.FormatOriginal, algorithm.FormatCanonical, algorithm.FormatPHC, algorithm.FormatMCF, algorithm.FormatLDAP, algorithm.StandardFormat(99)))
}

func TestEncodeLDAP(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	for have, expected := range map[string]string{
		"$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32: "{ARGON2}$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32,
		"$pbkdf2-sha256$i=1000$" + testSalt16 + "$" + testKey32:          "{PBKDF2-SHA256}1000$" + testSalt16 + "$" + testKey32,
		"$pbkdf2-sha1$1000$" + testSalt16 + "$" + testKey32:              "{PBKDF2}1000$" + testSalt16 + "$" + testKey32,
		"$1$38652870$DUjsu4TTlTsOe/xxZ05uf/":                             "{CRYPT}$1$38652870$DUjsu4TTlTsOe/xxZ05uf/",
		"{ssha}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==":                 "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==",
		"$plaintext$pass$word":                                           "{CLEARTEXT}pass$word",
		"$base64$cGFzc3dvcmQ":                                            "{CLEARTEXT}password",
	} {
		digest, err := decoder.Decode(have)
		require.NoError(t, err)

		encoded, err := Encode(digest, algorithm.FormatLDAP)
		require.NoError(t, err)
		assert.Equal(t, expected, encoded)

		again, err := decoder.Decode(encoded)
		require.NoError(t, err)
		assert.Equal(t, digest.Key(), again.Key())
		assert.Equal(t, digest.Salt(), again.Salt())
	}

	digest, err := decoder.Decode("$base64$YQpi")
	require.NoError(t, err)

	_, err = Encode(digest, algorithm.FormatLDAP)
	assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported)
}

func TestEncodeCisco(t *testing.T) {
	testCases := []struct {
		have   string
		format algorithm.Format
	}{
		{"$8$84486783037343$pYNyVrtyMalQrZLxRi7ZLQS1Fl.jkYCgASUi5P8JNb2", pbkdf2.FormatCiscoType8},
		{"$9$87023684531115$phio0TBQwaO7KZ8toQFyGFyDvyOzidaypRWN0uKX0hU", scrypt.FormatCiscoType9},
		{"$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+g==", pbkdf2.FormatCiscoASA},
	}

	for i, tc := range testCases {
		t.Run(fmt.Sprint(tc.format), func(t *testing.T) {
			digest, err := Decode(tc.have)
			require.NoError(t, err)

			// Remove the original so that it must be encoded from the properties of the digest.
			canonical, err := Encode(digest, algorithm.FormatCanonical)
			require.NoError(t, err)

			digest, err = Decode(canonical)
			require.NoError(t, err)

			encoded, err := Encode(NewNullDigest(digest), tc.format, algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, tc.have, encoded)

			for j, other := range testCases {
				if i != j {
					_, err = Encode(digest, other.format)
					assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported)
				}
			}
		})
	}

	for _, have := range []string{
		"$pbkdf2-sha256$20000$" + testSalt16 + "$" + testKey32,
		"$pbkdf2-sha256$20001$ODQ0ODY3ODMwMzczNDM$" + testKey32,
		"$scrypt$ln=14,r=1,p=1$" + testSalt16 + "$" + testKey32,
		"$scrypt$ln=15,r=1,p=1$ODQ0ODY3ODMwMzczNDM$" + testKey32,
		"$pbkdf2-sha512$5000$" + testSalt16 + "$" + testKey32,
	} {
		digest, err := Decode(have)
		require.NoError(t, err)

		for _, format := range []algorithm.Format{pbkdf2.FormatCiscoType8, pbkdf2.FormatCiscoASA, scrypt.FormatCiscoType9, pbkdf2.Format(0), scrypt.Format(0)} {
			_, err = Encode(digest, format)
			assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported, "%s %s", have, format)
		}
	}
}

func TestEncodeCustomFormat(t *testing.T) {
	digest, err := Decode("$6$saltsalt$" + strings.Repeat("A", 86))
	require.NoError(t, err)

	encoded, err := Encode(digest, algorithm.FormatPHC, algorithm.FormatFunc(func(digest algorithm.Digest) (string, error) {
		return digest.Describe().Variant + ":" + string(digest.Salt()), nil
	}))
	require.NoError(t, err)
	assert.Equal(t, "sha512:saltsalt", encoded)

	// An error other than the format being unsupported must not be hidden by the next format.
	failure := errors.New("failure")

	_, err = Encode(digest, algorithm.FormatFunc(func(algorithm.Digest) (string, error) { return "", failure }), algorithm.FormatCanonical)
	assert.ErrorIs(t, err, failure)
}

type testStorage struct{ GlobalDecoder }

func (testStorage) Encode(digest algorithm.Digest) (encodedDigest string, err error) {
	return Encode(digest, algorithm.FormatPHC)
}

func TestDigestOfUsesFormat(t *testing.T) {
	const (
		original = "$pbkdf2-sha256$1000$" + testSalt16 + "$" + testKey32
		expected = "$pbkdf2-sha256$i=1000,l=32$" + testSalt16 + "$" + testKey32
	)

	var have struct {
		Digest DigestOf[testStorage]
		Null   NullDigestOf[testStorage]
	}

	require.NoError(t, have.Digest.Scan(original))
	require.NoError(t, have.Null.Scan(original))

	assert.Equal(t, original, have.Digest.Encode())
	assert.Equal(t, original, have.Null.Encode())

	data, err := json.Marshal(have)
	require.NoError(t, err)
	assert.JSONEq(t, `{"Digest":"`+expected+`","Null":"`+expected+`"}`, string(data))

	value, err := have.Digest.Value()
	require.NoError(t, err)
	assert.Equal(t, expected, value)

	value, err = have.Null.Value()
	require.NoError(t, err)
	assert.Equal(t, expected, value)

	// The error must be returned rather than storing the digest in another format.
	unsupported := "$6$saltsalt$" + strings.Repeat("A", 86)

	require.NoError(t, have.Digest.Scan(unsupported))

	_, err = have.Digest.Value()
	assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported)

	_, err = have.Digest.MarshalText()
	assert.ErrorIs(t, err, algorithm.ErrFormatUnsupported)
}

func TestNeedsRehashIgnoresOriginal(t *testing.T) {
	hasher, err := argon2.New(argon2.WithT(1), argon2.WithM(64), argon2.WithP(4))
	require.NoError(t, err)

	digest, err := Decode("{ARGON2}" + hasher.MustHash("password").Encode())
	require.NoError(t, err)
	assert.False(t, hasher.NeedsRehash(digest))
}

func TestEncodeLDAPClearTextIsNotChangedByJSON(t *testing.T) {
	for password, supported := range map[string]bool{"password": true, "pässwörd": true, "\xff\xfe": false, "a\nb": false} {
		digest := plaintext.NewBase64Digest(password)

		encoded, err := Encode(&digest, algorithm.FormatLDAP)
		assert.Equal(t, supported, err == nil, "%q", password)

		encoded, err = Encode(&digest, algorithm.FormatLDAP, algorithm.FormatCanonical)
		require.NoError(t, err)

		data, err := json.Marshal(encoded)
		require.NoError(t, err)

		var actual string

		require.NoError(t, json.Unmarshal(data, &actual))

		decoder, err := NewDecoderAll()
		require.NoError(t, err)

		decoded, err := decoder.Decode(actual)
		require.NoError(t, err)
		assert.True(t, decoded.Match(password), "%q", password)
	}
}

// The digest a custom decoder returns may be wrapped, or be used for more than one result.
func TestDecodeCustomDecoderOrigin(t *testing.T) {
	const have = "{CLEARTEXT}password"

	shared, err := plaintext.Decode("$plaintext$password")
	require.NoError(t, err)

	wrapped, err := NewDigest(shared)
	require.NoError(t, err)

	for name, returned := range map[string]algorithm.Digest{"Digest": shared, "Wrapped": wrapped, "Null": NewNullDigest(shared), "Nested": NewNullDigest(wrapped)} {
		t.Run(name, func(t *testing.T) {
			decoder := NewDecoder()

			require.NoError(t, decoder.RegisterDecodeFunc("plaintext", func(string) (algorithm.Digest, error) { return returned, nil }))

			first, err := decoder.Decode(have)
			require.NoError(t, err)

			second, err := decoder.Decode("$plaintext$password")
			require.NoError(t, err)

			assert.Equal(t, have, first.Encode())
			assert.Equal(t, "$plaintext$password", second.Encode())
			assert.Equal(t, "$plaintext$password", returned.Encode())
			assert.IsType(t, returned, first)
			assert.True(t, first.Match("password"))
		})
	}

	empty := NewDecoder()

	require.NoError(t, empty.RegisterDecodeFunc("plaintext", func(string) (algorithm.Digest, error) { return NewNullDigest(nil), nil }))

	digest, err := empty.Decode(have)
	require.NoError(t, err)
	assert.Empty(t, digest.Encode())
}
