// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

// The digests with the password 'hashcat' are the published hashcat examples, and those with the password 'password' were
// generated with the Python hashlib module.
func TestDecode(t *testing.T) {
	testCases := []struct {
		name, password, have string
	}{
		{"HashcatSHA", "hashcat", "{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s="},
		{"HashcatSSHA", "hashcat", "{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw=="},
		{"HashcatSSHA256", "hashcat", "{SSHA256}L5Wk0zPY2lmoR5pH20zngq37KkxFwgTquEhx95rxfVk3Ng=="},
		{"HashcatSSHA512", "hashcat", "{SSHA512}Bz8w5q6qEtB1Nnc8b1jfTvTXVTwohWag33oghQGOtLChnkZTw/cuJaHQlLJEI3AWKZGCRyLA6Phujdxo+is7AjA2MDcyNjY1Mg=="},
		{"MD5", "password", "{MD5}X03MO1qnZdYdgyfeuILPmQ=="},
		{"SMD5", "password", "{SMD5}woFUZjxER0N1biejNiSNGv8Ac2FsdDEy"},
		{"SHA", "password", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="},
		{"SSHA", "password", "{SSHA}LvMQ4bgnjevEft6aPiZs1qUie2r/AHNhbHQxMg=="},
		{"SHA256", "password", "{SHA256}XohImNooBHFR0OVvjcYpJ3NgPQ1qq73WKhHvch0VQtg="},
		{"SSHA256", "password", "{SSHA256}TVQzJy6VjnOACGcMwxavH5ZUJ/mHmG6e1ILqvBh4XrD/AHNhbHQxMg=="},
		{"SHA384", "password", "{SHA384}qLZLq9CsqRpZvbt3YbQh1PK7OCgNOnW6DyHyvrxFWD1EbFmGYMlM5oDEfRnDB4On"},
		{"SSHA384", "password", "{SSHA384}pdpBaQ0XbLBNi+P3N5LSJUfijq90/HS/PMuwR2o2SHMxticnvlN0TkQeNoq+2Ejy/wBzYWx0MTI="},
		{"SHA512", "password", "{SHA512}sQnzu7wkTrgkQZF+0G1hi5AI3Qmzvv0bXgc5THBqi7mAsdd4Xll27ASbRt9fEyavWi6m0QP9B8lThf+rDKy8hg=="},
		{"SSHA512", "password", "{SSHA512}SDAW890vkqD3zW/Vs6qd9cnai7Ij5wi/m0jfL0STtI1ClqxyAap2yavZ2xVVX5t+fNT4xNa0WRtMpKNR2Co22P8Ac2FsdDEy"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			scheme, encoded, _ := strings.Cut(tc.have, "}")

			for _, have := range []string{tc.have, strings.ToLower(scheme) + "}" + encoded, strings.TrimRight(tc.have, "=")} {
				digest, err := Decode(have)
				require.NoError(t, err)

				assert.Equal(t, have, digest.Encode())
				assert.Equal(t, have, digest.String())

				canonical, err := digest.EncodeAs(algorithm.FormatCanonical)
				require.NoError(t, err)
				assert.Equal(t, tc.have, canonical)
				assert.True(t, digest.Match(tc.password))
				assert.False(t, digest.Match(tc.password+"x"))

				match, err := digest.MatchAdvanced(tc.password)
				assert.NoError(t, err)
				assert.True(t, match)

				actual := digest.Describe()
				assert.Equal(t, scheme+"}", actual.Identifier)
				assert.Equal(t, len(digest.Salt()), actual.SaltLength)
				assert.Equal(t, len(digest.Key()), actual.KeyLength)
				assert.Empty(t, actual.Parameters)
			}
		})
	}
}

func TestDecodeInvalid(t *testing.T) {
	testCases := []struct {
		name, have string
		err        error
	}{
		{"Empty", "", algorithm.ErrEncodedHashInvalidFormat},
		{"NoScheme", "uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", algorithm.ErrEncodedHashInvalidFormat},
		{"NoOpeningBrace", "SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", algorithm.ErrEncodedHashInvalidFormat},
		{"UnknownScheme", "{SHA3}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", algorithm.ErrEncodedHashInvalidIdentifier},
		{"Encoding", "{SHA}!!!!", algorithm.ErrEncodedHashKeyEncoding},
		{"KeyEmpty", "{SHA}", algorithm.ErrEncodedHashKeyEncoding},
		{"KeyShort", "{SHA}AAAA", algorithm.ErrEncodedHashKeyEncoding},
		{"UnsaltedWithSalt", "{SHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==", algorithm.ErrEncodedHashKeyEncoding},
		{"SaltedWithoutSalt", "{SSHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=", algorithm.ErrEncodedHashSaltEncoding},
		{"AIX", "{ssha256}06$2715084824104660$1s/s4RZWEcvZ5VuWPXWGUfwSoG07eVSVce8F6ANJ.g4", algorithm.ErrEncodedHashKeyEncoding},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.have)

			assert.Nil(t, digest)
			assert.ErrorIs(t, err, tc.err)
		})
	}

	_, err := DecodeVariant(VariantSSHA)("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=")
	assert.EqualError(t, err, "ldap decode error: the 'sha' variant cannot be decoded only the 'ssha' variant can be")

	_, err = (&Digest{}).MatchAdvanced("password")
	assert.ErrorIs(t, err, algorithm.ErrPasswordInvalid)
}

func TestHasher(t *testing.T) {
	for _, variant := range variants {
		t.Run(variant.String(), func(t *testing.T) {
			assert.Equal(t, variant, NewVariant(variant.String()))

			hasher, err := New(WithVariantName(variant.Prefix()), WithSaltLength(8))
			require.NoError(t, err)

			digest, err := Decode(hasher.MustHash("password").Encode())
			require.NoError(t, err)

			assert.True(t, digest.Match("password"))
			assert.False(t, digest.Match("invalid"))
			assert.False(t, hasher.NeedsRehash(digest))

			other, err := New(WithVariant(variant), WithSaltLength(12))
			require.NoError(t, err)
			assert.Equal(t, variant.Salted(), other.NeedsRehash(digest))

			_, err = hasher.HashWithSalt("password", []byte("123"))
			assert.ErrorIs(t, err, algorithm.ErrSaltInvalid)
		})
	}

	hasher, err := New(WithVariant(VariantNone), WithVariantName(""))
	require.NoError(t, err)

	digest := hasher.MustHash("password")

	assert.Equal(t, "ssha512", digest.Describe().Variant)
	assert.Len(t, digest.Salt(), 16)
	assert.True(t, hasher.NeedsRehash(nil))
}

func TestInvalidOptions(t *testing.T) {
	for name, opt := range map[string]Opt{
		"Variant": WithVariant(99), "VariantName": WithVariantName("invalid"), "SaltShort": WithSaltLength(3), "SaltLong": WithSaltLength(1025),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(opt)
			assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
		})
	}

	assert.ErrorIs(t, RegisterDecoderVariant(nil, VariantNone), algorithm.ErrParameterInvalid)
	assert.Nil(t, VariantNone.HashFunc())
}

func TestHashWithSaltDoesNotRetainSalt(t *testing.T) {
	hasher, err := New(WithVariant(VariantSSHA))
	require.NoError(t, err)

	salt := []byte("saltsalt")

	digest, err := hasher.HashWithSalt("password", salt)
	require.NoError(t, err)

	clear(salt)

	assert.Equal(t, "saltsalt", string(digest.Salt()))
	assert.True(t, digest.Match("password"))
}
