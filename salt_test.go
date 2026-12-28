// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/algorithm/md5crypt"
	"github.com/go-crypt/crypt/algorithm/sha1crypt"
	"github.com/go-crypt/crypt/algorithm/shacrypt"
)

// A hasher must not return a digest which can't be decoded.
func TestHashWithSaltCanBeDecoded(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	standard, err := md5crypt.New()
	require.NoError(t, err)

	sun, err := md5crypt.New(md5crypt.WithVariant(md5crypt.VariantSun))
	require.NoError(t, err)

	sha1, err := sha1crypt.New(sha1crypt.WithIterations(1000))
	require.NoError(t, err)

	sha2, err := shacrypt.New(shacrypt.WithIterations(1000))
	require.NoError(t, err)

	for name, hasher := range map[string]algorithm.Hash{"MD5Crypt": standard, "MD5CryptSun": sun, "SHA1Crypt": sha1, "SHACrypt": sha2} {
		for _, salt := range []string{"abc", "abcdefgh", "a-b!c"} {
			t.Run(fmt.Sprintf("%s/%q", name, salt), func(t *testing.T) {
				digest, err := hasher.HashWithSalt("password", []byte(salt))
				require.NoError(t, err)

				decoded, err := decoder.Decode(digest.Encode())
				require.NoError(t, err)
				assert.True(t, decoded.Match("password"))
			})
		}

		for _, salt := range []string{"a:b", "a$b", "a b", "a\nb", "a\x00b", "a\x7fb", "a\xffb", "aéb"} {
			t.Run(fmt.Sprintf("%s/%q", name, salt), func(t *testing.T) {
				digest, err := hasher.HashWithSalt("password", []byte(salt))

				assert.ErrorIs(t, err, algorithm.ErrSaltInvalid)
				assert.Nil(t, digest)
			})
		}
	}
}
