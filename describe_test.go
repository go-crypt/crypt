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
	"github.com/go-crypt/crypt/algorithm/scrypt"
)

const (
	testSalt16 = "AAAAAAAAAAAAAAAAAAAAAA"
	testKey32  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func TestDescribe(t *testing.T) {
	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	type params = map[algorithm.Parameter]uint64

	testCases := []struct {
		name     string
		have     string
		expected algorithm.Description
	}{
		{
			"ShouldDescribeArgon2",
			"$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32,
			algorithm.Description{Algorithm: "argon2", Variant: "argon2id", Identifier: "argon2id", Parameters: params{algorithm.ParameterMemory: 65536, algorithm.ParameterIterations: 3, algorithm.ParameterParallelism: 4}, SaltLength: 16, KeyLength: 32},
		},
		{
			"ShouldDescribeBcryptWithVersion",
			"$2y$12$" + strings.Repeat("A", 53),
			algorithm.Description{Algorithm: "bcrypt", Variant: "standard", Identifier: "2y", Parameters: params{algorithm.ParameterCost: 12}, SaltLength: 16, KeyLength: 31},
		},
		{
			"ShouldDescribeBcryptSHA256",
			"$bcrypt-sha256$v=2,t=2b,r=12$" + strings.Repeat("A", 22) + "$" + strings.Repeat("A", 31),
			algorithm.Description{Algorithm: "bcrypt", Variant: "sha256", Identifier: "bcrypt-sha256", Parameters: params{algorithm.ParameterCost: 12}, SaltLength: 16, KeyLength: 31},
		},
		{
			"ShouldDescribePBKDF2",
			"$pbkdf2-sha256$310000$" + testSalt16 + "$" + testKey32,
			algorithm.Description{Algorithm: "pbkdf2", Variant: "sha256", Identifier: "pbkdf2-sha256", Parameters: params{algorithm.ParameterIterations: 310000}, SaltLength: 16, KeyLength: 32},
		},
		{
			"ShouldDescribeScrypt",
			"$scrypt$ln=16,r=8,p=1$" + testSalt16 + "$" + testKey32,
			algorithm.Description{Algorithm: "scrypt", Variant: "scrypt", Identifier: "scrypt", Parameters: params{algorithm.ParameterCost: 16, algorithm.ParameterMemory: 65539, algorithm.ParameterBlockSize: 8, algorithm.ParameterParallelism: 1}, SaltLength: 16, KeyLength: 32},
		},
		{
			"ShouldDescribeSHACryptWithOmittedRounds",
			"$6$saltsalt$" + strings.Repeat("A", 86),
			algorithm.Description{Algorithm: "shacrypt", Variant: "sha512", Identifier: "6", Parameters: params{algorithm.ParameterIterations: 5000}, SaltLength: 8, KeyLength: 86},
		},
		{
			"ShouldDescribeMD5Crypt",
			"$1$saltsalt$" + strings.Repeat("A", 22),
			algorithm.Description{Algorithm: "md5crypt", Variant: "standard", Identifier: "1", Parameters: params{}, SaltLength: 8, KeyLength: 22},
		},
		{
			"ShouldDescribeMD5CryptSun",
			"$md5,rounds=34000$saltsalt$$" + strings.Repeat("A", 22),
			algorithm.Description{Algorithm: "md5crypt", Variant: "sun", Identifier: "md5", Parameters: params{algorithm.ParameterIterations: 34000}, SaltLength: 8, KeyLength: 22},
		},
		{
			"ShouldDescribeSHA1Crypt",
			"$sha1$480000$saltsalt$" + strings.Repeat("A", 28),
			algorithm.Description{Algorithm: "sha1crypt", Identifier: "sha1", Parameters: params{algorithm.ParameterIterations: 480000}, SaltLength: 8, KeyLength: 28},
		},
		{
			"ShouldDescribePlainText",
			"$plaintext$example",
			algorithm.Description{Algorithm: "plaintext", Variant: "plaintext", Identifier: "plaintext", Parameters: params{}, KeyLength: 7},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.Decode(tc.have)
			require.NoError(t, err)

			wrapped, err := NewDigest(digest)
			require.NoError(t, err)

			assert.Equal(t, tc.expected, digest.Describe())
			assert.Equal(t, tc.expected, wrapped.Describe())
			assert.Equal(t, tc.expected, NewNullDigest(digest).Describe())
		})
	}
}

func TestDescribeYescrypt(t *testing.T) {
	hasher, err := scrypt.New(scrypt.WithVariant(scrypt.VariantYescrypt), scrypt.WithLN(4), scrypt.WithR(8), scrypt.WithP(1))
	require.NoError(t, err)

	digest, err := hasher.Hash("example")
	require.NoError(t, err)

	actual := digest.Describe()

	assert.Equal(t, "y", actual.Identifier)
	assert.Equal(t, uint64(4), actual.Parameters[algorithm.ParameterCost])
	assert.Equal(t, uint64(30), actual.Parameters[algorithm.ParameterMemory])
}

func TestDescribeEmpty(t *testing.T) {
	assert.Empty(t, (&Digest{}).Describe())
	assert.Empty(t, NewNullDigest(nil).Describe())
}
