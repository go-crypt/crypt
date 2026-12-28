// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"math"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/algorithm/argon2"
	"github.com/go-crypt/crypt/algorithm/bcrypt"
	"github.com/go-crypt/crypt/algorithm/md5crypt"
	"github.com/go-crypt/crypt/algorithm/pbkdf2"
	"github.com/go-crypt/crypt/algorithm/scrypt"
)

func testPolicy() Policy {
	type params = map[algorithm.Parameter]PolicyRange

	salt, key := PolicyRange{Min: 8, Max: 64}, PolicyRange{Min: 16, Max: 64}

	return Policy{
		{Algorithm: argon2.AlgName, Variants: []string{"argon2id"}, SaltLength: salt, KeyLength: key, Parameters: params{
			algorithm.ParameterMemory:      {Min: 19456, Max: 262144},
			algorithm.ParameterIterations:  {Min: 1, Max: 10},
			algorithm.ParameterParallelism: {Min: 1, Max: 8},
		}},
		{Algorithm: scrypt.AlgName, SaltLength: salt, KeyLength: key, Parameters: params{
			algorithm.ParameterCost:        {Min: 14, Max: 20},
			algorithm.ParameterMemory:      {Max: 262144},
			algorithm.ParameterBlockSize:   {Min: 8, Max: 32},
			algorithm.ParameterParallelism: {Min: 1, Max: 4},
		}},
		{Algorithm: pbkdf2.AlgName, Variants: []string{"sha512"}, SaltLength: salt, KeyLength: key, Parameters: params{
			algorithm.ParameterIterations: {Min: 210000, Max: 2000000},
		}},
		{Algorithm: pbkdf2.AlgName, SaltLength: salt, KeyLength: key, Parameters: params{
			algorithm.ParameterIterations: {Min: 600000, Max: math.MaxUint64},
		}},
		{Algorithm: bcrypt.AlgName, SaltLength: salt, KeyLength: key},
		{Algorithm: md5crypt.AlgName, SaltLength: salt, KeyLength: key, Parameters: params{
			algorithm.ParameterIterations: {Min: 1, Max: 100000},
		}},
	}
}

func TestDecoderDecodeWithPolicy(t *testing.T) {
	const suffix = "$" + testSalt16 + "$" + testKey32

	testCases := []struct {
		name string
		have string
		err  string
	}{
		{"Argon2", "$argon2id$v=19$m=65536,t=3,p=4" + suffix, ""},
		{"Argon2AtMinimum", "$argon2id$v=19$m=19456,t=1,p=1" + suffix, ""},
		{"Argon2AtMaximum", "$argon2id$v=19$m=262144,t=10,p=8" + suffix, ""},
		{"Argon2Variant", "$argon2i$v=19$m=65536,t=3,p=4" + suffix, "algorithm 'argon2' with variant 'argon2i' is not allowed"},
		{"Argon2MemoryLow", "$argon2id$v=19$m=19455,t=3,p=4" + suffix, "argon2 memory must be between 19456 and 262144 but is '19455'"},
		{"Argon2MemoryHigh", "$argon2id$v=19$m=4294967295,t=3,p=4" + suffix, "argon2 memory must be between"},
		{"Argon2IterationsHigh", "$argon2id$v=19$m=65536,t=2147483647,p=4" + suffix, "argon2 iterations must be between"},
		{"Argon2SaltEmpty", "$argon2id$v=19$m=65536,t=3,p=4$$" + testKey32, "argon2 salt length must be between"},
		{"Argon2KeyShort", "$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$AA", "argon2 key length must be between"},
		{"Scrypt", "$scrypt$ln=16,r=8,p=1" + suffix, ""},
		{"ScryptCostHigh", "$scrypt$ln=40,r=8,p=1" + suffix, "scrypt cost must be between"},
		{"ScryptMemoryHigh", "$scrypt$ln=20,r=32,p=1" + suffix, "scrypt memory must be between"},
		{"PBKDF2", "$pbkdf2-sha256$600000" + suffix, ""},
		{"PBKDF2IterationsLow", "$pbkdf2-sha256$1" + suffix, "pbkdf2 iterations must be between"},
		{"PBKDF2FirstRuleApplies", "$pbkdf2-sha512$210000" + suffix, ""},
		{"PBKDF2FirstRuleDecides", "$pbkdf2-sha512$2000001" + suffix, "pbkdf2 iterations must be between 210000 and 2000000"},
		{"ParameterWithoutLimit", "$2b$12$" + strings.Repeat("A", 53), "bcrypt parameter 'cost' has no limit in the policy"},
		{"ParameterNotInDigest", "$1$saltsalt$" + strings.Repeat("A", 22), "md5crypt parameter 'iterations' is required by the policy"},
		{"AlgorithmWithoutRule", "$plaintext$password", "algorithm 'plaintext' with variant 'plaintext' is not allowed"},
	}

	decoder, err := NewDecoderAll()
	require.NoError(t, err)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := decoder.DecodeWithPolicy(tc.have, testPolicy())

			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.have, digest.Encode())

				return
			}

			assert.Nil(t, digest)
			assert.ErrorIs(t, err, ErrDigestPolicy)
			assert.ErrorContains(t, err, tc.err)
			assert.NotContains(t, err.Error(), testKey32)
		})
	}
}

func TestDecoderDecodeWithPolicyDecodeError(t *testing.T) {
	digest, err := NewDecoder().DecodeWithPolicy("$argon2id$v=19$m=65536,t=3,p=4$"+testSalt16+"$"+testKey32, testPolicy())

	assert.Nil(t, digest)
	assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidIdentifier)
	assert.NotErrorIs(t, err, ErrDigestPolicy)
}

func TestPolicyCheck(t *testing.T) {
	digest, err := Decode("$argon2id$v=19$m=65536,t=3,p=4$" + testSalt16 + "$" + testKey32)
	require.NoError(t, err)

	assert.NoError(t, testPolicy().Check(NewNullDigest(digest)))
	assert.ErrorIs(t, Policy(nil).Check(digest), ErrDigestPolicy)
	assert.ErrorIs(t, testPolicy().Check(nil), ErrDigestNil)
	assert.ErrorIs(t, testPolicy().Check((*Digest)(nil)), ErrDigestNil)
	assert.ErrorIs(t, Policy{{}}.Check(NewNullDigest(nil)), ErrDigestNil)
}
