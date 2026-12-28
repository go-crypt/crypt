// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

// The digests were generated with libxcrypt 4.5.2.
func TestGostYescrypt(t *testing.T) {
	testCases := []struct {
		name, password, have string
	}{
		{"Default", "password", "$gy$j9T$saltsaltsaltsalt$rJwUc/Ira7bf5YaD7oIyqgudtsbNclaiv18Jg66v.j."},
		{"EmptyPassword", "", "$gy$j9T$saltsaltsaltsalt$g/MOTpQCQScRBPjNc4PgFjBBHrwCUkC6FwMHqPSpIb/"},
		{"EmptySalt", "password", "$gy$j9T$$d2YXc18lv8pd79sLJaa2ly5yldVNTtrfeuRhUTy3QO2"},
		{"LowerCost", "password", "$gy$j75$abcdefgh1234$XOPiWyBXU.kQkzW4kTuwjtjx79H8wsZubMz4A.pOQL/"},
		{"LongerSalt", "password", "$gy$j8T$GnhCCIF52nWm2IW1oxsBq/$hNu2mRmy47hA1Ux./1CPd/5cqLSJCJslqbq.xN32XCA"},
		{"BlockSize48", "password", "$gy$j5j$saltsaltsaltsalt$XP9Jw97thSbJFC6drO2g8NubHeCVo9C3tPZtgs4ObA5"},
		{"BlockSize49", "password", "$gy$j5k.$saltsaltsaltsalt$aiZHPFxYy4QkDkVwTSjcklbfE2kDFvmphFDUdewAO/1"},
		{"BlockSize64", "password", "$gy$j5kD$saltsaltsaltsalt$mUR2ZjaPvdZkCbjHb27dU1C73QZPuJHhVUOQlq7irr3"},
		{"BlockSize65", "password", "$gy$j5kE$saltsaltsaltsalt$J53PwVQlJZM9OLmW6e7LWiTojOMZzqJay8N4vQ30j/7"},
		{"Unicode", "пароль", "$gy$j8T$GnhCCIF52nWm2IW1oxsBq/$c/L4qUnbfHJBtrjnYlIcr9ljR9A0KSa/MKGYIVAI5E."},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.have)
			require.NoError(t, err)

			assert.Equal(t, tc.have, digest.Encode())
			assert.Equal(t, "gy", digest.Describe().Variant)
			assert.True(t, digest.Match(tc.password))
			assert.False(t, digest.Match(tc.password+"x"))

			// The same digest without the GOST R 34.11-2012 construction must not match.
			digest, err = Decode(strings.Replace(tc.have, "$gy$", "$y$", 1))
			require.NoError(t, err)
			assert.False(t, digest.Match(tc.password))
		})
	}
}

func TestGostYescryptHasher(t *testing.T) {
	hasher, err := NewGostYescrypt(WithLN(10), WithR(8), WithP(1))
	require.NoError(t, err)

	digest, err := hasher.Hash("password")
	require.NoError(t, err)

	assert.True(t, strings.HasPrefix(digest.Encode(), "$gy$j75$"))
	assert.False(t, hasher.NeedsRehash(digest))

	decoded, err := DecodeVariant(VariantGostYescrypt)(digest.Encode())
	require.NoError(t, err)
	assert.True(t, decoded.Match("password"))

	_, err = DecodeVariant(VariantYescrypt)(digest.Encode())
	assert.Error(t, err)

	for _, name := range []string{"gy", "gost-yescrypt"} {
		assert.Equal(t, VariantGostYescrypt, NewVariant(name))
	}

	_, err = New(WithVariantName("gost-yescrypt"))
	assert.NoError(t, err)
}

func TestGostYescryptInvalid(t *testing.T) {
	for name, opt := range map[string]Opt{"P": WithP(2), "K": WithK(64), "LN": WithLN(33), "R": WithR(1 << 30)} {
		t.Run(name, func(t *testing.T) {
			_, err := NewGostYescrypt(opt)
			assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
		})
	}

	for name, have := range map[string]string{
		"KeyShort": "$gy$j9T$saltsaltsaltsalt$rJwUc/Ira7bf5YaD7oIy",
		"LN":       "$gy$jzT$saltsaltsaltsalt$rJwUc/Ira7bf5YaD7oIyqgudtsbNclaiv18Jg66v.j.",
		"R":        "$gy$j9z$saltsaltsaltsalt$rJwUc/Ira7bf5YaD7oIyqgudtsbNclaiv18Jg66v.j.",
	} {
		t.Run("Decode"+name, func(t *testing.T) {
			_, err := Decode(have)
			assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidOptionValue)
		})
	}

	_, err := keyGostYescrypt([]byte("password"), nil, 1024, 8, 1, 16)
	assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
}

// The limit is the one libxcrypt has, which was confirmed with version 4.5.2.
func TestGostYescryptSaltLength(t *testing.T) {
	hasher, err := NewGostYescrypt(WithLN(4))
	require.NoError(t, err)

	digest, err := hasher.HashWithSalt("password", make([]byte, 64))
	require.NoError(t, err)

	decoded, err := Decode(digest.Encode())
	require.NoError(t, err)
	assert.True(t, decoded.Match("password"))

	_, err = hasher.HashWithSalt("password", make([]byte, 65))
	assert.ErrorIs(t, err, algorithm.ErrSaltInvalid)

	_, err = Decode(VariantGostYescrypt.Encode(4, 8, 1, make([]byte, 65), make([]byte, 32)))
	assert.ErrorIs(t, err, algorithm.ErrEncodedHashSaltEncoding)

	_, err = NewGostYescrypt(WithSaltLength(64))
	assert.NoError(t, err)

	_, err = NewGostYescrypt(WithSaltLength(65))
	assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
}

func TestHasherValidatesWithDefaults(t *testing.T) {
	for _, variant := range []Variant{VariantScrypt, VariantYescrypt, VariantGostYescrypt} {
		t.Run(variant.String(), func(t *testing.T) {
			for _, opts := range [][]Opt{{}, {WithR(8)}, {WithBlockSize(8)}, {WithP(1)}, {WithLN(4)}, {WithLN(4), WithR(8)}} {
				_, err := New(append([]Opt{WithVariant(variant)}, opts...)...)
				assert.NoError(t, err)
			}

			hasher, err := New(WithVariant(variant), WithLN(4), WithR(4))
			require.NoError(t, err)

			digest := hasher.MustHash("password")
			assert.True(t, digest.Match("password"))
			assert.Equal(t, uint64(1), digest.Describe().Parameters[algorithm.ParameterParallelism])
		})
	}

	_, err := New(WithVariant(VariantScrypt), WithR(BlockSizeMax))
	assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
}
