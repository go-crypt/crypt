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
func TestYescryptBlockSize(t *testing.T) {
	testCases := []struct {
		r    int
		have string
	}{
		{48, "$y$j5j$saltsaltsaltsalt$2v/Fxv0sfxBPvhAZCDFo6zDHRngkzjKBtwL60VyyGFB"},
		{49, "$y$j5k.$saltsaltsaltsalt$a9y43H1bmRf0RkeUcQfwW4DMl69yku2suTOMPES5pR2"},
		{64, "$y$j5kD$saltsaltsaltsalt$80wzrBxiQ76tX.eAaCPmiABUvnAn2BAnk/M1H1Hd.4D"},
		{65, "$y$j5kE$saltsaltsaltsalt$jMJ7t2E907n7x5mOucmx6m4X5vFbwAFq38Kd17W9ND6"},
	}

	for _, tc := range testCases {
		t.Run(tc.have, func(t *testing.T) {
			decoded, err := Decode(tc.have)
			require.NoError(t, err)

			assert.Equal(t, uint64(8), decoded.Describe().Parameters[algorithm.ParameterCost])
			assert.Equal(t, uint64(tc.r), decoded.Describe().Parameters[algorithm.ParameterBlockSize])
			assert.True(t, decoded.Match("password"))
			assert.False(t, decoded.Match("incorrect"))

			hasher, err := NewYescrypt(WithLN(8), WithR(tc.r))
			require.NoError(t, err)

			digest, err := hasher.HashWithSalt("password", decoded.(*Digest).Salt())
			require.NoError(t, err)
			assert.Equal(t, tc.have, digest.Encode())
		})
	}
}

// The digests were generated with a version of this module which used github.com/go-crypt/x v0.4.17.
func TestYescryptLegacySetting(t *testing.T) {
	testCases := []struct {
		have, canonical string
	}{
		{"$y$j4k$n34PoBLMgFrQVl4Rn34Po/$OYnGdxY8nnGjgZMfKZJ7nF.64/g5wTTvDwKVRVzPIR5", "$y$j4k.$"},
		{"$y$j4z$n34PoBLMgFrQVl4Rn34Po/$bGgKeASYCUFNARZIF4dx0je5c9oWIz67ixYjY6bLIT4", "$y$j4kD$"},
	}

	for _, tc := range testCases {
		t.Run(tc.have, func(t *testing.T) {
			digest, err := Decode(tc.have)
			require.NoError(t, err)

			assert.True(t, digest.Match("password"))
			assert.False(t, digest.Match("incorrect"))
			assert.Equal(t, tc.have, digest.Encode())

			canonical, err := digest.(*Digest).EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(canonical, tc.canonical), canonical)

			digest, err = Decode(canonical)
			require.NoError(t, err)
			assert.True(t, digest.Match("password"))

			_, err = Decode(strings.Replace(tc.have, "$y$", "$gy$", 1))
			assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidOptionValue)
		})
	}
}

func TestYescryptInvalid(t *testing.T) {
	const suffix = "$saltsaltsaltsalt$a9y43H1bmRf0RkeUcQfwW4DMl69yku2suTOMPES5pR2"

	for name, setting := range map[string]string{
		"Empty":     "",
		"Flags":     "k9T",
		"Truncated": "j9",
		"Trailing":  "j9T.",
		"LN":        "jU5",
		"Memory":    "jTzzzz",
	} {
		t.Run("Decode"+name, func(t *testing.T) {
			for _, prefix := range []string{"$y$", "$gy$"} {
				_, err := Decode(prefix + setting + suffix)
				assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidOptionValue)
			}
		})
	}

	for name, opts := range map[string][]Opt{"LN": {WithLN(33)}, "Memory": {WithLN(32), WithR(1<<8 + 1)}} {
		t.Run(name, func(t *testing.T) {
			_, err := NewYescrypt(opts...)
			assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)

			_, err = NewGostYescrypt(opts...)
			assert.ErrorIs(t, err, algorithm.ErrParameterInvalid)
		})
	}
}
