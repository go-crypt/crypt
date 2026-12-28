// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/algorithm/bcrypt"
)

func TestUnversionedBcryptIsOptIn(t *testing.T) {
	const encoded = "$2$04$5BJqKfqMQvV7nS.yUguNcuRfMMOXK0xPWavM7pOzjEi5ze5T1k8/S"

	decoder := NewDecoder()
	require.NoError(t, bcrypt.RegisterDecoder(decoder))

	for _, decode := range []algorithm.DecodeFunc{Decode, decoder.Decode} {
		digest, err := decode(encoded)

		assert.Nil(t, digest)
		assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidIdentifier)
	}

	require.NoError(t, bcrypt.RegisterDecoderUnversioned(decoder))

	all, err := NewDecoderAll()
	require.NoError(t, err)

	hasher, err := bcrypt.New()
	require.NoError(t, err)

	for _, decode := range []algorithm.DecodeFunc{decoder.Decode, all.Decode} {
		digest, err := decode(encoded)
		require.NoError(t, err)

		assert.True(t, digest.Match("test"))
		assert.True(t, digest.Match("testtest"), "the known weakness of this version")
		assert.True(t, hasher.NeedsRehash(digest))
	}
}
