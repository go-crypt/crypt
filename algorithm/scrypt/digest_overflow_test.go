// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

func TestDecodeCostLargerThanInt(t *testing.T) {
	digest, err := Decode("$scrypt$ln=32,r=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

	if math.MaxInt == math.MaxInt32 {
		assert.ErrorIs(t, err, algorithm.ErrEncodedHashInvalidOptionValue)

		return
	}

	require.NoError(t, err)
	assert.Equal(t, uint64(536870913), digest.Describe().Parameters[algorithm.ParameterMemory])
}
