// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

// The memory is used to limit the resources an untrusted digest can use, so it's compared to what is really allocated.
func TestDescribeMemoryIsWhatIsAllocated(t *testing.T) {
	// The substitution boxes may be on the stack, and there are some small allocations which don't depend on the parameters.
	const tolerance = 32 * 1024

	testCases := []struct {
		variant  Variant
		ln, r, p int
	}{
		{VariantScrypt, 14, 8, 1},
		{VariantScrypt, 4, 8, 16},
		{VariantScrypt, 1, 16384, 1},
		{VariantScrypt, 1, 8192, 4},
		{VariantYescrypt, 12, 8, 1},
		{VariantYescrypt, 4, 1, 1},
		{VariantYescrypt, 1, 16384, 1},
		{VariantGostYescrypt, 12, 8, 1},
		{VariantGostYescrypt, 1, 48, 1},
	}

	for _, tc := range testCases {
		t.Run(fmt.Sprintf("%s/ln=%d,r=%d,p=%d", tc.variant, tc.ln, tc.r, tc.p), func(t *testing.T) {
			digest := &Digest{variant: tc.variant, ln: tc.ln, r: tc.r, p: tc.p, salt: []byte("saltsaltsaltsalt"), key: make([]byte, 32)}
			require.NoError(t, digest.validate())

			// The first use has allocations which only happen once.
			_, err := digest.MatchAdvanced("password")
			require.NoError(t, err)

			var before, after runtime.MemStats

			runtime.ReadMemStats(&before)

			_, err = digest.MatchAdvanced("password")

			runtime.ReadMemStats(&after)

			require.NoError(t, err)

			allocated := float64(after.TotalAlloc - before.TotalAlloc)

			assert.InDelta(t, allocated, float64(digest.Describe().Parameters[algorithm.ParameterMemory]*1024), tolerance)
		})
	}
}
