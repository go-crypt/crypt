// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package streebog

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// reversed decodes a value from RFC 6986, where the vectors are written with the most significant byte first.
func reversed(t *testing.T, value string) []byte {
	t.Helper()

	data, err := hex.DecodeString(value)
	require.NoError(t, err)

	slices.Reverse(data)

	return data
}

func TestRFC6986(t *testing.T) {
	testCases := []struct {
		name, message, expected string
	}{
		{
			"Example1",
			"32313039383736353433323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313" + "0",
			"00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
		},
		{
			"Example2",
			"fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1",
			"508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			message, expected := reversed(t, tc.message), reversed(t, tc.expected)

			h := New()

			_, _ = h.Write(message)

			assert.Equal(t, expected, h.Sum(nil))
			assert.Equal(t, append([]byte("a"), expected...), h.Sum([]byte("a")))

			h.Reset()

			for i := range message {
				_, _ = h.Write(message[i : i+1])
				_ = h.Sum(nil)
			}

			assert.Equal(t, expected, h.Sum(nil))
		})
	}
}
