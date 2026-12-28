// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package bcrypt

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The first digest is from the passlib source, and the others were generated with the passlib implementation of bcrypt.
func TestUnversioned(t *testing.T) {
	const salt = "5BJqKfqMQvV7nS.yUguNcu"

	testCases := []struct {
		name, password, key string
		same                bool
	}{
		{"Passlib", "test", "RfMMOXK0xPWavM7pOzjEi5ze5T1k8/S", false},
		{"Password", "password", "uwf.m19HRokN5jahexUkQVib.yhsLIa", false},
		{"Unicode", "пароль", "6C9Swpy8SwdwA8imRImXTzgWye8GTw2", false},
		{"Length71", strings.Repeat("0123456789ab", 6)[:71], "vdlNb1Q6F6FwU.SmaTbS6a2tMhngxCG", false},

		// The NUL terminator makes no difference for these.
		{"Length72", strings.Repeat("0123456789ab", 6), "HCRLYAsgKXYqg08lr/cGqnOIv8aYOj.", true},
		{"Empty", "", "nyJJ4WBCOCWrGqtqRRl.HwX6vM3Nvim", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encoded := "$2$04$" + salt + tc.key

			digest, err := Decode(encoded)
			require.NoError(t, err)

			assert.Equal(t, encoded, digest.Encode())

			match, err := digest.MatchAdvanced(tc.password)
			require.NoError(t, err)
			assert.True(t, match)
			assert.False(t, digest.Match("invalid"))

			digest, err = Decode("$2b$04$" + salt + tc.key)
			require.NoError(t, err)
			assert.Equal(t, tc.same, digest.Match(tc.password))
		})
	}
}
