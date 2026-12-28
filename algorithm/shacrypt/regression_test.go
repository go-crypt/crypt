// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package shacrypt

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-crypt/crypt/algorithm"
)

func TestDecodeClampsOutOfRangeRounds(t *testing.T) {
	testCases := []struct {
		name     string
		digest   string
		expected string
	}{
		{"Zero", "$6$rounds=0$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"BelowMinimum", "$6$rounds=100$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"JustBelowMinimum", "$6$rounds=999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"JustAboveMaximum", "$6$rounds=1000000000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"AboveMaximum", "$6$rounds=4294967295$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"AboveUint32", "$6$rounds=4294967296$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"AboveUint64", "$6$rounds=99999999999999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke", "$6$rounds=999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.digest)

			require.NoError(t, err)
			assert.Equal(t, tc.digest, digest.Encode())

			canonical, err := digest.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, canonical)
		})
	}
}

func TestDecodeRejectsInvalidRounds(t *testing.T) {
	testCases := []struct {
		name   string
		digest string
	}{
		{"Empty", "$6$rounds=$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"Negative", "$6$rounds=-1$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"NotNumeric", "$6$rounds=abc$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"AboveUint64NotNumericSuffix", "$6$rounds=99999999999999999999x$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.digest)

			assert.Nil(t, digest)
			assert.Error(t, err)
		})
	}
}

func TestDecodeRoundsTooLowSpecVectors(t *testing.T) {
	testCases := []struct {
		name     string
		digest   string
		expected string
	}{
		{
			"SHA256",
			"$5$rounds=10$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC",
			"$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC",
		},
		{
			"SHA512",
			"$6$rounds=10$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.",
			"$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.digest)
			require.NoError(t, err)

			match, err := digest.MatchAdvanced("the minimum number is still observed")

			require.NoError(t, err)
			assert.True(t, match)
			assert.Equal(t, tc.digest, digest.Encode())

			canonical, err := digest.EncodeAs(algorithm.FormatCanonical)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, canonical)
		})
	}
}

func TestDecodeAcceptsRoundsWithinRange(t *testing.T) {
	testCases := []struct {
		name   string
		digest string
	}{
		{"Minimum", "$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
		{"Maximum", "$6$rounds=999999999$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := Decode(tc.digest)

			require.NoError(t, err)
			assert.Equal(t, tc.digest, digest.Encode())
		})
	}
}

func TestHashedDigestsRoundTrip(t *testing.T) {
	for _, variant := range []Variant{VariantSHA256, VariantSHA512} {
		t.Run(variant.String(), func(t *testing.T) {
			hasher, err := New(WithVariant(variant), WithIterations(1000))
			require.NoError(t, err)

			digest, err := hasher.Hash("password")
			require.NoError(t, err)

			encoded := digest.Encode()

			decoded, err := Decode(encoded)
			require.NoError(t, err)

			assert.Equal(t, encoded, decoded.Encode())
			assert.True(t, decoded.Match("password"))
			assert.False(t, decoded.Match("incorrect"))
		})
	}
}
