// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	"github.com/go-crypt/crypt/internal/encoding"
)

var (
	reAlgorithmPrefixPBKDF2 = regexp.MustCompile(`^\{(?P<identifier>(?i:PBKDF2(-SHA\d+)?))}(?P<remainder>\d+\$.*)$`)
)

// cutPrefixFold is the same as [strings.CutPrefix] except it ignores the case, as the names of the LDAP schemes are not case
// sensitive.
func cutPrefixFold(s, prefix string) (after string, found bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s, false
	}

	return s[len(prefix):], true
}

// Normalize performs normalization on an encoded digest. This removes prefixes which are not necessary and performs
// minimal modification to the encoded digest to make it possible for decoding.
func Normalize(encodedDigest string) string {
	encodedDigest, _ = cutPrefixFold(encodedDigest, StorageFormatPrefixLDAPCrypt)
	encodedDigest, _ = cutPrefixFold(encodedDigest, StorageFormatPrefixLDAPArgon2)

	if password, ok := cutPrefixFold(encodedDigest, StorageFormatPrefixLDAPClearText); ok {
		return "$plaintext$" + password
	}

	matchesPBKDF2 := reAlgorithmPrefixPBKDF2.FindStringSubmatch(encodedDigest)

	if len(matchesPBKDF2) != 0 {
		var identifier, remainder string

		for g, group := range reAlgorithmPrefixPBKDF2.SubexpNames() {
			switch group {
			case "identifier":
				identifier = matchesPBKDF2[g]
			case "remainder":
				remainder = matchesPBKDF2[g]
			}
		}

		encodedDigest = fmt.Sprintf("$%s$%s", strings.ToLower(identifier), remainder)
	}

	if normalized, ok := normalizeCisco(encodedDigest); ok {
		return normalized
	}

	return encodedDigest
}

const (
	ciscoType8Format = "$pbkdf2-sha256$20000$%s$%s"
	ciscoType9Format = "$scrypt$ln=14,r=1,p=1$%s$%s"
	ciscoASAFormat   = "$pbkdf2-sha512$%s$%s$%s"

	ciscoKeyLength    = 32
	ciscoASAKeyLength = 16
)

// normalizeCisco converts the Cisco digests which are an existing algorithm with a different encoding and fixed
// parameters. The type 5 and type 10 digests are the standard md5crypt and shacrypt formats, so these are not converted.
// The boolean is false if the digest is not a valid Cisco digest.
func normalizeCisco(encodedDigest string) (normalized string, ok bool) {
	var format string

	switch {
	case strings.HasPrefix(encodedDigest, StorageFormatPrefixCiscoType8):
		format = ciscoType8Format
	case strings.HasPrefix(encodedDigest, StorageFormatPrefixCiscoType9):
		format = ciscoType9Format
	case strings.HasPrefix(encodedDigest, StorageFormatPrefixCiscoASA):
		format = ciscoASAFormat
	default:
		return "", false
	}

	// The base64 decoders ignore line breaks.
	if strings.ContainsAny(encodedDigest, "\r\n") {
		return "", false
	}

	// The limit is one more than the most parts a valid digest has, so an excessive number of parts is not allocated.
	parts := encoding.Split(encodedDigest, 6)

	switch {
	case format == ciscoType8Format && len(parts) == 4:
		return normalizeCiscoCrypt(format, encoding.Base64RawAdaptedEncoding, parts[2], parts[3])
	case format == ciscoType9Format && len(parts) == 4:
		return normalizeCiscoCrypt(format, base64.RawStdEncoding, parts[2], parts[3])
	case format == ciscoASAFormat && len(parts) == 5:
		salt, err := base64.StdEncoding.Strict().DecodeString(parts[3])
		if err != nil || len(salt) == 0 {
			return "", false
		}

		// The key must have the exact length, as only the bytes which are present are compared with the password.
		key, err := base64.StdEncoding.Strict().DecodeString(parts[4])
		if err != nil || len(key) != ciscoASAKeyLength {
			return "", false
		}

		return fmt.Sprintf(format, parts[2], encoding.Base64RawAdaptedEncoding.EncodeToString(salt), encoding.Base64RawAdaptedEncoding.EncodeToString(key)), true
	default:
		return "", false
	}
}

// normalizeCiscoCrypt converts the type 8 and type 9 digests. The characters of the salt are used as is rather than being
// decoded, and the key is encoded with the crypt alphabet in the standard base64 bit order.
func normalizeCiscoCrypt(format string, enc *base64.Encoding, salt, key string) (normalized string, ok bool) {
	raw, err := encoding.Base64RawCryptEncoding.Strict().DecodeString(key)
	if err != nil || len(raw) != ciscoKeyLength || len(salt) == 0 {
		return "", false
	}

	return fmt.Sprintf(format, enc.EncodeToString([]byte(salt)), enc.EncodeToString(raw)), true
}
