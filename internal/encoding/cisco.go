// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package encoding

import (
	"bytes"
	"strings"
)

const ciscoSaltLength = 14

// IsCiscoSalt returns true if the salt can be used in the Cisco type 8 and type 9 formats, which have the characters of the
// salt as is rather than encoding it.
func IsCiscoSalt(salt []byte) bool {
	return len(salt) == ciscoSaltLength && !bytes.ContainsFunc(salt, func(r rune) bool { return !strings.ContainsRune(encodeBase64Crypt, r) })
}
