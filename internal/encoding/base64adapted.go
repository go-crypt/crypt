// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package encoding

import (
	"encoding/base64"
)

const (
	encodeBase64Adapted = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
	encodeBase64Crypt   = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var (
	// Base64RawAdaptedEncoding is the adapted encoding for crypt purposes without padding.
	Base64RawAdaptedEncoding = base64.NewEncoding(encodeBase64Adapted).WithPadding(base64.NoPadding)

	// Base64RawCryptEncoding is the encoding with the crypt alphabet and the standard bit order without padding.
	Base64RawCryptEncoding = base64.NewEncoding(encodeBase64Crypt).WithPadding(base64.NoPadding)
)
