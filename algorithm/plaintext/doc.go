// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package plaintext implements github.com/go-crypt/crypt interfaces with variants of plaintext useful for easy uptake
// of previously unhashed passwords.
//
// This implementation is loaded by crypt.NewDecoderAll.
//
// # Format
//
// The format is based on the PHC string format, and is $<id>$<data>. The id is either plaintext, where the data is the
// password, or base64, where the data is the password in the adapted Base64 encoding. The latter is for storage, not for
// security.
package plaintext
