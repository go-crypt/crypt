// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package bcrypt provides helpful abstractions for an implementation of bcrypt and implements
// github.com/go-crypt/crypt interfaces.
//
// This implementation is loaded by crypt.NewDefaultDecoder and crypt.NewDecoderAll.
//
// # Unversioned digests
//
// The original version of bcrypt, which has the identifier 2, doesn't separate the repetitions of a password, so the digest
// of passwordpassword also matches password. For this reason it's not loaded by crypt.NewDefaultDecoder, and must be
// registered with [RegisterDecoderUnversioned] if it's required. Digests of this version should be upgraded after a
// successful match.
//
// # The bcrypt-sha256 variant
//
// [VariantSHA256] was designed by the developers of [Passlib]. The length of a bcrypt password is effectively limited to 72
// bytes, which this avoids by passing the password through HMAC-SHA-256 with the salt as the key.
//
// Only version 2 is supported, which has the PHC string format. Version 1 has the Modular Crypt Format, passes the password
// through SHA-256 without a key, and is not supported.
//
// [Passlib]: https://passlib.readthedocs.io/en/stable/
package bcrypt
