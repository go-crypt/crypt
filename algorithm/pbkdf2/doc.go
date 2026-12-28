// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package pbkdf2 provides helpful abstractions for an implementation of PBKDF2 and implements
// github.com/go-crypt/crypt interfaces.
//
// This implementation is loaded by crypt.NewDefaultDecoder and crypt.NewDecoderAll.
//
// # Formats
//
// The canonical format is the one [Passlib] uses, which is $pbkdf2-sha256$310000$<salt>$<key> with the adapted Base64
// encoding.
//
// The [PHC string format] with parameters is also supported, which is $pbkdf2-sha256$i=310000,l=32$<salt>$<key> with the
// standard Base64 encoding without padding. The l parameter is optional when decoding.
//
// [Passlib]: https://passlib.readthedocs.io/en/stable/
// [PHC string format]: https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md
package pbkdf2
