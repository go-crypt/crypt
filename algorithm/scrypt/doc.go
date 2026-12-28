// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package scrypt provides helpful abstractions for an implementation of RFC7914 and implements
// github.com/go-crypt/crypt interfaces.
//
// It also has yescrypt, which is based on scrypt, and gost-yescrypt, which combines yescrypt with the GOST R 34.11-2012 hash
// function. See VariantYescrypt and VariantGostYescrypt.
//
// This implementation is loaded by crypt.NewDefaultDecoder and crypt.NewDecoderAll.
package scrypt
