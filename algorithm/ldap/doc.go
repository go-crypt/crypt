// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package ldap provides helpful abstractions for an implementation of the RFC2307 userPassword schemes and implements
// github.com/go-crypt/crypt interfaces.
//
// These schemes are a single iteration of a general purpose hash function, so they are only suitable for compatibility
// with existing systems.
//
// This implementation is loaded by crypt.NewDecoderAll.
package ldap
