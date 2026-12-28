// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package algorithm

import (
	"fmt"
	"hash"
)

// Hash is an interface which implements password hashing.
type Hash interface {
	// Validate checks the hasher configuration to ensure it's valid. This should be used when the Hash is going to be
	// reused and you should use it in conjunction with MustHash.
	Validate() (err error)

	// Hash performs the hashing operation on a password and resets any relevant parameters such as a manually set salt.
	// It then returns a Digest and error.
	Hash(password string) (hashed Digest, err error)

	// HashWithSalt is an overload of Digest that also accepts a salt.
	HashWithSalt(password string, salt []byte) (hashed Digest, err error)

	// MustHash overloads the Hash method and panics if the error is not nil. It's recommended if you use this method to
	// utilize the Validate method first or handle the panic appropriately.
	MustHash(password string) (hashed Digest)
}

// Matcher is an interface used to match passwords.
type Matcher interface {
	Match(password string) (match bool)
	MatchBytes(passwordBytes []byte) (match bool)
	MatchAdvanced(password string) (match bool, err error)
	MatchBytesAdvanced(passwordBytes []byte) (match bool, err error)
}

// Digest represents a hashed password. It's implemented by all hashed password results so that when we pass a
// stored hash into its relevant type we can verify the password against the hash.
type Digest interface {
	fmt.Stringer

	Matcher

	// Encode returns the exact encoded digest this Digest was decoded from, or the canonical format if it was not decoded.
	Encode() (hash string)

	// EncodeAs returns the encoded digest in a specific Format. It returns an error which wraps ErrFormatUnsupported if
	// the Digest can't be represented in the format. An implementation must handle every StandardFormat, and must use the
	// Encode method of any other Format.
	EncodeAs(format Format) (hash string, err error)

	Key() (key []byte)
	Salt() (salt []byte)

	// Describe returns the Description of how this Digest was produced. It does not perform any key derivation.
	Describe() (description Description)
}

// RehashChecker is implemented by a Hash which can report if a Digest was produced with an algorithm, variant, or
// parameters other than those the Hash is currently configured with. It's intended to be used after a successful
// match to decide if the password should be hashed again and the stored Digest replaced.
type RehashChecker interface {
	// NeedsRehash returns false only if the Digest is effectively what this Hash would produce, disregarding the
	// values of the salt and key. It does not perform any key derivation.
	NeedsRehash(digest Digest) (needed bool)
}

// DigestUnwrapper is implemented by types which decorate a Digest.
type DigestUnwrapper interface {
	Unwrap() (digest Digest)
}

// UnwrapDigest returns the innermost Digest by following any DigestUnwrapper implementations.
func UnwrapDigest(digest Digest) Digest {
	for {
		unwrapper, ok := digest.(DigestUnwrapper)
		if !ok {
			return digest
		}

		digest = unwrapper.Unwrap()
	}
}

// DecodeFunc describes a function to decode an encoded digest into a algorithm.Digest.
type DecodeFunc func(encodedDigest string) (digest Digest, err error)

// DecoderRegister describes an implementation that allows registering DecodeFunc's.
type DecoderRegister interface {
	RegisterDecodeFunc(prefix string, decoder DecodeFunc) (err error)
	RegisterDecodePrefix(prefix, identifier string) (err error)

	Decoder
}

// Decoder is a representation of a implementation that performs generic decoding. Currently this is just intended for
// use by implementers.
type Decoder interface {
	Decode(encodedDigest string) (digest Digest, err error)
}

// HashFunc is a function which returns a [hash.Hash].
type HashFunc func() hash.Hash

// UnwrapDigestAs unwraps the Digest using UnwrapDigest and returns the innermost Digest as the concrete pointer type
// PT. The boolean is false if the innermost Digest is not a PT or if it is a nil PT.
func UnwrapDigestAs[T any, PT interface {
	*T
	Digest
}](digest Digest) (unwrapped PT, ok bool) {
	unwrapped, ok = UnwrapDigest(digest).(PT)

	return unwrapped, ok && unwrapped != nil
}

// Opt describes the functional option pattern for a hasher of type H.
type Opt[H any] func(hasher H) (err error)

// ApplyOptions applies each of the provided functional options to the hasher in order, returning the first error.
func ApplyOptions[H any](hasher H, opts ...Opt[H]) (err error) {
	for _, opt := range opts {
		if err = opt(hasher); err != nil {
			return err
		}
	}

	return nil
}
