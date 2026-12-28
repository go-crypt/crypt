// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt_test

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-crypt/crypt"
	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/algorithm/argon2"
	"github.com/go-crypt/crypt/algorithm/bcrypt"
)

// Create a digest, and match a password with it.
func Example() {
	hasher, err := argon2.New(argon2.WithProfileRFC9106LowMemory())
	if err != nil {
		panic(err)
	}

	digest, err := hasher.Hash("example")
	if err != nil {
		panic(err)
	}

	// Store the result of digest.Encode().
	fmt.Println(digest.Match("example"))
	fmt.Println(digest.Match("invalid"))
	// Output:
	// true
	// false
}

// Replace a digest with one from a stronger algorithm at the moment that the password is known.
func Example_upgrade() {
	hasher, err := argon2.New(argon2.WithProfileRFC9106LowMemory())
	if err != nil {
		panic(err)
	}

	digest, err := crypt.Decode("$6$nrdRQcQ65PgwBIAy$6EXCj7uGtr1oCevz0RitIHOVp.Wlngmm.0saij4wuYGEFZBXnEwP0Huga4XOe5qWu0vcMF2lCs3n0IFNKLP781")
	if err != nil {
		panic(err)
	}

	if digest.Match("example") && hasher.NeedsRehash(digest) {
		if digest, err = hasher.Hash("example"); err != nil {
			panic(err)
		}
	}

	fmt.Println(digest.Describe().Identifier)
	fmt.Println(hasher.NeedsRehash(digest))
	// Output:
	// argon2id
	// false
}

// A decoder of only the algorithm which was chosen.
func ExampleNewDecoder() {
	decoder := crypt.NewDecoder()

	if err := argon2.RegisterDecoderArgon2id(decoder); err != nil {
		panic(err)
	}

	digest, err := decoder.Decode("$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZXNhbHR2YWx1ZQ$r7It7J915sM/D7zHkXJkwIsb64Ql0GBygisoAS+LXXc")
	if err != nil {
		panic(err)
	}

	fmt.Println(digest.Match("example"))

	_, err = decoder.Decode("$6$nrdRQcQ65PgwBIAy$6EXCj7uGtr1oCevz0RitIHOVp.Wlngmm.0saij4wuYGEFZBXnEwP0Huga4XOe5qWu0vcMF2lCs3n0IFNKLP781")

	fmt.Println(errors.Is(err, algorithm.ErrEncodedHashInvalidIdentifier))
	// Output:
	// true
	// true
}

// Limit the memory and time which a digest from another system can use. The limits here are only an example.
func ExampleDecoder_DecodeWithPolicy() {
	policy := crypt.Policy{
		{
			Algorithm: argon2.AlgName,
			Variants:  []string{argon2.VariantID.String()},
			Parameters: map[algorithm.Parameter]crypt.PolicyRange{
				algorithm.ParameterMemory:      {Min: 19456, Max: 262144},
				algorithm.ParameterIterations:  {Min: 1, Max: 10},
				algorithm.ParameterParallelism: {Min: 1, Max: 8},
			},
			SaltLength: crypt.PolicyRange{Min: 8, Max: 64},
			KeyLength:  crypt.PolicyRange{Min: 16, Max: 64},
		},
	}

	decoder := crypt.NewDecoder()

	if err := argon2.RegisterDecoderArgon2id(decoder); err != nil {
		panic(err)
	}

	_, err := decoder.DecodeWithPolicy("$argon2id$v=19$m=2097152,t=1,p=4$BjVeoTI4ntTQc0WkFQdLWg$OAUnkkyx5STI0Ixl+OSpv4JnI6J1TYWKuCuvIbUGHTY", policy)

	fmt.Println(errors.Is(err, crypt.ErrDigestPolicy))
	// Output: true
}

// Match a password with a digest which a user provides.
func ExampleCheckPassword() {
	valid, err := crypt.CheckPassword("example", "$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZXNhbHR2YWx1ZQ$r7It7J915sM/D7zHkXJkwIsb64Ql0GBygisoAS+LXXc")
	if err != nil {
		panic(err)
	}

	fmt.Println(valid)
	// Output: true
}

// Convert a digest to a format which another system has.
func ExampleEncode() {
	digest, err := crypt.Decode("$2b$10$tQKZHqBjR98jDZnkyqMZA.zk/TTPS3hp8MjwrlTCN5ZgZ5vZuA3gK")
	if err != nil {
		panic(err)
	}

	// The scheme which Dovecot uses for bcrypt.
	dovecot := algorithm.FormatFunc(func(digest algorithm.Digest) (string, error) {
		if digest.Describe().Algorithm != bcrypt.AlgName {
			return "", algorithm.ErrFormatUnsupported
		}

		encoded, err := digest.EncodeAs(algorithm.FormatMCF)
		if err != nil {
			return "", err
		}

		return "{BLF-CRYPT}" + encoded, nil
	})

	for _, format := range []algorithm.Format{algorithm.FormatLDAP, dovecot} {
		encoded, err := crypt.Encode(digest, format, algorithm.FormatCanonical)
		if err != nil {
			panic(err)
		}

		fmt.Println(encoded)
	}
	// Output:
	// {CRYPT}$2b$10$tQKZHqBjR98jDZnkyqMZA.zk/TTPS3hp8MjwrlTCN5ZgZ5vZuA3gK
	// {BLF-CRYPT}$2b$10$tQKZHqBjR98jDZnkyqMZA.zk/TTPS3hp8MjwrlTCN5ZgZ5vZuA3gK
}

// argon2Decoder only decodes argon2id, and prefers the PHC string format when a digest is stored or marshaled.
type argon2Decoder struct{}

func (argon2Decoder) Decode(encodedDigest string) (algorithm.Digest, error) {
	return argon2.DecodeVariant(argon2.VariantID)(encodedDigest)
}

func (argon2Decoder) Encode(digest algorithm.Digest) (string, error) {
	return crypt.Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
}

// A field which only accepts the digests of a decoder, wherever it's nested.
func ExampleDigestOf() {
	var user struct {
		Password crypt.DigestOf[argon2Decoder] `json:"password"`
	}

	err := json.Unmarshal([]byte(`{"password":"$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZXNhbHR2YWx1ZQ$r7It7J915sM/D7zHkXJkwIsb64Ql0GBygisoAS+LXXc"}`), &user)
	if err != nil {
		panic(err)
	}

	fmt.Println(user.Password.Match("example"))
	fmt.Println(user)

	err = json.Unmarshal([]byte(`{"password":"$plaintext$example"}`), &user)

	fmt.Println(err != nil)
	// Output:
	// true
	// {<redacted argon2id digest>}
	// true
}
