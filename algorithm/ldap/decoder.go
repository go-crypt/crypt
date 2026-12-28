// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

// RegisterDecoder registers the decoder for every variant with the algorithm.DecoderRegister.
func RegisterDecoder(r algorithm.DecoderRegister) (err error) {
	for _, variant := range variants {
		if err = RegisterDecoderVariant(r, variant); err != nil {
			return err
		}
	}

	return nil
}

// RegisterDecoderVariant registers the decoder for a specific variant with the algorithm.DecoderRegister. The scheme can
// be either upper case or lower case.
func RegisterDecoderVariant(r algorithm.DecoderRegister, variant Variant) (err error) {
	prefix := variant.Prefix()

	if prefix == "" {
		return fmt.Errorf("%w: variant '%d' is invalid", algorithm.ErrParameterInvalid, variant)
	}

	if err = r.RegisterDecodeFunc(prefix, DecodeVariant(variant)); err != nil {
		return err
	}

	if err = r.RegisterDecodePrefix(prefix, prefix); err != nil {
		return err
	}

	return r.RegisterDecodePrefix(strings.ToLower(prefix), prefix)
}

// Decode the encoded digest into a algorithm.Digest.
func Decode(encodedDigest string) (digest algorithm.Digest, err error) {
	return DecodeVariant(VariantNone)(encodedDigest)
}

// DecodeVariant the encoded digest into a algorithm.Digest provided it matches the provided ldap.Variant. If
// ldap.VariantNone is used all variants can be decoded.
func DecodeVariant(v Variant) func(encodedDigest string) (digest algorithm.Digest, err error) {
	return func(encodedDigest string) (digest algorithm.Digest, err error) {
		if digest, err = decode(v, encodedDigest); err != nil {
			return nil, fmt.Errorf(algorithm.ErrFmtDigestDecode, AlgName, err)
		}

		origin.Set(digest, encodedDigest)

		return digest, nil
	}
}

func decode(v Variant, encodedDigest string) (digest algorithm.Digest, err error) {
	scheme, encoded, ok := strings.Cut(encodedDigest, "}")
	if !ok || !strings.HasPrefix(scheme, "{") {
		return nil, algorithm.ErrEncodedHashInvalidFormat
	}

	variant := NewVariant(scheme + "}")

	switch {
	case variant == VariantNone:
		return nil, fmt.Errorf("%w: identifier '%s}' is not an encoded %s digest", algorithm.ErrEncodedHashInvalidIdentifier, scheme, AlgName)
	case v != VariantNone && v != variant:
		return nil, fmt.Errorf("the '%s' variant cannot be decoded only the '%s' variant can be", variant.String(), v.String())
	}

	var raw []byte

	// The padding is optional as some implementations omit it.
	if raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "=")); err != nil {
		return nil, fmt.Errorf("%w: %v", algorithm.ErrEncodedHashKeyEncoding, err)
	}

	size := variant.HashFunc()().Size()

	switch n := len(raw); {
	case n < size, n > size && !variant.Salted():
		return nil, fmt.Errorf("%w: key is expected to be %d bytes but it has %d bytes", algorithm.ErrEncodedHashKeyEncoding, size, n)
	case n == size && variant.Salted():
		return nil, fmt.Errorf("%w: salt has 0 bytes", algorithm.ErrEncodedHashSaltEncoding)
	}

	decoded := &Digest{variant: variant, key: raw[:size:size]}

	if variant.Salted() {
		decoded.salt = raw[size:]
	}

	return decoded, nil
}
