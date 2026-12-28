// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package pbkdf2

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/encoding"
	"github.com/go-crypt/crypt/internal/origin"
)

// RegisterDecoder the decoder with the algorithm.DecoderRegister.
func RegisterDecoder(r algorithm.DecoderRegister) (err error) {
	if err = RegisterDecoderSHA1(r); err != nil {
		return err
	}

	if err = RegisterDecoderSHA224(r); err != nil {
		return err
	}

	if err = RegisterDecoderSHA256(r); err != nil {
		return err
	}

	if err = RegisterDecoderSHA384(r); err != nil {
		return err
	}

	if err = RegisterDecoderSHA512(r); err != nil {
		return err
	}

	return nil
}

// RegisterDecoderSHA1 registers specifically the sha1 decoder variant with the algorithm.DecoderRegister.
func RegisterDecoderSHA1(r algorithm.DecoderRegister) (err error) {
	decodefunc := DecodeVariant(VariantSHA1)

	if err = r.RegisterDecodeFunc(VariantSHA1.Prefix(), decodefunc); err != nil {
		return err
	}

	if err = r.RegisterDecodeFunc(AlgIdentifierSHA1, decodefunc); err != nil {
		return err
	}

	return nil
}

// RegisterDecoderSHA224 registers specifically the sha224 decoder variant with the algorithm.DecoderRegister.
func RegisterDecoderSHA224(r algorithm.DecoderRegister) (err error) {
	if err = r.RegisterDecodeFunc(VariantSHA224.Prefix(), DecodeVariant(VariantSHA224)); err != nil {
		return err
	}

	return nil
}

// RegisterDecoderSHA256 registers specifically the sha256 decoder variant with the algorithm.DecoderRegister.
func RegisterDecoderSHA256(r algorithm.DecoderRegister) (err error) {
	if err = r.RegisterDecodeFunc(VariantSHA256.Prefix(), DecodeVariant(VariantSHA256)); err != nil {
		return err
	}

	return nil
}

// RegisterDecoderSHA384 registers specifically the sha384 decoder variant with the algorithm.DecoderRegister.
func RegisterDecoderSHA384(r algorithm.DecoderRegister) (err error) {
	if err = r.RegisterDecodeFunc(VariantSHA384.Prefix(), DecodeVariant(VariantSHA384)); err != nil {
		return err
	}

	return nil
}

// RegisterDecoderSHA512 registers specifically the sha512 decoder variant with the algorithm.DecoderRegister.
func RegisterDecoderSHA512(r algorithm.DecoderRegister) (err error) {
	if err = r.RegisterDecodeFunc(VariantSHA512.Prefix(), DecodeVariant(VariantSHA512)); err != nil {
		return err
	}

	return nil
}

// Decode the encoded digest into a algorithm.Digest.
//
// The cost can either be just the iterations i.e. $pbkdf2-sha256$310000$<salt>$<key> where the salt and key have the
// adapted base64 encoding, or the PHC string format parameters i.e. $pbkdf2-sha256$i=310000,l=32$<salt>$<key> where the
// salt and key have the standard base64 encoding and the l parameter is optional.
func Decode(encodedDigest string) (digest algorithm.Digest, err error) {
	return DecodeVariant(VariantNone)(encodedDigest)
}

// DecodeVariant the encoded digest into a algorithm.Digest provided it matches the provided pbkdf2.Variant. If
// pbkdf2.VariantNone is used all variants can be decoded.
func DecodeVariant(v Variant) func(encodedDigest string) (digest algorithm.Digest, err error) {
	return func(encodedDigest string) (digest algorithm.Digest, err error) {
		var (
			parts   []string
			variant Variant
		)

		if variant, parts, err = decoderParts(encodedDigest); err != nil {
			return nil, fmt.Errorf(algorithm.ErrFmtDigestDecode, AlgName, err)
		}

		if v != VariantNone && v != variant {
			return nil, fmt.Errorf(algorithm.ErrFmtDigestDecode, AlgName, fmt.Errorf("the '%s' variant cannot be decoded only the '%s' variant can be", variant.String(), v.String()))
		}

		if digest, err = decode(variant, parts); err != nil {
			return nil, fmt.Errorf(algorithm.ErrFmtDigestDecode, AlgName, err)
		}

		origin.Set(digest, encodedDigest)

		return digest, nil
	}
}

func decoderParts(encodedDigest string) (variant Variant, parts []string, err error) {
	parts = encoding.Split(encodedDigest, -1)

	if len(parts) != 5 {
		return VariantNone, nil, algorithm.ErrEncodedHashInvalidFormat
	}

	variant = NewVariant(parts[1])

	if variant == VariantNone {
		return variant, nil, fmt.Errorf("%w: identifier '%s' is not an encoded %s digest", algorithm.ErrEncodedHashInvalidIdentifier, parts[1], AlgName)
	}

	return variant, parts[2:], nil
}

func decode(variant Variant, parts []string) (digest algorithm.Digest, err error) {
	decoded := &Digest{
		variant: variant,
	}

	enc, length := encoding.Base64RawAdaptedEncoding, -1

	if strings.Contains(parts[0], "=") {
		enc = base64.RawStdEncoding

		if decoded.iterations, length, err = decodeParameters(parts[0]); err != nil {
			return nil, err
		}
	} else if decoded.iterations, err = strconv.Atoi(parts[0]); err != nil {
		return nil, fmt.Errorf("%w: iterations could not be parsed: %v", algorithm.ErrEncodedHashInvalidOptionValue, err)
	}

	if decoded.iterations > IterationsMax {
		return nil, fmt.Errorf("%w: iterations must be at most %d but is set to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, IterationsMax, decoded.iterations)
	}

	if decoded.iterations < 1 {
		return nil, fmt.Errorf("%w: iterations must be at least 1 but is set to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, decoded.iterations)
	}

	if decoded.salt, err = enc.DecodeString(parts[1]); err != nil {
		return nil, fmt.Errorf("%w: %v", algorithm.ErrEncodedHashSaltEncoding, err)
	}

	if decoded.key, err = enc.DecodeString(parts[2]); err != nil {
		return nil, fmt.Errorf("%w: %v", algorithm.ErrEncodedHashKeyEncoding, err)
	}

	decoded.t = len(decoded.key)

	if decoded.t == 0 {
		return nil, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrEncodedHashKeyEncoding)
	}

	if length != -1 && length != decoded.t {
		return nil, fmt.Errorf("%w: option '%s' is '%d' but the key has %d bytes", algorithm.ErrEncodedHashInvalidOptionValue, oL, length, decoded.t)
	}

	return decoded, nil
}

// decodeParameters decodes the PHC string format parameters. The length is -1 if it's absent.
func decodeParameters(encoded string) (iterations, length int, err error) {
	// This is checked first so that memory isn't allocated for an excessive number of parameters.
	if strings.Count(encoded, encoding.ParameterDefaultItemSeparator) > 1 {
		return 0, 0, fmt.Errorf("%w: only the options '%s' and '%s' are supported", algorithm.ErrEncodedHashInvalidOption, oI, oL)
	}

	var params []encoding.Parameter

	if params, err = encoding.DecodeParameterStr(encoded); err != nil {
		return 0, 0, fmt.Errorf("%w: %v", algorithm.ErrEncodedHashInvalidOptionValue, err)
	}

	seen := map[string]bool{}

	for _, param := range params {
		if seen[param.Key] {
			return 0, 0, fmt.Errorf("%w: option '%s' is present more than once", algorithm.ErrEncodedHashInvalidOption, param.Key)
		}

		seen[param.Key] = true

		switch param.Key {
		case oI:
			iterations, err = param.Int()
		case oL:
			length, err = param.Int()
		default:
			return 0, 0, fmt.Errorf("%w: option '%s' with value '%s' is unknown", algorithm.ErrEncodedHashInvalidOptionKey, param.Key, param.Value)
		}

		if err != nil {
			return 0, 0, fmt.Errorf("%w: option '%s' has invalid value '%s': %v", algorithm.ErrEncodedHashInvalidOptionValue, param.Key, param.Value, err)
		}
	}

	if !seen[oI] {
		return 0, 0, fmt.Errorf("%w: option '%s' is required", algorithm.ErrEncodedHashInvalidOption, oI)
	}

	if !seen[oL] {
		return iterations, -1, nil
	}

	if length < 1 {
		return 0, 0, fmt.Errorf("%w: option '%s' must be at least 1 but is set to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, oL, length)
	}

	return iterations, length, nil
}
