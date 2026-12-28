// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"crypto/hmac"
	"math/bits"

	"github.com/go-crypt/x/yescrypt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/streebog"
	"github.com/go-crypt/crypt/internal/validate"
)

// keyGostYescrypt is the KeyFunc for gost-yescrypt as defined by libxcrypt. This is the following where K is the password,
// and S is the encoded digest up to the end of the salt:
//
//	HMAC_GOSTR3411_2012_256(HMAC_GOSTR3411_2012_256(GOST2012_256(K), S), yescrypt(K, S))
func keyGostYescrypt(password, salt []byte, n, r, p, keyLen int) (key []byte, err error) {
	ln := bits.Len(uint(n)) - 1 //nolint:gosec

	if err = validateGostYescrypt(algorithm.ErrParameterInvalid, ln, r, p, keyLen); err != nil {
		return nil, err
	}

	if key, err = yescrypt.Key(password, salt, n, r, p, keyLen); err != nil {
		return nil, err
	}

	hashed := streebog.New()
	hashed.Write(password)

	inner := hmac.New(streebog.New, hashed.Sum(nil))
	inner.Write([]byte("$" + AlgIdentifierGostYescrypt + "$"))
	inner.Write(yescrypt.EncodeSetting(0, ln, r))
	inner.Write([]byte("$"))
	inner.Write(yescrypt.Encode64(salt))

	outer := hmac.New(streebog.New, inner.Sum(nil))
	outer.Write(key)

	return outer.Sum(nil), nil
}

// validateGostYescrypt checks the parameters can be both computed and encoded.
func validateGostYescrypt(kind error, ln, r, p, k int) (err error) {
	if err = validateYescrypt(kind, ln, r); err != nil {
		return err
	}

	if err = validate.Range(kind, oP, p, ParallelismMin, ParallelismMin); err != nil {
		return err
	}

	return validate.Range(kind, "key length", k, keyLengthGostYescrypt, keyLengthGostYescrypt)
}
