package validate

import (
	"fmt"
	"strings"

	"github.com/go-crypt/crypt/algorithm"
)

const charSetCrypt = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"

// CryptKey returns an error if the encoded key is not exactly the given length, or contains characters which are not
// part of the crypt base64 alphabet. A digest with such a key can never match a password.
func CryptKey(key []byte, length int) (err error) {
	if len(key) == 0 {
		return fmt.Errorf("%w: key has 0 bytes", algorithm.ErrEncodedHashKeyEncoding)
	}

	if len(key) != length {
		return fmt.Errorf("%w: key is expected to be %d bytes but it has %d bytes", algorithm.ErrEncodedHashKeyEncoding, length, len(key))
	}

	for i, c := range key {
		if strings.IndexByte(charSetCrypt, c) == -1 {
			return fmt.Errorf("%w: key has an invalid character at position %d", algorithm.ErrEncodedHashKeyEncoding, i)
		}
	}

	return nil
}

// CryptSalt returns an error if the salt is longer than the maximum, or contains characters which can't be safely
// stored. These are anything other than printable ASCII, spaces, and the ':' character. A maximum of 0 is unlimited.
func CryptSalt(salt []byte, maximum int) (err error) {
	if maximum > 0 && len(salt) > maximum {
		return fmt.Errorf("%w: salt must not be more than %d bytes but it has %d bytes", algorithm.ErrEncodedHashSaltEncoding, maximum, len(salt))
	}

	for i, c := range salt {
		if c <= ' ' || c > '~' || c == ':' {
			return fmt.Errorf("%w: salt has an invalid character at position %d", algorithm.ErrEncodedHashSaltEncoding, i)
		}
	}

	return nil
}
