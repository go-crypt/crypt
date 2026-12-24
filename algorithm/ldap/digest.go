package ldap

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"slices"

	"github.com/go-crypt/x/ldap"

	"github.com/go-crypt/crypt/algorithm"
)

// Digest is a ldap.Digest which handles the RFC2307 userPassword schemes.
type Digest struct {
	variant Variant

	salt, key []byte
}

// Match returns true if the string password matches the current ldap.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current ldap.Digest.
func (d *Digest) MatchBytes(passwordBytes []byte) (match bool) {
	match, _ = d.MatchBytesAdvanced(passwordBytes)

	return match
}

// MatchAdvanced is the same as Match except if there is an error it returns that as well.
func (d *Digest) MatchAdvanced(password string) (match bool, err error) {
	return d.MatchBytesAdvanced([]byte(password))
}

// MatchBytesAdvanced is the same as MatchBytes except if there is an error it returns that as well.
func (d *Digest) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid))
	}

	return subtle.ConstantTimeCompare(d.key, key(d.variant, passwordBytes, d.salt)) == 1, nil
}

// Encode returns the encoded form of this ldap.Digest.
func (d *Digest) Encode() string {
	return fmt.Sprintf(EncodingFmt, d.variant.Prefix(), base64.StdEncoding.EncodeToString(slices.Concat(d.key, d.salt)))
}

// String returns the storable format of the ldap.Digest encoded hash.
func (d *Digest) String() string {
	return d.Encode()
}

// Key returns the key which is the final result of this digest.
func (d *Digest) Key() (key []byte) {
	return d.key
}

// Salt returns the salt used to generate this digest.
func (d *Digest) Salt() (salt []byte) {
	return d.salt
}

// Describe returns the algorithm.Description of this ldap.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

// key returns only the hash, as the salt is appended to it by ldap.Key.
func key(variant Variant, password, salt []byte) []byte {
	hashFunc := variant.HashFunc()

	return ldap.Key(hashFunc, password, salt)[:hashFunc().Size()]
}
