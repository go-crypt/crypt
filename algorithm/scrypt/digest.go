package scrypt

import (
	"crypto/subtle"
	"fmt"
	"math"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/validate"
)

// Digest is a scrypt.Digest which handles scrypt hashes.
type Digest struct {
	variant Variant

	ln, r, p int

	salt, key []byte
}

// Match returns true if the string password matches the current scrypt.Digest.
func (d *Digest) Match(password string) (match bool) {
	return d.MatchBytes([]byte(password))
}

// MatchBytes returns true if the []byte passwordBytes matches the current scrypt.Digest.
func (d *Digest) MatchBytes(passwordBytes []byte) (match bool) {
	match, _ = d.MatchBytesAdvanced(passwordBytes)

	return match
}

// MatchAdvanced is the same as Match except if there is an error it returns that as well.
func (d *Digest) MatchAdvanced(password string) (match bool, err error) {
	if match, err = d.MatchBytesAdvanced([]byte(password)); err != nil {
		return match, fmt.Errorf(algorithm.ErrFmtDigestMatch, AlgName, err)
	}

	return match, nil
}

// MatchBytesAdvanced is the same as MatchBytes except if there is an error it returns that as well.
func (d *Digest) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if len(d.key) == 0 {
		return false, fmt.Errorf("%w: key has 0 bytes", algorithm.ErrPasswordInvalid)
	}

	var key []byte

	if key, err = d.variant.KeyFunc()(passwordBytes, d.salt, d.n(), d.r, d.p, len(d.key)); err != nil {
		return false, err
	}

	return subtle.ConstantTimeCompare(d.key, key) == 1, nil
}

// Encode returns the encoded form of this scrypt.Digest.
func (d *Digest) Encode() string {
	return d.variant.Encode(d.ln, d.r, d.p, d.salt, d.key)
}

// String returns the storable format of the scrypt.Digest encoded hash.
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

func (d *Digest) n() (n int) {
	return 1 << d.ln
}

func (d *Digest) validate() (err error) {
	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oLN, d.ln, IterationsMin, IterationsMax); err != nil {
		return err
	}

	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oR, d.r, BlockSizeMin, BlockSizeMax); err != nil {
		return err
	}

	if err = validate.Range(algorithm.ErrEncodedHashInvalidOptionValue, oP, d.p, ParallelismMin, ParallelismMax); err != nil {
		return err
	}

	rp := uint64(d.r) * uint64(d.p)

	if rp >= 1<<30 {
		return fmt.Errorf("%w: parameters 'r' and 'p' must be less than %d when multiplied but they are '%d'", algorithm.ErrEncodedHashInvalidOptionValue, 1<<30, rp)
	}

	mp := KeyLengthMax / (128 * d.r)

	if d.p > mp {
		return fmt.Errorf(algorithm.ErrFmtInvalidIntParameter, algorithm.ErrEncodedHashInvalidOptionValue, oP, ParallelismMin, "", mp, d.p)
	}

	nr := math.MaxInt / 128 / d.r

	if n := d.n(); n > nr {
		return fmt.Errorf("%w: parameter '%s' when raised to the power of 2 must be less than or equal to %d (%d / r) but it is set to '%d' which is equal to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, oLN, nr, math.MaxInt/128, d.ln, n)
	}

	pr := math.MaxInt / 128 / d.p

	if pr < BlockSizeMax && d.r > pr {
		return fmt.Errorf("%w: parameter '%s' when parameter '%s' is %d must be less than %d (%d / p) but it is set to '%d'", algorithm.ErrEncodedHashInvalidOptionValue, oR, oP, d.p, pr, math.MaxInt/128, d.r)
	}

	return nil
}

// Describe returns the algorithm.Description of this scrypt.Digest.
func (d *Digest) Describe() (description algorithm.Description) {
	// The memory is 128 * r bytes for each of the N elements of the cost table and each of the p blocks.
	memory := (uint64(d.n()) + uint64(d.p)) * uint64(d.r) / 8

	return algorithm.Description{
		Algorithm:  AlgName,
		Variant:    d.variant.String(),
		Identifier: d.variant.Prefix(),
		Parameters: map[algorithm.Parameter]uint64{
			algorithm.ParameterCost:        uint64(d.ln),
			algorithm.ParameterMemory:      memory,
			algorithm.ParameterBlockSize:   uint64(d.r),
			algorithm.ParameterParallelism: uint64(d.p),
		},
		SaltLength: len(d.salt),
		KeyLength:  len(d.key),
	}
}

func (d *Digest) defaults() {
	switch d.variant {
	case VariantScrypt, VariantYescrypt:
		break
	default:
		d.variant = variantDefault
	}

	if d.ln < IterationsMin {
		d.ln = IterationsDefault
	}

	if d.r < BlockSizeMin {
		d.r = BlockSizeDefault
	}

	if d.p < ParallelismMin {
		d.p = ParallelismDefault
	}
}
