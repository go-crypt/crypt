// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"database/sql/driver"
	"fmt"
	"io"
	"log/slog"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/origin"
)

// NewDigest wraps an algorithm.Digest in the convenience layer of the crypt.Digest.
func NewDigest(d algorithm.Digest) (digest *Digest, err error) {
	if d == nil {
		return nil, fmt.Errorf("can't create crypt.Digest from nil")
	}

	return &Digest{digest: d}, nil
}

// NewDigestDecode decodes a string into a algorithm.Digest and wraps it in the convenience layer of the crypt.Digest.
func NewDigestDecode(encodedDigest string) (digest *Digest, err error) {
	if len(encodedDigest) == 0 {
		return nil, fmt.Errorf("can't create crypt.Digest from empty string")
	}

	var d algorithm.Digest

	if d, err = Decode(encodedDigest); err != nil {
		return nil, err
	}

	return &Digest{digest: d}, nil
}

// NewNullDigest wraps an algorithm.Digest in the convenience layer of the crypt.NullDigest.
func NewNullDigest(d algorithm.Digest) (digest *NullDigest) {
	return &NullDigest{digest: d}
}

// NewNullDigestDecode decodes a string into a algorithm.Digest and wraps it in the convenience layer of the crypt.NullDigest.
func NewNullDigestDecode(encodedDigest string) (digest *NullDigest, err error) {
	if len(encodedDigest) == 0 {
		return &NullDigest{}, nil
	}

	var (
		d algorithm.Digest
	)

	if d, err = Decode(encodedDigest); err != nil {
		return nil, err
	}

	return &NullDigest{digest: d}, nil
}

// GlobalDecoder is an algorithm.Decoder which uses the global decoder in the same way as Decode.
type GlobalDecoder struct{}

// Decode implements algorithm.Decoder.
func (GlobalDecoder) Decode(encodedDigest string) (digest algorithm.Digest, err error) {
	return Decode(encodedDigest)
}

// Digest is a DigestOf which decodes with the global decoder.
type Digest = DigestOf[GlobalDecoder]

// NullDigest is a NullDigestOf which decodes with the global decoder.
type NullDigest = NullDigestOf[GlobalDecoder]

// DigestOf is a decorator struct which wraps the algorithm.Digest and adds sql.Scanner/driver.Valuer,
// [encoding.TextMarshaler]/encoding.TextUnmarshaler, and [encoding.BinaryMarshaler]/encoding.BinaryUnmarshaler
// implementations.
//
// The zero value of D is used to decode, so D should be a type which works without being initialized such as an empty
// struct. As the decoder is part of the type it can't be omitted by mistake, regardless of where the value is nested. This
// makes it possible to restrict what can be decoded from an untrusted source, for example with Decoder.DecodeWithPolicy.
//
// If D also implements algorithm.Format then it's used by the Value, MarshalText, and MarshalBinary methods, which makes it
// possible to store or send digests in a preferred format. Otherwise these use the Encode method. D must be able to decode the
// formats it encodes, as some formats have a different identifier or variant to the digest which was decoded.
type DigestOf[D algorithm.Decoder] struct {
	digest algorithm.Digest
}

// Encode decorates the algorithm.Digest Encode function.
func (d DigestOf[D]) Encode() string {
	if d.digest == nil {
		return ""
	}

	return d.digest.Encode()
}

// EncodeAs decorates the algorithm.Digest EncodeAs function.
func (d DigestOf[D]) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	if d.digest == nil {
		return "", ErrDigestNil
	}

	return d.digest.EncodeAs(format)
}

// Format implements [fmt.Formatter]. Every verb produces a redacted value so that the salt and key are not disclosed by
// formatting this value or a struct containing it. Use Encode to obtain the encoded digest.
func (d DigestOf[D]) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redact(d.digest))
}

// LogValue implements [slog.LogValuer]. The value is redacted in the same way as Format.
//
// This only applies when this is the value of an attribute. The [slog.JSONHandler] encodes anything containing it, such as a
// struct or slice, with the encoding/json package which includes the encoded digest. Implement [slog.LogValuer] on a type
// containing this if it's logged.
func (d DigestOf[D]) LogValue() slog.Value {
	return slog.StringValue(redact(d.digest))
}

// String decorates the algorithm.Digest String function. Unlike the output of the fmt package this is not redacted.
func (d DigestOf[D]) String() string {
	if d.digest == nil {
		return ""
	}

	return d.digest.String()
}

// MatchBytes decorates the algorithm.Digest MatchBytes function.
func (d *DigestOf[D]) MatchBytes(passwordBytes []byte) (match bool) {
	if d.digest == nil {
		return false
	}

	return d.digest.MatchBytes(passwordBytes)
}

// MatchAdvanced decorates the algorithm.Digest MatchAdvanced function.
func (d *DigestOf[D]) MatchAdvanced(password string) (match bool, err error) {
	if d.digest == nil {
		return false, ErrDigestNil
	}

	return d.digest.MatchAdvanced(password)
}

// MatchBytesAdvanced decorates the algorithm.Digest MatchBytesAdvanced function.
func (d *DigestOf[D]) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if d.digest == nil {
		return false, ErrDigestNil
	}

	return d.digest.MatchBytesAdvanced(passwordBytes)
}

// Match decorates the algorithm.Digest Match function.
func (d *DigestOf[D]) Match(password string) (match bool) {
	if d.digest == nil {
		return false
	}

	return d.digest.Match(password)
}

// Key returns the key which is the final result of this digest.
func (d *DigestOf[D]) Key() (key []byte) {
	if d.digest == nil {
		return nil
	}

	return d.digest.Key()
}

// Salt returns the salt used to generate this digest.
func (d *DigestOf[D]) Salt() (salt []byte) {
	if d.digest == nil {
		return nil
	}

	return d.digest.Salt()
}

// Describe decorates the algorithm.Digest Describe function. The algorithm.Description is empty if there is no
// algorithm.Digest.
func (d *DigestOf[D]) Describe() (description algorithm.Description) {
	if d.digest == nil {
		return algorithm.Description{}
	}

	return d.digest.Describe()
}

// WithOrigin returns a copy of this value with the encoded digest it was decoded from. It's only for internal use.
func (d *DigestOf[D]) WithOrigin(encoded origin.Encoded) algorithm.Digest {
	if d == nil || d.digest == nil {
		return d
	}

	return &DigestOf[D]{digest: origin.With(d.digest, string(encoded))}
}

// Unwrap returns the decorated algorithm.Digest. Implements algorithm.DigestUnwrapper.
func (d *DigestOf[D]) Unwrap() algorithm.Digest {
	if d == nil {
		return nil
	}

	return d.digest
}

// Value implements [driver.Valuer].
func (d DigestOf[D]) Value() (value driver.Value, err error) {
	if d.digest == nil {
		return "", nil
	}

	return valueWith[D](d.digest)
}

// Scan implements sql.Scanner.
func (d *DigestOf[D]) Scan(src any) (err error) {
	switch digest := src.(type) {
	case nil:
		return fmt.Errorf("invalid type for crypt.Digest: can't scan nil value into crypt.Digest: use crypt.NullDigest instead")
	case string:
		if d.digest, err = decodeWith[D](digest); err != nil {
			return err
		}

		return nil
	case []byte:
		if d.digest, err = decodeWith[D](string(digest)); err != nil {
			return err
		}

		return nil
	default:
		return fmt.Errorf("invalid type for crypt.Digest: can't scan %T into crypt.Digest", digest)
	}
}

// MarshalText implements [encoding.TextMarshaler].
func (d DigestOf[D]) MarshalText() (data []byte, err error) {
	if d.digest == nil {
		return []byte(""), nil
	}

	var encoded string

	if encoded, err = encodeWith[D](d.digest); err != nil {
		return nil, err
	}

	return []byte(encoded), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (d *DigestOf[D]) UnmarshalText(data []byte) (err error) {
	if len(data) == 0 {
		return fmt.Errorf("can't unmarhsal empty data to crypt.Digest")
	}

	var digest algorithm.Digest

	if digest, err = decodeWith[D](string(data)); err != nil {
		return err
	}

	d.digest = digest

	return nil
}

// MarshalBinary implements [encoding.BinaryMarshaler].
func (d DigestOf[D]) MarshalBinary() (data []byte, err error) {
	return d.MarshalText()
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler].
func (d *DigestOf[D]) UnmarshalBinary(data []byte) (err error) {
	return d.UnmarshalText(data)
}

// NullDigestOf is variation of DigestOf which accepts nulls.
type NullDigestOf[D algorithm.Decoder] struct {
	digest algorithm.Digest
}

// Encode decorates the algorithm.Digest Encode function.
func (d NullDigestOf[D]) Encode() string {
	if d.digest == nil {
		return ""
	}

	return d.digest.Encode()
}

// EncodeAs decorates the algorithm.Digest EncodeAs function.
func (d NullDigestOf[D]) EncodeAs(format algorithm.Format) (encodedDigest string, err error) {
	if d.digest == nil {
		return "", nil
	}

	return d.digest.EncodeAs(format)
}

// Format implements [fmt.Formatter]. Every verb produces a redacted value so that the salt and key are not disclosed by
// formatting this value or a struct containing it. Use Encode to obtain the encoded digest.
func (d NullDigestOf[D]) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, redact(d.digest))
}

// LogValue implements [slog.LogValuer]. The value is redacted in the same way as Format.
//
// This only applies when this is the value of an attribute. The [slog.JSONHandler] encodes anything containing it, such as a
// struct or slice, with the encoding/json package which includes the encoded digest. Implement [slog.LogValuer] on a type
// containing this if it's logged.
func (d NullDigestOf[D]) LogValue() slog.Value {
	return slog.StringValue(redact(d.digest))
}

// String decorates the algorithm.Digest String function. Unlike the output of the fmt package this is not redacted.
func (d NullDigestOf[D]) String() string {
	if d.digest == nil {
		return ""
	}

	return d.digest.String()
}

// Match decorates the algorithm.Digest Match function.
func (d *NullDigestOf[D]) Match(password string) (match bool) {
	if d.digest == nil {
		return false
	}

	return d.digest.Match(password)
}

// MatchBytes decorates the algorithm.Digest MatchBytes function.
func (d *NullDigestOf[D]) MatchBytes(passwordBytes []byte) (match bool) {
	if d.digest == nil {
		return false
	}

	return d.digest.MatchBytes(passwordBytes)
}

// MatchAdvanced decorates the algorithm.Digest MatchAdvanced function.
func (d *NullDigestOf[D]) MatchAdvanced(password string) (match bool, err error) {
	if d.digest == nil {
		return false, nil
	}

	return d.digest.MatchAdvanced(password)
}

// MatchBytesAdvanced decorates the algorithm.Digest MatchBytesAdvanced function.
func (d *NullDigestOf[D]) MatchBytesAdvanced(passwordBytes []byte) (match bool, err error) {
	if d.digest == nil {
		return false, nil
	}

	return d.digest.MatchBytesAdvanced(passwordBytes)
}

// Key returns the key which is the final result of this digest.
func (d *NullDigestOf[D]) Key() (key []byte) {
	if d.digest == nil {
		return nil
	}

	return d.digest.Key()
}

// Salt returns the salt used to generate this digest.
func (d *NullDigestOf[D]) Salt() (salt []byte) {
	if d.digest == nil {
		return nil
	}

	return d.digest.Salt()
}

// Describe decorates the algorithm.Digest Describe function. The algorithm.Description is empty if there is no
// algorithm.Digest.
func (d *NullDigestOf[D]) Describe() (description algorithm.Description) {
	if d.digest == nil {
		return algorithm.Description{}
	}

	return d.digest.Describe()
}

// WithOrigin returns a copy of this value with the encoded digest it was decoded from. It's only for internal use.
func (d *NullDigestOf[D]) WithOrigin(encoded origin.Encoded) algorithm.Digest {
	if d == nil || d.digest == nil {
		return d
	}

	return &NullDigestOf[D]{digest: origin.With(d.digest, string(encoded))}
}

// Unwrap returns the decorated algorithm.Digest. Implements algorithm.DigestUnwrapper.
func (d *NullDigestOf[D]) Unwrap() algorithm.Digest {
	if d == nil {
		return nil
	}

	return d.digest
}

// Value implements [driver.Valuer].
func (d NullDigestOf[D]) Value() (value driver.Value, err error) {
	if d.digest == nil {
		return nil, nil
	}

	return valueWith[D](d.digest)
}

// Scan implements sql.Scanner.
func (d *NullDigestOf[D]) Scan(src any) (err error) {
	switch digest := src.(type) {
	case nil:
		d.digest = nil

		return nil
	case string:
		if len(digest) == 0 {
			d.digest = nil

			return nil
		}

		if d.digest, err = decodeWith[D](digest); err != nil {
			return err
		}

		return nil
	case []byte:
		if len(digest) == 0 {
			d.digest = nil

			return nil
		}

		if d.digest, err = decodeWith[D](string(digest)); err != nil {
			return err
		}

		return nil
	default:
		return fmt.Errorf("invalid type for crypt.NullDigest: can't scan %T into crypt.NullDigest", digest)
	}
}

// MarshalText implements [encoding.TextMarshaler].
func (d NullDigestOf[D]) MarshalText() (data []byte, err error) {
	if d.digest == nil {
		return nil, nil
	}

	var encoded string

	if encoded, err = encodeWith[D](d.digest); err != nil {
		return nil, err
	}

	return []byte(encoded), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (d *NullDigestOf[D]) UnmarshalText(data []byte) (err error) {
	if len(data) == 0 {
		d.digest = nil

		return nil
	}

	var digest algorithm.Digest

	if digest, err = decodeWith[D](string(data)); err != nil {
		return err
	}

	d.digest = digest

	return nil
}

// MarshalBinary implements [encoding.BinaryMarshaler].
func (d NullDigestOf[D]) MarshalBinary() (data []byte, err error) {
	return d.MarshalText()
}

// UnmarshalBinary implements [encoding.BinaryUnmarshaler].
func (d *NullDigestOf[D]) UnmarshalBinary(data []byte) (err error) {
	return d.UnmarshalText(data)
}

func valueWith[D algorithm.Decoder](digest algorithm.Digest) (value driver.Value, err error) {
	var encoded string

	if encoded, err = encodeWith[D](digest); err != nil {
		return nil, err
	}

	return encoded, nil
}

func encodeWith[D algorithm.Decoder](digest algorithm.Digest) (encodedDigest string, err error) {
	var decoder D

	if format, ok := any(decoder).(algorithm.Format); ok {
		return digest.EncodeAs(format)
	}

	return digest.Encode(), nil
}

// decodeWith decodes with the zero value of D. The digest is always nil if there is an error, so a digest which the decoder
// rejected is never used even if the decoder returned it.
func decodeWith[D algorithm.Decoder](encodedDigest string) (digest algorithm.Digest, err error) {
	var decoder D

	if digest, err = decoder.Decode(encodedDigest); err != nil {
		return nil, err
	}

	return digest, nil
}

// redact returns a representation of the digest without the salt or key. It intentionally can't be decoded, so storing it
// by mistake results in an error rather than a digest which never matches.
func redact(digest algorithm.Digest) string {
	if digest == nil {
		return "<empty digest>"
	}

	return fmt.Sprintf("<redacted %s digest>", digest.Describe().Identifier)
}
