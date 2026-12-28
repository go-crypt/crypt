// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package crypt decodes, matches, creates and encodes password digests in the formats of crypt(3), PHC strings, LDAP and
// Cisco devices. The algorithms themselves are in [github.com/go-crypt/x].
//
// Each algorithm is a package in the algorithm directory, such as [github.com/go-crypt/crypt/algorithm/argon2]. It has a
// Hasher, which creates an [algorithm.Digest] from a password, and functions which register its decoders with a [Decoder].
//
// # Creating a digest
//
// The New function of each algorithm returns a Hasher. It takes functional options, whose names begin with With, as does
// the WithOptions method of the Hasher:
//
//	hasher, err := argon2.New(argon2.WithProfileRFC9106LowMemory())
//
//	digest, err := hasher.Hash("password")
//
//	encoded := digest.Encode()
//
// Most algorithms have WithVariant, which takes the Variant type of the package, WithVariantName, which takes a string,
// and WithIterations. Nearly every other option takes an int. A few take a uint32, as their maximum is more than an int
// can hold on a 32-bit architecture. Open an issue if you need one of these to take an int.
//
// The argon2id variant of argon2 is recommended for new digests.
//
// # Decoding and matching a digest
//
// It is strongly recommended to make a decoder of only the algorithms which you have chosen, with [NewDecoder] and the
// Register functions of the algorithms:
//
//	decoder := crypt.NewDecoder()
//
//	err := argon2.RegisterDecoderArgon2id(decoder)
//
//	digest, err := decoder.Decode(encoded)
//
//	match := digest.Match("password")
//
// [NewDefaultDecoder] has the algorithms which are recommended, and [NewDecoderAll] also has those which are only for
// compatibility. What these two have can change in any release. [Decode], [CheckPassword] and the [Digest] and
// [NullDigest] types use the former.
//
// [CheckPassword] decodes and matches in one step, which is useful when a user provides the digest, such as in a command.
// To match several passwords with the same digest, keep the [algorithm.Digest] instead.
//
// # Digests from an untrusted source
//
// The cost parameters are part of an encoded digest, so whoever provides one also decides how much memory and time it
// takes to match a password with it. When digests are from another system, use [Decoder.DecodeWithPolicy] with a [Policy]
// to limit these. A digest is rejected if no rule applies to it, or if it has a cost parameter which the rule has no limit
// for.
//
// # Storing a digest
//
// [Digest] and [NullDigest] can be fields of a type which is stored in a database or marshaled. They always use the global
// decoder, which has no policy. To use a decoder of your own, define a type for it, and use [DigestOf] or [NullDigestOf]
// with it. The decoder is part of the type, so it's used wherever the value is nested:
//
//	type ImportDecoder struct{}
//
//	func (ImportDecoder) Decode(encodedDigest string) (algorithm.Digest, error) {
//		return decoder.DecodeWithPolicy(encodedDigest, policy)
//	}
//
//	type ImportRequest struct {
//		Password crypt.DigestOf[ImportDecoder] `json:"password"`
//	}
//
// These types are redacted when they're formatted with the fmt package or logged with the log/slog package. Use the Encode
// method to get the encoded digest.
//
// The JSON handler of the log/slog package encodes a struct or slice in the same way as it's stored, which includes the
// encoded digest. A type which contains one of these types must implement [log/slog.LogValuer] if it's logged:
//
//	func (u User) LogValue() slog.Value {
//		return slog.GroupValue(slog.String("name", u.Name), slog.Any("password", u.Password))
//	}
//
// # Choosing the format
//
// The Encode method of a digest returns exactly what it was decoded from. To convert it, use [Encode] with the formats
// which you prefer. The first one which the algorithm supports is used:
//
//	encoded, err := crypt.Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
//
// The formats are:
//
//   - [algorithm.FormatOriginal] is exactly what was decoded, the same as Encode.
//   - [algorithm.FormatCanonical] is what a hasher produces, which every algorithm supports.
//   - [algorithm.FormatPHC] is the [PHC string format].
//   - [algorithm.FormatMCF] is the [Modular Crypt Format].
//   - [algorithm.FormatLDAP] is the LDAP format, such as {CRYPT}, {ARGON2} or {SSHA}.
//   - FormatCiscoType8 and FormatCiscoASA of the pbkdf2 package, and FormatCiscoType9 of the scrypt package, are those of
//     Cisco, if the digest is compatible with them.
//
// The error wraps [algorithm.ErrFormatUnsupported] if none of the formats are supported. Implement [algorithm.Format], or
// use [algorithm.FormatFunc], to add a format.
//
// To use a format for every value which is stored or marshaled, add an Encode method to the decoder type of a [DigestOf] or
// [NullDigestOf]:
//
//	func (ImportDecoder) Encode(digest algorithm.Digest) (string, error) {
//		return crypt.Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
//	}
//
// # Upgrading a digest
//
// Every hasher implements [algorithm.RehashChecker]. Its NeedsRehash method reports whether a digest has another
// algorithm, variant or parameters than those of the hasher, without hashing anything. Use it after a password matched, as
// that is when the password is known and a new digest can be stored:
//
//	if digest.Match(password) && hasher.NeedsRehash(digest) {
//		digest, err = hasher.Hash(password)
//	}
//
// # LDAP
//
// The userPassword schemes of [RFC 2307] are converted, or decoded by the ldap package. Their names are not case
// sensitive.
//
//   - {MD5}, {SHA}, {SHA256}, {SHA384} and {SHA512} are the ldap algorithm without a salt.
//   - {SMD5}, {SSHA}, {SSHA256}, {SSHA384} and {SSHA512} are the ldap algorithm with a salt.
//   - {CRYPT}, {ARGON2}, {PBKDF2} and those such as {PBKDF2-SHA256} are the algorithm of the digest after the prefix is
//     converted.
//   - {CLEARTEXT} is the plaintext algorithm.
//
// # Cisco
//
// The digests of Cisco devices are existing algorithms, most of them with another encoding. They're converted when they are
// decoded, so the decoder of that algorithm must be registered.
//
//   - Type 5, $1$, is md5crypt. It isn't converted.
//   - Type 8, $8$, is PBKDF2 with SHA256 and 20000 iterations.
//   - Type 9, $9$, is scrypt with an ln of 14, an r of 1 and a p of 1.
//   - Type 10, $6$, is SHA-crypt with SHA512. It isn't converted.
//   - ASA, $sha512$, is PBKDF2 with SHA512.
//
// The parameters of type 8 and type 9 are fixed, and weaker than is recommended now.
//
// The digest is converted before the decoder for its identifier is chosen. If you have a decoder of your own for one of
// these, also register its prefix with [Decoder.RegisterDecodePrefix], such as $8$. It then gets the digest unchanged,
// except that the {CRYPT} prefix of LDAP is removed.
//
// # Adapted Base64
//
// Many formats have the salt or the key in an adapted form of Base64. This is the standard encoding of [RFC 4648 section 4]
// without padding, and with a . instead of each +.
//
// [PHC string format]: https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md
// [Modular Crypt Format]: https://passlib.readthedocs.io/en/stable/modular_crypt_format.html
// [RFC 2307]: https://datatracker.ietf.org/doc/html/rfc2307
// [RFC 4648 section 4]: https://datatracker.ietf.org/doc/html/rfc4648#section-4
package crypt
