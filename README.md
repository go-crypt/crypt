<!--
SPDX-FileCopyrightText: 2022 The go-crypt Authors

SPDX-License-Identifier: MIT
-->

# Password Hashing and Digests (crypt)

<p align="center">
  <a href="https://pkg.go.dev/github.com/go-crypt/crypt"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Reference" src="https://shieldcn.dev/badge/go-reference-blue.svg?logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/crypt/actions/workflows/go.yml"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-crypt%2Fcrypt%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=dark&size=sm&variant=outline"><img alt="Build" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Factions%2Fworkflow%2Fstatus%2Fgo-crypt%2Fcrypt%2Fgo.yml.json%3Fbranch%3Dmaster&query=%24.message&label=build&logo=githubactions&logoColor=%232088ff&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/crypt/tags"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-crypt%2Fcrypt.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=dark&size=sm&variant=outline"><img alt="GitHub Tag" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fv%2Ftag%2Fgo-crypt%2Fcrypt.json%3Fsort%3Dsemver&query=%24.message&label=tag&logo=github&logoColor=%23181717&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://github.com/go-crypt/crypt/blob/master/go.mod"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=dark&size=sm&variant=outline"><img alt="Go Version" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fgithub%2Fgo-mod%2Fgo-version%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=go&logo=go&logoColor=%2300add8&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://codecov.io/gh/go-crypt/crypt"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=dark&size=sm&variant=outline"><img alt="Codecov" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fcodecov%2Fc%2Fgithub%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=coverage&logo=codecov&logoColor=%23f01f7a&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/go-crypt/crypt"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=dark&size=sm&variant=outline"><img alt="OpenSSF Scorecard" src="https://shieldcn.dev/badge/dynamic/json.svg?url=https%3A%2F%2Fimg.shields.io%2Fossf-scorecard%2Fgithub.com%2Fgo-crypt%2Fcrypt.json&query=%24.message&label=openssf%20scorecard&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyMzAgMjMwIiBmaWxsLXJ1bGU9ImV2ZW5vZGQiPjxwYXRoIGQ9Ik0xMTgsMiAxMzIsMiAxNDUsNyAxNTYsMTcgMTYzLDM0IDE2MSw1MiAxNDUsNzcgMTM0LDEwNCAxMjksMTIzIDEzNCwxMjUgMTQ2LDEzOSAxNTksMTQxIDE2MywxMzYgMTY2LDEzNiAxODEsMTQ4IDE5NCwxNTMgMjEyLDE1MyAyMTYsMTUxIDIyMSwxNTMgMjI3LDE4NyAyMjUsMjI5IDI3LDIyOSAyNywyMjQgMzUsMjE2IDI0LDE5NCAyNCwxODUgMjcsMTc5IDU0LDE1MCA3MCwxMzkgODMsMTM0IDg2LDEyNSA5OCwxMTggMTAyLDEwNyAxMjAsNzggMTEyLDc1IDg2LDgyIDYxLDgyIDU2LDc4IDU2LDc1IDYzLDY2IDg4LDQ0IDg4LDMxIDk1LDE2IDEwNSw3IDExOCwyWiIvPjwvc3ZnPg%3D%3D&logoColor=%230f3b63&mode=light&size=sm&variant=outline"></picture></a>
  <a href="https://opensource.org/license/mit"><picture><source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/github/go-crypt/crypt/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=dark&size=sm&variant=outline"><img alt="License" src="https://shieldcn.dev/github/go-crypt/crypt/license.svg?logo=opensourceinitiative&logoColor=%233da639&mode=light&size=sm&variant=outline"></picture></a>
</p>

<p align="center">
  <img src=".github/assets/gopher.svg" alt="A Go gopher with a chef's hat in front of a shield, shaking salt over a password which comes out as a scrambled digest" width="280">
</p>

This library creates, encodes, decodes and matches password digests in Go, in the formats of crypt(3),
[PHC strings](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md), LDAP and Cisco devices. For new
passwords we recommend argon2id, which [RFC 9106](https://datatracker.ietf.org/doc/html/rfc9106) specifies.

It is a layer over the algorithms of the standard library and [go-crypt/x](https://github.com/go-crypt/x), which in turn
needs `golang.org/x/sys`, and uses testify in its tests. The choice of the algorithms and of their parameters, and the
storage of the digests, are left to the application.

## Installation

```shell
go get github.com/go-crypt/crypt
```

The API may change until v1.0.0: before then a minor version, such as v0.15.0, may have breaking changes.

## Usage

### Create a digest

```go
hasher, err := argon2.New(argon2.WithProfileRFC9106LowMemory())

digest, err := hasher.Hash("example")

encoded := digest.Encode()
```

### Match a password

Make a decoder of only the algorithms which you have chosen:

```go
decoder := crypt.NewDecoder()

err := argon2.RegisterDecoderArgon2id(decoder)

digest, err := decoder.Decode(encoded)

match := digest.Match("example")
```

### Upgrade a digest

After a password matched, replace a digest which has another algorithm or other parameters than you now use:

```go
if digest.Match(password) && hasher.NeedsRehash(digest) {
	digest, err = hasher.Hash(password)
}
```

## Documentation

The official documentation of this library is its
[Go package documentation](https://pkg.go.dev/github.com/go-crypt/crypt). This README is only an overview.

| Subject                                                   | Package                                                                                                     |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Creating a digest, and the options of the algorithms      | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Creating_a_digest)                               |
| Choosing which digests are decoded                        | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Decoding_and_matching_a_digest)                  |
| Limiting the cost of digests from others                  | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Digests_from_an_untrusted_source)                |
| Databases, JSON and logs                                  | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Storing_a_digest)                                |
| Converting a digest to another format, or one of your own | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Choosing_the_format)                             |
| Upgrading digests                                         | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Upgrading_a_digest)                              |
| LDAP schemes                                              | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-LDAP)                                            |
| Cisco types                                               | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Cisco)                                           |
| The encoding of salts and keys                            | [`crypt`](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Adapted_Base64)                                  |
| Unversioned bcrypt digests, and bcrypt-sha256             | [`algorithm/bcrypt`](https://pkg.go.dev/github.com/go-crypt/crypt/algorithm/bcrypt#hdr-Unversioned_digests) |
| The formats of PBKDF2                                     | [`algorithm/pbkdf2`](https://pkg.go.dev/github.com/go-crypt/crypt/algorithm/pbkdf2#hdr-Formats)             |
| The format of plain text                                  | [`algorithm/plaintext`](https://pkg.go.dev/github.com/go-crypt/crypt/algorithm/plaintext#hdr-Format)        |

The package documentation has [examples](https://pkg.go.dev/github.com/go-crypt/crypt#pkg-examples) of most of these.

## Security

- Whoever provides an encoded digest decides how much memory and time it takes to match a password with it. Use
  `DecodeWithPolicy` for digests from an untrusted source.
- `NewDefaultDecoder`, `Decode`, `CheckPassword`, `Digest` and `NullDigest` accept every algorithm which is on by
  default, and what these are can change in any release. Use `NewDecoder` and `DigestOf` to choose them yourself.
- `Digest` and `NullDigest` are redacted when they are formatted or logged, except by the JSON handler of `log/slog` in
  a struct or slice. See [Storing a digest](https://pkg.go.dev/github.com/go-crypt/crypt#hdr-Storing_a_digest).
- The algorithms which are not on by default are only for compatibility. Upgrade their digests after a password matched.

## Go Version Support Policy

This library officially supports only the versions of go listed below. Other versions of go are not supported and are
not tested. This rule applies at the time of a published release.

- go 1.27
- go 1.26

This library is intended to be used with [Go Toolchains](https://go.dev/doc/toolchain) as indicated by the `toolchain`
directive in the `go.mod`. Go's own [compatibility promise](https://go.dev/doc/go1compat) usually makes upgrading the
toolchain painless.

This library handles a critical element of security in dependent projects, so we prefer security over backwards
compatibility wherever the two conflict.

## Feature Support

Legend: ✅ supported, 🟡 partially supported, ❌ not supported.

### Algorithms

The decoders of those which are on by default are in `NewDefaultDecoder`. The others are in `NewDecoderAll`, or can be
registered with a decoder of your own.

| Specification                                                                                 | Status | Identifiers                                                                                 | Default | Notes                                                                              |
| --------------------------------------------------------------------------------------------- | :----: | ------------------------------------------------------------------------------------------- | :-----: | ---------------------------------------------------------------------------------- |
| [RFC 9106: Argon2](https://datatracker.ietf.org/doc/html/rfc9106)                             |   🟡   | `argon2id`, `argon2i`, `argon2d`                                                            |   Yes   | Version 1.3, without the optional secret value and associated data                 |
| [RFC 7914: scrypt](https://datatracker.ietf.org/doc/html/rfc7914)                             |   ✅   | `scrypt`                                                                                    |   Yes   |                                                                                    |
| [yescrypt](https://www.openwall.com/yescrypt/)                                                |   🟡   | `y`                                                                                         |   Yes   | Only the default flags, and without the optional parameters `p`, `t`, `g` and NROM |
| [gost-yescrypt](https://github.com/besser82/libxcrypt)                                        |   🟡   | `gy`                                                                                        |   Yes   | As for yescrypt                                                                    |
| [bcrypt](https://www.usenix.org/legacy/event/usenix99/provos/provos_html/)                    |   ✅   | `2a`, `2b`, `2x`, `2y`, `2`                                                                 |   Yes   | `2` is not on by default                                                           |
| [bcrypt-sha256](https://passlib.readthedocs.io/en/stable/lib/passlib.hash.bcrypt_sha256.html) |   🟡   | `bcrypt-sha256`                                                                             |   Yes   | Version 2 only                                                                     |
| [RFC 8018: PBKDF2](https://datatracker.ietf.org/doc/html/rfc8018#section-5.2)                 |   ✅   | `pbkdf2`, `pbkdf2-sha1`, `pbkdf2-sha224`, `pbkdf2-sha256`, `pbkdf2-sha384`, `pbkdf2-sha512` |   Yes   | `pbkdf2` is SHA1                                                                   |
| [SHA-crypt](https://www.akkadia.org/drepper/SHA-crypt.txt)                                    |   ✅   | `5`, `6`                                                                                    |   Yes   | SHA256 and SHA512                                                                  |
| [md5crypt](https://passlib.readthedocs.io/en/stable/lib/passlib.hash.md5_crypt.html)          |   ✅   | `1`                                                                                         |   No    |                                                                                    |
| [Sun md5crypt](https://passlib.readthedocs.io/en/stable/lib/passlib.hash.sun_md5_crypt.html)  |   ✅   | `md5`                                                                                       |   No    |                                                                                    |
| [sha1crypt](https://passlib.readthedocs.io/en/stable/lib/passlib.hash.sha1_crypt.html)        |   ✅   | `sha1`                                                                                      |   No    |                                                                                    |
| Plain text                                                                                    |   ✅   | `plaintext`, `base64`                                                                       |   No    | A format of this library, for passwords which were not hashed before               |

### Formats

| Specification                                                                              | Status | Notes                                                                                                                                                                 |
| ------------------------------------------------------------------------------------------ | :----: | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [PHC string format](https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md) |   🟡   | For argon2, scrypt, PBKDF2 and bcrypt-sha256. PBKDF2 has another format by default. Plain text has one based on it                                                    |
| [Modular Crypt Format](https://passlib.readthedocs.io/en/stable/modular_crypt_format.html) |   ✅   | For the algorithms which have one                                                                                                                                     |
| [RFC 2307: LDAP](https://datatracker.ietf.org/doc/html/rfc2307)                            |   ✅   | The schemes `{MD5}`, `{SMD5}`, `{SHA}` and `{SSHA}` are not on by default, nor are those with SHA256, SHA384 and SHA512. `{CRYPT}` needs the decoder of its algorithm |
| Cisco types 5, 8, 9 and 10, and ASA                                                        |   ✅   | Each needs the decoder of its algorithm. That of type 5, md5crypt, is not on by default                                                                               |

### Not Yet Supported: Published

| Specification                                                                              | Status | Notes                          |
| ------------------------------------------------------------------------------------------ | :----: | ------------------------------ |
| [Cisco type 7](https://passlib.readthedocs.io/en/stable/lib/passlib.hash.cisco_type7.html) |   ❌   | May be added for compatibility |

## Development

- `scripts/lint.sh` runs the linters.
- `go test ./...` runs the tests.
- What is planned is in the [General Project](https://github.com/orgs/go-crypt/projects/1).

## License

[MIT](LICENSE)

## Thanks

The mascot is based on the Go gopher, designed by [Renée French](https://reneefrench.blogspot.com/) and licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
