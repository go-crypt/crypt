# crypt

[![Go Reference](https://godoc.org/github.com/go-crypt/crypt?status.svg)](https://godoc.org/github.com/go-crypt/crypt)
[![Go Report Card](https://goreportcard.com/badge/github.com/go-crypt/crypt)](https://goreportcard.com/report/github.com/go-crypt/crypt)
[![Version](https://img.shields.io/github/release/go-crypt/crypt.svg)](https://github.com/go-crypt/crypt/releases)
![Go version](https://img.shields.io/badge/Go-1.25-brightgreen.svg)
[![codecov](https://codecov.io/github/go-crypt/crypt/graph/badge.svg?token=P1FN91DTLE)](https://codecov.io/github/go-crypt/crypt)
![License](https://img.shields.io/github/license/go-crypt/crypt?logo=apache&color=blue)

<p align="center">
  <img src="./static/logo.png" alt="Logo" width="500"/>
</p>

Password Hashing / Digest / Crypt library.

## Intent

This library aims to provide a convenient layer over the go password hashing crypto functions.

## Tasks

A list of tasks that need to be accomplished are listed in the  
[General Project](https://github.com/orgs/go-crypt/projects/1).

## Algorithms

### Supported

|                                  Algorithm                                   |               Variants               |                                         Identifiers                                         |
|:----------------------------------------------------------------------------:|:------------------------------------:|:-------------------------------------------------------------------------------------------:|
|            [Argon2](https://www.rfc-editor.org/rfc/rfc9106.html)             |      Argon2id, Argon2i, Argon2d      |                              `argon2id`, `argon2i`, `argon2d`                               |
|          [SHA-crypt](https://www.akkadia.org/drepper/SHA-crypt.txt)          |            SHA256, SHA512            |                                          `5`, `6`                                           |
|                                    PBKDF2                                    | SHA1, SHA224, SHA256, SHA384, SHA512 | `pbkdf2`, `pbkdf2-sha1`, `pbkdf2-sha224`, `pbkdf2-sha256`, `pbkdf2-sha384`, `pbkdf2-sha512` |
|  [bcrypt](https://www.usenix.org/legacy/event/usenix99/provos/provos_html/)  |        bcrypt, bcrypt-sha256         |                        `2`, `2a`, `2b`, `2x`, `2y`,  `bcrypt-sha256`                        |
|            [scrypt](https://www.rfc-editor.org/rfc/rfc7914.html)             |   scrypt, yescrypt, gost-yescrypt    |                                     `scrypt`, `y`, `gy`                                     |
|                                   md5crypt                                   |            standard, sun             |                                         `1`, `md5`                                          |
|                                  sha1crypt                                   |               standard               |                                           `sha1`                                            |
|                                [LDAP](#ldap)                                 | salted and unsalted MD5, SHA1, SHA2  |                                      see [LDAP](#ldap)                                      |
|                       [PlainText](#plain-text-format)                        |          plaintext, base64           |                                    `plaintext`, `base64`                                    |

#### Plain Text Format

In addition to the standard crypt functions we also support a plain text storage format which has a regular plain text
variant and a Base64 format (for storage, not security).

The [PHC string format] we decided to use is as follows:

```
$<id>$<data>
```

Where `id` is either `plaintext` or `base64`, and `data` is either the password string or the
[Base64 (Adapted)](#base64-adapted) encoded string.

#### Unversioned bcrypt

The original version of bcrypt which has the `2` identifier doesn't separate the repetitions of a password, so the digest of
`passwordpassword` also matches `password`. For this reason it's not in the default decoder, and must be registered with
`bcrypt.RegisterDecoderUnversioned` if it's required. Digests of this version should be upgraded after a successful match.

#### PBKDF2

The canonical format is the one used by [Passlib] i.e. `$pbkdf2-sha256$310000$<salt>$<key>` with the
[Base64 (Adapted)](#base64-adapted) encoding. The [PHC string format] with parameters i.e.
`$pbkdf2-sha256$i=310000,l=32$<salt>$<key>` with the standard Base64 encoding without padding is also supported, where
the `l` parameter is optional when decoding.

#### LDAP

The [RFC2307](https://www.rfc-editor.org/rfc/rfc2307.html) `userPassword` schemes are supported by the `ldap` algorithm.
These are a single iteration of a general purpose hash function, so they're only intended for compatibility with existing
systems and are not in the default decoder. The names of the schemes are not case sensitive.

|                           Scheme                            |                        Algorithm                         |
|:-----------------------------------------------------------:|:--------------------------------------------------------:|
|    `{MD5}`, `{SHA}`, `{SHA256}`, `{SHA384}`, `{SHA512}`     |                  `ldap` without a salt                   |
|  `{SMD5}`, `{SSHA}`, `{SSHA256}`, `{SSHA384}`, `{SSHA512}`  |                    `ldap` with a salt                    |
| `{CRYPT}`, `{ARGON2}`, `{PBKDF2}`, `{PBKDF2-SHA256}`, etc.  |   the relevant algorithm after the prefix is converted   |
|                        `{CLEARTEXT}`                        |                       `plaintext`                        |

#### Cisco

The Cisco digests are existing algorithms, most of which have a different encoding. These are converted when they are
decoded, so the decoder for the relevant algorithm must be registered.

|  Type   |        Format        |                    Algorithm                    |
|:-------:|:--------------------:|:-----------------------------------------------:|
|    5    |        `$1$`         |              md5crypt (no conversion)           |
|    8    |        `$8$`         |     PBKDF2 with SHA256 and 20000 iterations     |
|    9    |        `$9$`         |        scrypt with `ln=14`, `r=1`, `p=1`        |
|   10    |        `$6$`         |          SHA-crypt SHA512 (no conversion)       |
|   ASA   |      `$sha512$`      |               PBKDF2 with SHA512                |

The type 8 and type 9 parameters are fixed and are weaker than current recommendations.

The conversion happens before the decoder for the identifier is chosen. If you have your own decoder for one of these, then
also register the format with `RegisterDecodePrefix`, for example `$8$`, and it will receive the digest
unchanged, except that the LDAP `{CRYPT}` prefix is removed.

#### bcrypt-sha256

This algorithm was thought of by the developers of [Passlib]. It circumvents the issue in bcrypt where the maximum
password length is effectively 72 bytes by passing the password via a HMAC-SHA-256 function which uses the salt bytes as
the key.

*__Note:__ Only bcrypt-sha256 version 2 which uses the [PHC string format] and passes the password through
a HMAC-SHA-256 function the salt as the key is supported. The bcrypt-sha256 version 1 which uses the 
[Modular Crypt Format] and only passes the password via a SHA-256 sum function not supported at all.*

[Passlib]: https://passlib.readthedocs.io/en/stable/
[PHC string format]: https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md
[Modular Crypt Format]: https://passlib.readthedocs.io/en/stable/modular_crypt_format.html

### Possible Future Support

|    Algorithm    |                       Reasoning                       |
|:---------------:|:-----------------------------------------------------:|
| Type 7 (cisco)  | Explicit Backwards Compatibility and Interoperability |

## Base64 (Adapted)

Many password storage formats use Base64 with an Adapted charset to store the bytes of the salt or hash key. This uses
the standard Base64 encoding without padding as per [RFC4648 section 4] but replaces the `+` chars with a `.`.

[RFC4648 section 4]: https://datatracker.ietf.org/doc/html/rfc4648#section-4

## Installation

Use `go get` to add this module to your project with `go get github.com/go-crypt/crypt`.

### Requirements

- go 1.25+

## Usage

The following examples show how easy it is to interact with the argon2 algorithm. Most other algorithm implementations
are relatively similar.

### Functional Options Pattern

The `algorithm.Hasher` implementations use a functional options pattern. This pattern is accessible via the `New`
function in each algorithm package or via a receiver function of the individual `algorithm.Hasher` implementation called
`WithOptions`.

Most algorithm implementations have at least the following functional option signatures:
- `WithVariant(variant Variant) Opt`
- `WithVariantName(identifier string) Opt`
- `WithIterations(iterations int) Opt`

With the exception of `WithVariantName` which takes a string, and `WithVariant` which takes a `Variant` type (which is
technically a int), nearly every functional option takes a single `int`. There are a few functional options which take
a single `uint32` where the maximum value exceeds the maximum value for an untyped int on 32bit architectures.

If the `uint32` methods are an issue for anyone using this module we suggest opening an issue and describing why and we'll
consider adding another functional option which takes an `int`.

### Creating a Decoder

While several convenience functions exist for building password decoders and checking individual passwords it is 
*__STRONGLY RECOMMENDED__* that users implementing this library explicitly create a decoder that fits their particular
use case after sufficiently researching each algorithm and their benefits. At the time of this writing we strongly
recommend the `argon2id` variant of `argon2`.

This can be done via the `crypt.NewDecoder` function as shown below.

```go
package main

import (
    "fmt"

    "github.com/go-crypt/crypt"
    "github.com/go-crypt/crypt/algorithm"
    "github.com/go-crypt/crypt/algorithm/argon2"
)

func main() {
    var (
        decoder *crypt.Decoder
        err    error
        digest algorithm.Digest
    )
    
    if decoder, err = NewDecoderArgon2idOnly(); err != nil {
        panic(err)
    }
    
    if digest, err = decoder.Decode("$argon2id$v=19$m=2097152,t=1,p=4$BjVeoTI4ntTQc0WkFQdLWg$OAUnkkyx5STI0Ixl+OSpv4JnI6J1TYWKuCuvIbUGHTY"); err != nil {
        panic(err)
    }

    fmt.Printf("Digest Matches Password 'example': %t\n", digest.Match("example"))
    fmt.Printf("Digest Matches Password 'invalid': %t\n", digest.Match("invalid"))
}


// NewDecoderArgon2idOnly returns a decoder which can only decode argon2id encoded digests.
func NewDecoderArgon2idOnly() (decoder *crypt.Decoder, err error) {
    decoder = crypt.NewDecoder()

    if err = argon2.RegisterDecoderArgon2id(decoder); err != nil {
        return nil, err
    }
    
    return decoder, nil
}
```
### Decoding a Password and Validating It

This method of checking passwords is recommended if you have a database of hashes which are going to live in memory. The
`crypt.Digest` and `crypt.NullDigest` types provide helpful interface implementations to simplify Marshal/Unmarshal and
database operations.

```go
package main

import (
    "fmt"

    "github.com/go-crypt/crypt"
    "github.com/go-crypt/crypt/algorithm"
)

func main() {
    var (
        decoder *crypt.Decoder
        err error
        digest algorithm.Digest
    )
    
    if decoder, err = crypt.NewDefaultDecoder(); err != nil {
        panic(err)
    }
    
    if digest, err = decoder.Decode("$argon2id$v=19$m=2097152,t=1,p=4$BjVeoTI4ntTQc0WkFQdLWg$OAUnkkyx5STI0Ixl+OSpv4JnI6J1TYWKuCuvIbUGHTY"); err != nil {
        panic(err)
    }
    
    fmt.Printf("Digest Matches Password 'example': %t\n", digest.Match("example"))
    fmt.Printf("Digest Matches Password 'invalid': %t\n", digest.Match("invalid"))
}
```

### Decoding a Digest from an Untrusted Source

The cost parameters are part of an encoded digest, so whoever provides one also decides how much memory and time it takes
to check a password against it. When importing digests from another system use the `DecodeWithPolicy` method to limit
these. A digest is rejected if no rule applies to it, or if it has a cost parameter which the rule has no limit for.

The limits below are only an example and should be adjusted for your particular use case.

```go
package main

import (
    "errors"
    "fmt"

    "github.com/go-crypt/crypt"
    "github.com/go-crypt/crypt/algorithm"
    "github.com/go-crypt/crypt/algorithm/argon2"
)

func main() {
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

    fmt.Printf("Digest Rejected By Policy: %t\n", errors.Is(err, crypt.ErrDigestPolicy))
}
```

#### Decoding from JSON or a Database

The `crypt.Digest` and `crypt.NullDigest` types always use the global decoder, which has no policy. Use `crypt.DigestOf`
or `crypt.NullDigestOf` with your own decoder type to apply one. The decoder is part of the type, so it's used wherever
the value is nested. The following uses a `decoder` and `policy` created as above at the package level.

```go
type ImportDecoder struct{}

func (ImportDecoder) Decode(encodedDigest string) (algorithm.Digest, error) {
    return decoder.DecodeWithPolicy(encodedDigest, policy)
}

type ImportRequest struct {
    Password crypt.DigestOf[ImportDecoder] `json:"password"`
}
```

These types are redacted when formatted with the `fmt` package or logged with the `log/slog` package. Use the `Encode`
method to obtain the encoded digest.

The JSON handler of the `log/slog` package encodes a struct or slice in the same way as it's stored, which includes the
encoded digest. If you log a type which contains one of these types it must implement `slog.LogValuer`:

```go
func (u User) LogValue() slog.Value {
    return slog.GroupValue(slog.String("name", u.Name), slog.Any("password", u.Password))
}
```

### Choosing the Format a Digest Is Encoded In

The `Encode` method returns exactly what the digest was decoded from. To convert it use `crypt.Encode` with the formats
you prefer, where the first one the algorithm supports is used.

```go
// Use the PHC string format if the algorithm has one, otherwise use the canonical format.
encoded, err := crypt.Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
```

|          Format             |                               Result                                |
|:---------------------------:|:-------------------------------------------------------------------:|
| `algorithm.FormatOriginal`  |          exactly what was decoded, the same as `Encode`             |
| `algorithm.FormatCanonical` |      what a hasher produces, which every algorithm supports         |
|    `algorithm.FormatPHC`    |                      the [PHC string format]                        |
|    `algorithm.FormatMCF`    |                     the [Modular Crypt Format]                      |
|   `algorithm.FormatLDAP`    | the [LDAP](#ldap) format i.e. `{CRYPT}`, `{ARGON2}`, or `{SSHA}`    |
| `pbkdf2.FormatCiscoType8`   |        the [Cisco](#cisco) type 8 format, if it's compatible        |
| `pbkdf2.FormatCiscoASA`     |         the [Cisco](#cisco) ASA format, if it's compatible          |
| `scrypt.FormatCiscoType9`   |        the [Cisco](#cisco) type 9 format, if it's compatible        |

An error which wraps `algorithm.ErrFormatUnsupported` is returned if none of the formats are supported. A specialized format
can be added by implementing the `algorithm.Format` interface, or with a function:

```go
// The scheme Dovecot uses for bcrypt.
var FormatDovecotBcrypt = algorithm.FormatFunc(func(digest algorithm.Digest) (string, error) {
    if digest.Describe().Algorithm != bcrypt.AlgName {
        return "", algorithm.ErrFormatUnsupported
    }

    encoded, err := digest.EncodeAs(algorithm.FormatMCF)
    if err != nil {
        return "", err
    }

    return "{BLF-CRYPT}" + encoded, nil
})
```

To apply this to every value which is stored in a database or marshaled, add an `Encode` method to the decoder type of a
`crypt.DigestOf` or `crypt.NullDigestOf`:

```go
func (ImportDecoder) Encode(digest algorithm.Digest) (string, error) {
    return crypt.Encode(digest, algorithm.FormatPHC, algorithm.FormatCanonical)
}
```

### Checking a Password Against a Hash

This method of checking passwords is quick and dirty and most useful when users are providing the hash as the input such
as in situations where you are allowing them to check a password themselves via a CLI or otherwise.

```go
package main

import (
    "fmt"

    "github.com/go-crypt/crypt"
)

func main() {
    var (
        valid bool
        err error
    )
    
    if valid, err = crypt.CheckPassword("example","$argon2id$v=19$m=2097152,t=1,p=4$BjVeoTI4ntTQc0WkFQdLWg$OAUnkkyx5STI0Ixl+OSpv4JnI6J1TYWKuCuvIbUGHTY"); err != nil {
        panic(err)
    }
    
    fmt.Printf("Digest Matches Password 'example': %t\n", valid)

    if valid, err = crypt.CheckPassword("invalid","$argon2id$v=19$m=2097152,t=1,p=4$BjVeoTI4ntTQc0WkFQdLWg$OAUnkkyx5STI0Ixl+OSpv4JnI6J1TYWKuCuvIbUGHTY"); err != nil {
        panic(err)
    }

    fmt.Printf("Digest Matches Password 'invalid': %t\n", valid)
}
```

### Generating an Encoded Digest from a Password

```go
package main

import (
    "fmt"

    "github.com/go-crypt/crypt/algorithm"
    "github.com/go-crypt/crypt/algorithm/argon2"
)

func main() {
    var (
        hasher *argon2.Hasher
        err error
        digest algorithm.Digest
    )
    
    if hasher, err = argon2.New(
        argon2.WithProfileRFC9106LowMemory(),
    ); err != nil {
        panic(err)
    }

    if digest, err = hasher.Hash("example"); err != nil {
        panic(err)
    }
    
    fmt.Printf("Encoded Digest With Password 'example': %s\n", digest.Encode())
}
```

### Upgrading a Digest After a Successful Match

Every hasher implements `algorithm.RehashChecker`. The `NeedsRehash` method reports if a digest was produced with a
different algorithm, variant, or parameters than the hasher is configured with, without performing any hashing. This
allows upgrading stored digests at the moment a valid password is provided.

```go
package main

import (
    "fmt"

    "github.com/go-crypt/crypt"
    "github.com/go-crypt/crypt/algorithm"
    "github.com/go-crypt/crypt/algorithm/argon2"
)

func main() {
    var (
        hasher *argon2.Hasher
        digest algorithm.Digest
        err    error
    )

    if hasher, err = argon2.New(
        argon2.WithProfileRFC9106LowMemory(),
    ); err != nil {
        panic(err)
    }

    if digest, err = crypt.Decode("$6$nrdRQcQ65PgwBIAy$6EXCj7uGtr1oCevz0RitIHOVp.Wlngmm.0saij4wuYGEFZBXnEwP0Huga4XOe5qWu0vcMF2lCs3n0IFNKLP781"); err != nil {
        panic(err)
    }

    if digest.Match("example") && hasher.NeedsRehash(digest) {
        if digest, err = hasher.Hash("example"); err != nil {
            panic(err)
        }

        fmt.Printf("Upgraded Encoded Digest: %s\n", digest.Encode())
    }
}
```
