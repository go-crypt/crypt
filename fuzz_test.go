// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"strings"
	"testing"

	"github.com/go-crypt/crypt/algorithm"
)

func FuzzDecode(f *testing.F) {
	for _, seed := range corpusDecode {
		f.Add(seed)
	}

	// The default decoder doesn't have every algorithm.
	all, err := NewDecoderAll()
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, encodedDigest string) {
		for _, decode := range []algorithm.DecodeFunc{Decode, all.Decode} {
			digest, err := decode(encodedDigest)

			if err != nil {
				if digest != nil {
					t.Fatalf("Decode(%q) returned both a digest and the error %v", encodedDigest, err)
				}

				continue
			}

			if digest == nil {
				t.Fatalf("Decode(%q) returned no digest and no error", encodedDigest)
			}

			_, _ = digest.Encode(), digest.String()
			_, _ = digest.Key(), digest.Salt()
		}
	})
}

func FuzzNormalize(f *testing.F) {
	for _, seed := range corpusDecode {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, encodedDigest string) {
		normalized := Normalize(encodedDigest)

		limit := len(encodedDigest)

		// The salt of a Cisco digest is encoded and the fixed parameters are added, everything else only removes data.
		for _, prefix := range []string{StorageFormatPrefixCiscoType8, StorageFormatPrefixCiscoType9, StorageFormatPrefixCiscoASA} {
			if strings.Contains(encodedDigest, prefix) {
				limit = limit*4/3 + 32

				break
			}
		}

		if len(normalized) > limit {
			t.Fatalf("Normalize(%q) returned the longer value %q", encodedDigest, normalized)
		}
	})
}

var corpusDecode = []string{
	// Well formed digests for each supported identifier.
	"$argon2id$v=19$m=2097152,t=1,p=4$YmxhaGJsYWhibGFoYmxhaA$Vt4rHrEcdEJ+A9FBAOtqE21NX2NDaCyR3xr0PJmg+dU",
	"$argon2i$v=19$m=2097152,t=1,p=4$YmxhaGJsYWhibGFoYmxhaA$Vt4rHrEcdEJ+A9FBAOtqE21NX2NDaCyR3xr0PJmg+dU",
	"$argon2d$v=19$m=2097152,t=1,p=4$YmxhaGJsYWhibGFoYmxhaA$Vt4rHrEcdEJ+A9FBAOtqE21NX2NDaCyR3xr0PJmg+dU",
	"$2b$12$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$2a$12$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$2y$12$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$bcrypt-sha256$v=2,t=2b,r=12$3XCpXfcQBjcbXFHTLcbFju$AXNZ1B7NPTf7XyCqUKcvIUOB5eKKZ4C",
	"$pbkdf2-sha256$100000$YmxhaGJsYWhibGFoYmxhaA$Rlt4rHrEcdEJA9FBAOtqE21NX2NDaCyR3xr0PJmg.dU",
	"$pbkdf2-sha256$i=1000,l=32$mJW4Fvr6Ijs+gn7U2oqPaQ$5E+8wPszc1NxkuVh29UI1JBzo+YVrM+8BjbBllZHyxw",
	"$scrypt$ln=16,r=8,p=1$YmxhaGJsYWhibGFoYmxhaA$Vt4rHrEcdEJ+A9FBAOtqE21NX2NDaCyR3xr0PJmg+dU",
	"$5$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeyk",
	"$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",
	"$6$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",
	"$8$84486783037343$pYNyVrtyMalQrZLxRi7ZLQS1Fl.jkYCgASUi5P8JNb2",
	"$9$87023684531115$phio0TBQwaO7KZ8toQFyGFyDvyOzidaypRWN0uKX0hU",
	"$sha512$5000$8PHy8/T19vf4+fr7/P3+/w==$LBKWUL8vHh8XZOKqak4L+g==",
	"$1$saltsalt$keykeykeykeykeykeykeyk",
	"$md5$saltsalt$$keykeykeykeykeykeykeyk",
	"$md5,rounds=1000$saltsalt$$keykeykeykeykeykeykeyk",
	"$sha1$480000$saltsalt$keykeykeykeykeykeykeykeykeyk",
	"$plaintext$password",
	"$base64$cGFzc3dvcmQ",

	// LDAP style prefixes handled by Normalize.
	"{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw==",
	"{CLEARTEXT}password",
	"{CRYPT}$6$rounds=1000$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",
	"{ARGON2}$argon2id$v=19$m=2097152,t=1,p=4$YmxhaGJsYWhibGFoYmxhaA$Vt4rHrEcdEJ+A9FBAOtqE21NX2NDaCyR3xr0PJmg+dU",
	"{PBKDF2-SHA256}100000$YmxhaGJsYWhibGFoYmxhaA$Rlt4rHrEcdEJA9FBAOtqE21NX2NDaCyR3xr0PJmg.dU",

	// Parameters which are outside the range each algorithm can actually use.
	"$scrypt$ln=-1,r=8,p=1$c2FsdHNhbHQ$a2V5",
	"$scrypt$ln=64,r=8,p=1$c2FsdHNhbHQ$a2V5",
	"$scrypt$ln=16,r=-8,p=1$c2FsdHNhbHQ$a2V5",
	"$scrypt$ln=16,r=8,p=-1$c2FsdHNhbHQ$a2V5",
	"$2b$99$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$2b$-1$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$2b$00$3XCpXfcQBjcbXFHTLcbFju0KNQ2ipfeNbcH8b7ZgIkXlbNkYbGDWm",
	"$pbkdf2-sha256$0$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$pbkdf2-sha256$-5$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$argon2id$v=19$m=8,t=0,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$argon2id$v=19$m=8,t=1,p=0$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$argon2id$v=19$m=0,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$argon2id$v=16$m=8,t=1,p=1$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5",
	"$6$rounds=0$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",
	"$6$rounds=4294967295$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",

	// Structurally malformed input.
	"",
	"$",
	"$$",
	"$$$",
	"$$$$$$$$$$",
	"notadigest",
	"$unknown$identifier$value",
	"$argon2id$",
	"$argon2id$v=19$m=2097152,t=1,p=4$$",
	"$2b$",
	"$2b$12$",
	"$scrypt$$$",
	"$plaintext$",
	"$base64$!!!!not-base64!!!!",
	"$argon2id$v=19$m=2097152,t=1,p=4$!!!$!!!",
	"$6$rounds=notanumber$saltsalt$keykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeykeyke",
	"$scrypt$ln=notanumber,r=8,p=1$c2FsdA$a2V5",
	"$argon2id$v=19$m=2097152,t=1,p=4,unknown=1$c2FsdA$a2V5",
	"\x00\x00\x00",
	"$\x00$\x00$\x00",
}
