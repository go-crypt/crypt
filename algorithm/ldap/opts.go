// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package ldap

import (
	"fmt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/validate"
)

// Opt describes the functional option pattern for the ldap.Hasher.
type Opt = algorithm.Opt[*Hasher]

// WithVariant configures the ldap.Variant of the resulting ldap.Digest.
// Default is ldap.VariantSSHA512.
func WithVariant(variant Variant) Opt {
	return func(h *Hasher) (err error) {
		if variant == VariantNone {
			return nil
		}

		if variant.String() == "" {
			return fmt.Errorf(algorithm.ErrFmtHasherValidation, AlgName, fmt.Errorf("%w: variant '%d' is invalid", algorithm.ErrParameterInvalid, variant))
		}

		h.variant = variant

		return nil
	}
}

// WithVariantName uses the variant name or scheme to configure the ldap.Variant of the resulting ldap.Digest.
// Default is ldap.VariantSSHA512.
func WithVariantName(identifier string) Opt {
	return func(h *Hasher) (err error) {
		if identifier == "" {
			return nil
		}

		variant := NewVariant(identifier)

		if variant == VariantNone {
			return fmt.Errorf(algorithm.ErrFmtHasherValidation, AlgName, fmt.Errorf("%w: variant identifier '%s' is invalid", algorithm.ErrParameterInvalid, identifier))
		}

		h.variant = variant

		return nil
	}
}

// WithSaltLength adjusts the salt length (in bytes) of the resulting ldap.Digest. It has no effect on the variants without
// a salt.
// Minimum is 4, Maximum is 1024. Default is 16.
func WithSaltLength(bytes int) Opt {
	return func(h *Hasher) (err error) {
		if err = validate.Range(algorithm.ErrParameterInvalid, "salt length", bytes, SaltLengthMin, SaltLengthMax); err != nil {
			return fmt.Errorf(algorithm.ErrFmtHasherValidation, AlgName, err)
		}

		h.bytesSalt = bytes

		return nil
	}
}
