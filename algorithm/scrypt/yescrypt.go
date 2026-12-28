// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"fmt"

	"github.com/go-crypt/x/yescrypt"

	"github.com/go-crypt/crypt/algorithm"
	"github.com/go-crypt/crypt/internal/validate"
)

// decodeSettingYescrypt decodes the ln and r parameters of the yescrypt and gost-yescrypt variants.
//
// Previous versions encoded an r between 49 and 64 in a form which is not standard. It's never valid in the standard form,
// so it's safe to also decode it. This was never the case for the gost-yescrypt variant, so it only allows the standard
// form.
func decodeSettingYescrypt(variant Variant, setting string) (ln, r int, err error) {
	decode := yescrypt.DecodeSetting

	if variant == VariantYescrypt {
		decode = yescrypt.DecodeSettingLegacy
	}

	if _, ln, r, err = decode([]byte(setting)); err != nil {
		return 0, 0, fmt.Errorf("%w: %w", algorithm.ErrEncodedHashInvalidOptionValue, err)
	}

	return ln, r, nil
}

// validateYescrypt checks the parameters are ones yescrypt.Key accepts.
func validateYescrypt(kind error, ln, r int) (err error) {
	if err = validate.Range(kind, oLN, ln, IterationsMin, IterationsMaxYescrypt); err != nil {
		return err
	}

	if err = validate.Range(kind, oR, r, BlockSizeMin, BlockSizeMax); err != nil {
		return err
	}

	// This is a division as the size may be more than an integer can represent.
	if maximum := memoryMaxYescrypt >> ln / 128; uint64(r) > maximum { //nolint:gosec // G115: validated to be positive above.
		return fmt.Errorf("%w: parameter 'r' when parameter 'ln' is %d must be less than or equal to %d but it is set to '%d'", kind, ln, maximum, r)
	}

	return nil
}
