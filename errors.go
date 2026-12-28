// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package crypt

import (
	"errors"
)

var (
	// ErrDigestNil is returned by the crypt.Digest matcher methods and Policy.Check when there is no algorithm.Digest.
	ErrDigestNil = errors.New("crypt.Digest does not wrap an algorithm.Digest")

	// ErrDigestPolicy is returned when a digest is not acceptable according to a Policy.
	ErrDigestPolicy = errors.New("digest is not allowed by the policy")
)
