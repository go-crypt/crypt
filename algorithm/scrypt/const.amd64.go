// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

//go:build amd64 && !purego

package scrypt

import (
	"math"
)

const (
	// KeyLengthMax is the maximum key size accepted.
	KeyLengthMax = math.MaxUint32 * 32
)
