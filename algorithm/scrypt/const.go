// SPDX-FileCopyrightText: 2022 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package scrypt

import (
	"math"
)

const (
	// EncodingFmt is the format of the encoded digest.
	EncodingFmt = "$%s$ln=%d,r=%d,p=%d$%s$%s"

	// EncodingFmtYescrypt is the format of the encoded digest.
	EncodingFmtYescrypt = "$%s$%s$%s$%s"

	// AlgName is the name for this algorithm.
	AlgName = "scrypt"

	// AlgNameYescrypt is the name for this algorithm's yescrypt variant.
	AlgNameYescrypt = "yescrypt"

	// AlgNameGostYescrypt is the name for this algorithm's gost-yescrypt variant.
	AlgNameGostYescrypt = "gost-yescrypt"

	// KeyLengthMin is the minimum key length accepted.
	KeyLengthMin = 1

	// SaltLengthMin is the minimum salt length accepted.
	SaltLengthMin = 8

	// SaltLengthMax is the maximum salt length accepted.
	SaltLengthMax = 1024

	// IterationsMin is the minimum number of iterations accepted.
	IterationsMin = 1

	// IterationsMax is the maximum number of iterations accepted.
	IterationsMax = 58

	// IterationsMaxYescrypt is the maximum number of iterations accepted by the yescrypt and gost-yescrypt variants.
	IterationsMaxYescrypt = 32

	// IterationsDefault is the default number of iterations.
	IterationsDefault = 16

	// BlockSizeMin is the minimum block size accepted.
	BlockSizeMin = 1

	// BlockSizeMax is the maximum block size accepted.
	BlockSizeMax = math.MaxInt / 256

	// BlockSizeDefault is the default block size.
	BlockSizeDefault = 8

	// ParallelismMin is the minimum parallelism factor accepted.
	ParallelismMin = 1

	// ParallelismMax is the maximum parallelism factor accepted.
	//
	// Equation is based on the following text from RFC:
	//
	//   The parallelization parameter p
	//   ("parallelizationParameter") is a positive integer less than or equal
	//   to ((2^32-1) * 32) / (128 * r).
	//
	//   When r has a minimum of 1, this makes the equation ((2^32-1) * 32) / 128.
	ParallelismMax = 1073741823

	// ParallelismDefault is the default parallelism factor.
	ParallelismDefault = ParallelismMin
)

const (
	// AlgIdentifier is the identifier used in encoded scrypt digests.
	AlgIdentifier = AlgName

	// AlgIdentifierYescrypt is the identifier used in encoded yescrypt variants of this algorithm.
	AlgIdentifierYescrypt = "y"

	// AlgIdentifierGostYescrypt is the identifier used in encoded gost-yescrypt variants of this algorithm.
	AlgIdentifierGostYescrypt = "gy"
)

const (
	oP  = "p"
	oR  = "r"
	oLN = "ln"

	variantDefault = VariantScrypt

	// keyLengthGostYescrypt is the only key length the gost-yescrypt variant can produce.
	keyLengthGostYescrypt = 32

	// saltLengthMaxGostYescrypt is the maximum salt length libxcrypt accepts.
	saltLengthMaxGostYescrypt = 64

	// memoryMaxYescrypt is the maximum size of the cost table in bytes which yescrypt.Key accepts.
	memoryMaxYescrypt = min(uint64(math.MaxInt), 1<<47)
)
