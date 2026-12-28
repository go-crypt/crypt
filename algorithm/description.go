// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

package algorithm

// Parameter is the name of a cost parameter reported in a Description.
type Parameter string

const (
	// ParameterIterations is a linear number of iterations, rounds, or passes. It's the value which is
	// configured and encoded, so it doesn't include those an algorithm always performs in addition to this. The Sun variant of
	// md5crypt is the only one which does, see md5crypt.IterationsSunBase.
	ParameterIterations Parameter = "iterations"

	// ParameterCost is a cost where each increment doubles the work, i.e. the bcrypt cost and the scrypt ln value.
	ParameterCost Parameter = "cost"

	// ParameterMemory is the memory used to compute the digest in KiB. For argon2 this is the memory parameter, and for scrypt
	// it's calculated from the other parameters.
	ParameterMemory Parameter = "memory"

	// ParameterBlockSize is the scrypt block size known as r.
	ParameterBlockSize Parameter = "blocksize"

	// ParameterParallelism is the degree of parallelism known as p.
	ParameterParallelism Parameter = "parallelism"
)

// Description describes how a Digest was produced. It never contains the values of the salt or key.
type Description struct {
	// Algorithm is the name of the algorithm i.e. the AlgName constant of the algorithm package.
	Algorithm string

	// Variant is the name of the variant, or empty if the algorithm doesn't have variants.
	Variant string

	// Identifier is the identifier the Digest is encoded with, for example argon2id, 2b, or 6.
	Identifier string

	// Parameters are the cost parameters. Every parameter of the Digest which affects the resources needed to compute
	// it is present, excluding the lengths of the salt and key.
	Parameters map[Parameter]uint64

	// SaltLength is the length of the value returned by the Salt method of the Digest.
	SaltLength int

	// KeyLength is the length of the value returned by the Key method of the Digest.
	KeyLength int
}
