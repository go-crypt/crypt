// SPDX-FileCopyrightText: 2026 The go-crypt Authors
//
// SPDX-License-Identifier: MIT

// Package streebog implements the GOST R 34.11-2012 hash function with a 256-bit hash code as described in RFC 6986.
//
// It only exists to support algorithms which require it, and is not intended for general use.
package streebog

import (
	"encoding/binary"
	"hash"
	"math/bits"
	"sync"
)

const (
	// Size is the size of the hash code in bytes.
	Size = 32

	// BlockSize is the block size in bytes.
	BlockSize = 64
)

// block is a 512-bit vector with the least significant word first.
type block [8]uint64

// table returns the combined result of the substitution and the linear transformation for every byte value at each of the
// 8 positions in a word.
var table = sync.OnceValue(func() (t *[8][256]uint64) {
	t = &[8][256]uint64{}

	for i := range t {
		for b := range t[i] {
			for v := uint64(pi[b]) << (8 * i); v != 0; v &= v - 1 {
				t[i][b] ^= matrix[63-bits.TrailingZeros64(v)]
			}
		}
	}

	return t
})

// New returns a new [hash.Hash].
func New() hash.Hash {
	d := &digest{t: table()}

	d.Reset()

	return d
}

type digest struct {
	t *[8][256]uint64

	h, sum block
	length uint64

	buf [BlockSize]byte
	n   int
}

// Size implements [hash.Hash].
func (d *digest) Size() int { return Size }

// BlockSize implements [hash.Hash].
func (d *digest) BlockSize() int { return BlockSize }

// Reset implements [hash.Hash].
func (d *digest) Reset() {
	for i := range d.h {
		d.h[i] = 0x0101010101010101
	}

	d.sum, d.length, d.n = block{}, 0, 0
}

// Write implements [hash.Hash]. It never returns an error.
func (d *digest) Write(p []byte) (n int, err error) {
	n = len(p)

	for len(p) != 0 {
		c := copy(d.buf[d.n:], p)
		d.n, p = d.n+c, p[c:]

		if d.n == BlockSize {
			d.process(BlockSize)
			d.n = 0
		}
	}

	return n, nil
}

// Sum implements [hash.Hash]. It does not change the underlying state.
func (d *digest) Sum(in []byte) []byte {
	f := *d

	f.buf[f.n] = 1
	clear(f.buf[f.n+1:])
	f.process(f.n)

	f.compress(&block{}, &block{f.length})
	f.compress(&block{}, &f.sum)

	for _, word := range f.h[4:] {
		in = binary.LittleEndian.AppendUint64(in, word)
	}

	return in
}

// process the buffer as a block which has the provided number of message bytes.
func (d *digest) process(size int) {
	var m block

	for i := range m {
		m[i] = binary.LittleEndian.Uint64(d.buf[8*i:])
	}

	d.compress(&block{d.length}, &m)

	d.length += uint64(size) * 8 //nolint:gosec

	var carry uint64

	for i := range m {
		d.sum[i], carry = bits.Add64(d.sum[i], m[i], carry)
	}
}

// compress is the round function g_N(h, m).
func (d *digest) compress(n, m *block) {
	k := d.lps(&d.h, n)
	e := *m

	for i := range constants {
		e = d.lps(&e, &k)
		k = d.lps(&k, &constants[i])
	}

	for i := range d.h {
		d.h[i] ^= e[i] ^ k[i] ^ m[i]
	}
}

// lps performs the X, S, P, and L transformations.
func (d *digest) lps(a, b *block) (out block) {
	for j := range a {
		word := a[j] ^ b[j]

		for i := range out {
			out[i] ^= d.t[j][byte(word>>(8*i))] //nolint:gosec // G115: this selects a byte of the word.
		}
	}

	return out
}
