// Package e2e holds the helpers shared by the native-client end-to-end tests
// and by the backing-directory oracle that runs next to the server.
package e2e

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/rand/v2"
)

// BlockSize is the granularity of the deterministic data stream.
const BlockSize = 1 << 16

// Pattern is an infinite, seekable, deterministic byte stream. Every 64 KiB
// block is the output of ChaCha8 keyed by the seed and block number, so any
// range can be regenerated on either side of the share without transferring
// the expected contents.
type Pattern uint64

func (p Pattern) block(index int64, dst []byte) {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[0:], uint64(p))
	binary.LittleEndian.PutUint64(key[8:], uint64(index))
	copy(key[16:], "smbd-go e2e data")
	rand.NewChaCha8(key).Read(dst[:BlockSize])
}

// ReadAt fills b with the stream starting at off. It never fails.
func (p Pattern) ReadAt(b []byte, off int64) (int, error) {
	r := p.Reader(off, int64(len(b)))
	return io.ReadFull(r, b)
}

// Bytes returns n bytes of the stream starting at off.
func (p Pattern) Bytes(off, n int64) []byte {
	b := make([]byte, n)
	p.ReadAt(b, off)
	return b
}

// Reader returns n bytes of the stream starting at off.
func (p Pattern) Reader(off, n int64) io.Reader {
	return &patternReader{p: p, off: off, end: off + n, index: -1, buf: make([]byte, BlockSize)}
}

type patternReader struct {
	p        Pattern
	off, end int64
	index    int64
	buf      []byte
}

func (r *patternReader) Read(b []byte) (int, error) {
	if r.off >= r.end {
		return 0, io.EOF
	}
	total := 0
	for len(b) > 0 && r.off < r.end {
		index := r.off / BlockSize
		if index != r.index {
			r.p.block(index, r.buf)
			r.index = index
		}
		chunk := r.buf[r.off%BlockSize:]
		chunk = chunk[:min(int64(len(chunk)), r.end-r.off)]
		n := copy(b, chunk)
		b = b[n:]
		r.off += int64(n)
		total += n
	}
	return total, nil
}

// Sum returns the SHA-256 of n bytes of the stream starting at off.
func (p Pattern) Sum(off, n int64) string {
	sum, _, _ := SumReader(p.Reader(off, n))
	return sum
}

// SumBytes returns the hex SHA-256 of b.
func SumBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// SumReader hashes r to EOF and returns the hex SHA-256 and byte count.
func SumReader(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.CopyBuffer(h, r, make([]byte, 1<<20))
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// Zeros is an io.Reader of n zero bytes, for describing sparse holes.
func Zeros(n int64) io.Reader {
	return io.LimitReader(zeroReader{}, n)
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}
