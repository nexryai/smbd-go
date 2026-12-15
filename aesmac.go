package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"sync"

	"github.com/sonroyaalmerol/go-smb-server/smb/encryption"
	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

// cbcMAC computes the CBC-MAC of whole blocks with the standard library's
// CBC encrypter, which runs the AES rounds far faster than encrypting one
// block at a time through cipher.Block. state holds the chaining value.
type cbcMAC struct {
	block cipher.Block
}

var macBuffers = sync.Pool{New: func() any { b := make([]byte, 16<<10); return &b }}

// update MACs src, whose length must be a multiple of 16.
func (m cbcMAC) update(state *[16]byte, src []byte) {
	if len(src) == 0 {
		return
	}
	bp := macBuffers.Get().(*[]byte)
	defer macBuffers.Put(bp)
	scratch := *bp
	// CryptBlocks retains the chaining value across calls.
	mode := cipher.NewCBCEncrypter(m.block, state[:])
	for len(src) > 0 {
		n := min(len(src), len(scratch))
		mode.CryptBlocks(scratch[:n], src[:n])
		src = src[n:]
		if len(src) == 0 {
			copy(state[:], scratch[n-16:n])
		}
	}
}

func (m cbcMAC) block1(state *[16]byte, b *[16]byte) {
	subtle.XORBytes(state[:], state[:], b[:])
	m.block.Encrypt(state[:], state[:])
}

// cmacSigner implements AES-128-CMAC (RFC 4493) SMB2 signing.
type cmacSigner struct {
	small  *signing.Signer
	mac    cbcMAC
	k1, k2 [16]byte
}

func newCMACSigner(key []byte) (*cmacSigner, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	small, err := signing.NewSigner(key, signing.AlgoAESCMAC)
	if err != nil {
		return nil, err
	}
	s := &cmacSigner{mac: cbcMAC{block: block}, small: small}
	var l [16]byte
	block.Encrypt(l[:], l[:])
	s.k1 = cmacDouble(l)
	s.k2 = cmacDouble(s.k1)
	return s, nil
}

func cmacDouble(b [16]byte) [16]byte {
	var out [16]byte
	carry := b[0] >> 7
	for i := 0; i < 15; i++ {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[15] = b[15] << 1
	out[15] ^= 0x87 * carry
	return out
}

func (s *cmacSigner) sum(msg []byte) [16]byte {
	var state, last [16]byte
	n := len(msg)
	full := n - 16
	if n%16 != 0 {
		full = n - n%16
	}
	if n == 0 {
		full = 0
	}
	s.mac.update(&state, msg[:full])
	rest := msg[full:]
	if len(rest) == 16 {
		subtle.XORBytes(last[:], rest, s.k1[:])
	} else {
		copy(last[:], rest)
		last[len(rest)] = 0x80
		subtle.XORBytes(last[:], last[:], s.k2[:])
	}
	s.mac.block1(&state, &last)
	return state
}

// Sign writes the signature of msg into its header.
func (s *cmacSigner) Sign(msg []byte) error {
	// Small control packets don't justify setting up a CBC encrypter.
	if len(msg) <= 256 {
		return s.small.Sign(msg)
	}
	clear(msg[48:64])
	sig := s.sum(msg)
	copy(msg[48:64], sig[:])
	return nil
}

// Verify checks the signature in msg's header. msg is left signed with the
// computed signature.
func (s *cmacSigner) Verify(msg []byte) (bool, error) {
	if len(msg) < wire.HeaderSize {
		return false, errors.New("signing: message shorter than header")
	}
	want := [16]byte(msg[48:64])
	if err := s.Sign(msg); err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(want[:], msg[48:64]) == 1, nil
}

// ccmCipher implements the AES-CCM transform with an 11-byte nonce, a
// 16-byte tag, and the transform header's last 32 bytes as additional data
// (RFC 3610 with L=4, M=16), using the standard library's CTR and CBC
// modes.
type ccmCipher struct {
	small *encryption.AESCCM
	block cipher.Block
	mac   cbcMAC
}

func newCCM(key []byte) (*ccmCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	small, err := encryption.NewAESCCM(key)
	if err != nil {
		return nil, err
	}
	return &ccmCipher{block: block, mac: cbcMAC{block: block}, small: small}, nil
}

const ccmNonceSize = 11

// counter returns the CTR block A_i for nonce.
func ccmCounter(nonce []byte, i uint32) [16]byte {
	var a [16]byte
	a[0] = 15 - ccmNonceSize - 1
	copy(a[1:], nonce)
	a[12], a[13], a[14], a[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
	return a
}

func (c *ccmCipher) tag(nonce, aad, plain []byte) [16]byte {
	var state, b [16]byte
	b[0] = 0x40 | (16-2)/2<<3 | (15 - ccmNonceSize - 1)
	copy(b[1:], nonce)
	n := len(plain)
	b[12], b[13], b[14], b[15] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	c.mac.block1(&state, &b)
	// The 32-byte AAD with its 2-byte length prefix spans three blocks.
	var a [48]byte
	a[0], a[1] = byte(len(aad)>>8), byte(len(aad))
	copy(a[2:], aad)
	c.mac.update(&state, a[:(2+len(aad)+15)&^15])
	full := n &^ 15
	c.mac.update(&state, plain[:full])
	if full < n {
		clear(b[:])
		copy(b[:], plain[full:])
		c.mac.block1(&state, &b)
	}
	s0 := ccmCounter(nonce, 0)
	c.block.Encrypt(s0[:], s0[:])
	subtle.XORBytes(state[:], state[:], s0[:])
	return state
}

func (c *ccmCipher) ctr(nonce, dst, src []byte) {
	a1 := ccmCounter(nonce, 1)
	cipher.NewCTR(c.block, a1[:]).XORKeyStream(dst, src)
}

func (c *ccmCipher) seal(msg []byte, session uint64) ([]byte, error) {
	return c.sealInto(msg, session, nil)
}

func (c *ccmCipher) sealInto(msg []byte, session uint64, bulk *ioBuffer) ([]byte, error) {
	if len(msg) <= 256 {
		return c.small.Seal(msg, session)
	}
	out := transformBuffer(len(msg), bulk)
	if _, err := rand.Read(out[20 : 20+ccmNonceSize]); err != nil {
		return nil, err
	}
	copy(out, "\xfdSMB")
	le.PutUint32(out[36:], uint32(len(msg)))
	le.PutUint16(out[42:], 1)
	le.PutUint64(out[44:], session)
	nonce := out[20 : 20+ccmNonceSize]
	tag := c.tag(nonce, out[20:transformHeaderSize], msg)
	copy(out[4:20], tag[:])
	c.ctr(nonce, out[transformHeaderSize:], msg)
	return out, nil
}

func (c *ccmCipher) open(frame []byte) ([]byte, error) {
	if _, err := transformSession(frame); err != nil {
		return nil, err
	}
	if len(frame) <= transformHeaderSize+256 {
		return c.small.Open(frame)
	}
	nonce := frame[20 : 20+ccmNonceSize]
	plain := frame[transformHeaderSize:]
	c.ctr(nonce, plain, plain)
	tag := c.tag(nonce, frame[20:transformHeaderSize], plain)
	if subtle.ConstantTimeCompare(tag[:], frame[4:20]) != 1 {
		clear(plain)
		return nil, errors.New("AES-CCM authentication failed")
	}
	return plain, nil
}
