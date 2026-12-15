package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/sonroyaalmerol/go-smb-server/smb/encryption"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

// Cipher IDs of the SMB2_ENCRYPTION_CAPABILITIES negotiate context.
const (
	cipherAES128CCM uint16 = 1
	cipherAES128GCM uint16 = 2
	cipherAES256GCM uint16 = 4
)

const transformHeaderSize = encryption.TransformHeaderSize

// Encryption policies selected with the encryption setting.
const (
	encryptionAuto     = "auto"     // encrypt every session whose client can
	encryptionRequired = "required" // also refuse clients that cannot
	encryptionOff      = "off"      // sign only
)

func validEncryption(mode string) bool {
	return mode == encryptionAuto || mode == encryptionRequired || mode == encryptionOff
}

func cipherName(id uint16) string {
	switch id {
	case cipherAES128CCM:
		return "AES-128-CCM"
	case cipherAES128GCM:
		return "AES-128-GCM"
	case cipherAES256GCM:
		return "AES-256-GCM"
	default:
		return "none"
	}
}

// chooseCipher picks the client's most preferred supported cipher, as
// ksmbd's decode_encrypt_ctxt does. AES-256-CCM is not offered.
func chooseCipher(ctx []byte) uint16 {
	if len(ctx) < 2 {
		return 0
	}
	count := int(le.Uint16(ctx))
	if count > (len(ctx)-2)/2 {
		return 0
	}
	for i := range count {
		switch id := le.Uint16(ctx[2+2*i:]); id {
		case cipherAES128CCM, cipherAES128GCM, cipherAES256GCM:
			return id
		}
	}
	return 0
}

// transformCipher seals and opens SMB2 TRANSFORM_HEADER messages with one
// direction's key. Open consumes the frame and may decrypt in place.
type transformCipher interface {
	seal(msg []byte, session uint64) ([]byte, error)
	sealInto(msg []byte, session uint64, bulk *ioBuffer) ([]byte, error)
	open(frame []byte) ([]byte, error)
}

// A bulk READ is already positioned immediately after the transform
// header, so both GCM and CCM can encrypt with exact overlap.
func transformBuffer(n int, bulk *ioBuffer) []byte {
	if bulk == nil {
		return make([]byte, transformHeaderSize+n, transformHeaderSize+n+16)
	}
	clear(bulk.data[:transformHeaderSize])
	return bulk.data[:transformHeaderSize+n]
}

type sessionCrypto struct {
	id       uint16
	enc, dec transformCipher // server-to-client and client-to-server
}

func isTransform(frame []byte) bool {
	return len(frame) >= 4 && frame[0] == 0xfd && string(frame[1:4]) == "SMB"
}

// transformSession validates the fixed transform header fields and returns
// its SessionId.
func transformSession(frame []byte) (uint64, error) {
	if len(frame) < transformHeaderSize+wire.HeaderSize || !isTransform(frame) {
		return 0, errors.New("short or malformed transform header")
	}
	// Flags (3.1.1) and EncryptionAlgorithm (3.0.x) are both 1.
	if le.Uint16(frame[42:]) != 1 || int(le.Uint32(frame[36:])) != len(frame)-transformHeaderSize {
		return 0, errors.New("invalid transform header")
	}
	return le.Uint64(frame[44:]), nil
}

// kdf is the SP800-108 counter-mode HMAC-SHA256 KDF of MS-SMB2 3.1.4.2.
// The label must include its terminating NUL.
func kdf(key []byte, label string, context []byte, bits int) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte{0, 0, 0, 1})
	mac.Write([]byte(label))
	mac.Write([]byte{0})
	mac.Write(context)
	mac.Write([]byte{0, 0, byte(bits >> 8), byte(bits)})
	return mac.Sum(nil)[:bits/8]
}

// newSessionCrypto derives the session's keys like ksmbd's
// ksmbd_gen_smb30_encryptionkey and ksmbd_gen_smb311_encryptionkey.
func newSessionCrypto(dialect, id uint16, sessionKey []byte, preauth []byte) (*sessionCrypto, error) {
	var encKey, decKey []byte
	if dialect == wire.DialectSMB311 {
		bits := 128
		if id == cipherAES256GCM {
			bits = 256
		}
		encKey = kdf(sessionKey, "SMBS2CCipherKey\x00", preauth, bits)
		decKey = kdf(sessionKey, "SMBC2SCipherKey\x00", preauth, bits)
	} else {
		id = cipherAES128CCM
		encKey = encryption.DeriveServerEncryptionKey(sessionKey)
		decKey = encryption.DeriveServerDecryptionKey(sessionKey)
	}
	enc, err := newTransformCipher(id, encKey)
	if err != nil {
		return nil, err
	}
	dec, err := newTransformCipher(id, decKey)
	if err != nil {
		return nil, err
	}
	return &sessionCrypto{id: id, enc: enc, dec: dec}, nil
}

func newTransformCipher(id uint16, key []byte) (transformCipher, error) {
	switch id {
	case cipherAES128CCM:
		if len(key) != 16 {
			return nil, fmt.Errorf("AES-128-CCM needs a 16-byte key, got %d", len(key))
		}
		return newCCM(key)
	case cipherAES128GCM, cipherAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		return gcmCipher{aead}, err
	default:
		return nil, fmt.Errorf("unsupported cipher %#x", id)
	}
}

// gcmCipher implements the AES-GCM transform: a 12-byte nonce at the start
// of the Nonce field, the 32 bytes from Nonce to SessionId as additional
// data, and the tag in the Signature field.
type gcmCipher struct{ aead cipher.AEAD }

func (g gcmCipher) seal(msg []byte, session uint64) ([]byte, error) {
	return g.sealInto(msg, session, nil)
}

func (g gcmCipher) sealInto(msg []byte, session uint64, bulk *ioBuffer) ([]byte, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return g.sealNonce(msg, session, nonce, bulk), nil
}

func (g gcmCipher) sealNonce(msg []byte, session uint64, nonce [12]byte, bulk *ioBuffer) []byte {
	out := transformBuffer(len(msg), bulk)
	copy(out, "\xfdSMB")
	copy(out[20:], nonce[:])
	le.PutUint32(out[36:], uint32(len(msg)))
	le.PutUint16(out[42:], 1)
	le.PutUint64(out[44:], session)
	sealed := g.aead.Seal(out[transformHeaderSize:transformHeaderSize], nonce[:], msg, out[20:transformHeaderSize])
	copy(out[4:20], sealed[len(msg):])
	return out[:transformHeaderSize+len(msg)]
}

func (g gcmCipher) open(frame []byte) ([]byte, error) {
	if _, err := transformSession(frame); err != nil {
		return nil, err
	}
	data := append(frame[transformHeaderSize:], frame[4:20]...)
	plain, err := g.aead.Open(data[:0], frame[20:32], data, frame[20:transformHeaderSize])
	if err != nil {
		return nil, errors.New("AES-GCM authentication failed")
	}
	return plain, nil
}
