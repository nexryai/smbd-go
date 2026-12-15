package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

// benchSession is an authenticated session with one open file, driven
// through session.process like the connection loop does.
type benchSession struct {
	s         *session
	signer    *cmacSigner
	clientEnc transformCipher
	fid       [16]byte
}

func newBenchSession(tb testing.TB, cipherID uint16) *benchSession {
	tb.Helper()
	root, err := os.OpenRoot(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { root.Close() })
	f, err := root.OpenFile("data", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		tb.Fatal(err)
	}
	if err := f.Truncate(64 << 20); err != nil {
		tb.Fatal(err)
	}
	key := make([]byte, 16)
	rand.Read(key)
	signer, _ := newCMACSigner(key)
	b := &benchSession{signer: signer}
	b.s = &session{service: &service{shares: []share{{name: "files", root: root}}}, dialect: wire.DialectSMB311,
		id: 0x77, signer: signer, trees: map[uint32]int{1: 0}, files: map[[16]byte]*handle{}}
	rand.Read(b.fid[:])
	b.s.files[b.fid] = &handle{f: f, root: root, tree: 1, name: "data"}
	if cipherID != 0 {
		sessionKey, preauth := make([]byte, 16), make([]byte, 64)
		rand.Read(sessionKey)
		rand.Read(preauth)
		c, err := newSessionCrypto(wire.DialectSMB311, cipherID, sessionKey, preauth)
		if err != nil {
			tb.Fatal(err)
		}
		b.s.crypto, b.s.encryptData = c, true
		b.clientEnc, _ = newTransformCipher(cipherID, kdf(sessionKey, "SMBC2SCipherKey\x00", preauth, keyBits(cipherID)))
	}
	return b
}

func (b *benchSession) request(cmd uint16, body []byte) []byte {
	h := wire.NewHeader(cmd)
	h.SessionId, h.TreeId, h.MessageId, h.Credit = b.s.id, 1, 1, 1
	if b.clientEnc == nil {
		h.Flags |= wire.FlagSigned
	}
	msg := append(h.Append(nil), body...)
	if b.clientEnc == nil {
		b.signer.Sign(msg)
		return msg
	}
	sealed, _ := b.clientEnc.seal(msg, b.s.id)
	return sealed
}

func (b *benchSession) readRequest(n int, off uint64) []byte {
	body := make([]byte, 49)
	le.PutUint16(body, 49)
	le.PutUint32(body[4:], uint32(n))
	le.PutUint64(body[8:], off)
	copy(body[16:], b.fid[:])
	return b.request(wire.CmdRead, body)
}

func (b *benchSession) writeRequest(data []byte, off uint64) []byte {
	body := make([]byte, 48, 48+len(data))
	le.PutUint16(body, 49)
	le.PutUint16(body[2:], 64+48)
	le.PutUint32(body[4:], uint32(len(data)))
	le.PutUint64(body[8:], off)
	copy(body[16:], b.fid[:])
	return b.request(wire.CmdWrite, append(body, data...))
}

func (b *benchSession) do(tb testing.TB, req []byte) []byte {
	out, err := b.s.process(append([]byte(nil), req...))
	if err != nil {
		tb.Fatal(err)
	}
	if b.clientEnc != nil {
		return out
	}
	var h wire.Header
	if h.Parse(out); h.Status != 0 {
		tb.Fatalf("status %#x", h.Status)
	}
	return out
}

func BenchmarkIO(b *testing.B) {
	for _, c := range []struct {
		name   string
		cipher uint16
	}{{"signed", 0}, {"AES-128-GCM", cipherAES128GCM}, {"AES-256-GCM", cipherAES256GCM}, {"AES-128-CCM", cipherAES128CCM}} {
		for _, size := range []int{64 << 10, maxIO} {
			if size > maxIO {
				continue
			}
			name := fmt.Sprintf("%s/%dKiB", c.name, size>>10)
			if size == 64<<10 && maxIO == 64<<10 && c.name != "signed" {
				// identical sizes; keep one
			}
			b.Run("read/"+name, func(b *testing.B) {
				bs := newBenchSession(b, c.cipher)
				req := bs.readRequest(size, 0)
				b.SetBytes(int64(size))
				for b.Loop() {
					bs.do(b, req)
				}
			})
			b.Run("write/"+name, func(b *testing.B) {
				bs := newBenchSession(b, c.cipher)
				data := make([]byte, size)
				rand.Read(data)
				req := bs.writeRequest(data, 0)
				b.SetBytes(int64(size))
				for b.Loop() {
					bs.do(b, req)
				}
			})
		}
	}
}
