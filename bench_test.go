package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
	"golang.org/x/sys/unix"
)

// benchSession is an authenticated session with one open file, driven
// through the same handler and sealer as the connection loop.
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
	tb.Cleanup(func() { f.Close() })
	if err := f.Truncate(64 << 20); err != nil {
		tb.Fatal(err)
	}
	key := make([]byte, 16)
	rand.Read(key)
	signer, _ := newCMACSigner(key)
	b := &benchSession{signer: signer}
	b.s = &session{service: &service{shares: []share{{name: "files", root: root}}}, dialect: wire.DialectSMB311,
		id: 0x77, credits: maxCredits, signer: signer, trees: map[uint32]int{1: 0}, files: map[[16]byte]*handle{}}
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
	h.SessionId, h.TreeId, h.MessageId = b.s.id, 1, 1
	h.CreditCharge = uint16((le.Uint32(body[4:]) + 65535) >> 16)
	h.Credit = h.CreditCharge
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

// Count user and kernel CPU time across all threads, including GC, so
// increasing parallelism alone cannot improve the efficiency metric.
func processCPU(tb *testing.B) time.Duration {
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		tb.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

func (b *benchSession) run(tb *testing.B, req []byte, size int) {
	// Validate a complete round trip outside the timed server loop.
	out, err := b.s.process(append([]byte(nil), req...))
	if err != nil {
		tb.Fatal(err)
	}
	if b.clientEnc != nil {
		out, err = b.s.crypto.enc.open(out)
		if err != nil {
			tb.Fatal(err)
		}
	}
	var h wire.Header
	if h.Parse(out) != nil || h.Status != 0 || len(out) < 72 || int(le.Uint32(out[68:])) != size {
		tb.Fatalf("invalid I/O response, status %#x", h.Status)
	}
	tb.SetBytes(int64(size))
	start := processCPU(tb)
	for tb.Loop() {
		buf := getBuffer(len(req))
		frame := buf.data[:len(req)]
		copy(frame, req)
		r, err := b.s.handle(frame)
		buf.release()
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := r.frame(); err != nil {
			tb.Fatal(err)
		}
		r.bulk.release()
	}
	cpu := processCPU(tb) - start
	tb.ReportMetric(float64(cpu)/float64(time.Millisecond)*(1<<20)/(float64(tb.N)*float64(size)), "cpu-ms/MiB")
}

func BenchmarkIO(b *testing.B) {
	for _, c := range []struct {
		name   string
		cipher uint16
	}{{"signed", 0}, {"AES-128-GCM", cipherAES128GCM}, {"AES-256-GCM", cipherAES256GCM}, {"AES-128-CCM", cipherAES128CCM}} {
		for _, size := range []int{4 << 10, 16 << 10, 64 << 10, 1 << 20, maxIO} {
			name := fmt.Sprintf("%s/%dKiB", c.name, size>>10)
			b.Run("read/"+name, func(b *testing.B) {
				bs := newBenchSession(b, c.cipher)
				req := bs.readRequest(size, 0)
				bs.run(b, req, size)
			})
			b.Run("write/"+name, func(b *testing.B) {
				bs := newBenchSession(b, c.cipher)
				data := make([]byte, size)
				rand.Read(data)
				req := bs.writeRequest(data, 0)
				bs.run(b, req, size)
			})
		}
	}
}
