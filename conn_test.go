package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func TestGrantCredits(t *testing.T) {
	s := &session{credits: 1}
	grant := func(cmd, charge, request uint16) uint16 {
		return s.grantCredits(&wire.Header{Command: cmd, CreditCharge: charge, Credit: request})
	}
	if g := grant(wire.CmdNegotiate, 0, 10); g != 1 || s.credits != 1 {
		t.Fatalf("NEGOTIATE granted %d, client holds %d", g, s.credits)
	}
	if g := grant(wire.CmdSessionSetup, 1, 512); g != 512 || s.credits != 512 {
		t.Fatalf("granted %d, client holds %d", g, s.credits)
	}
	// An 8 MiB READ is charged 128 credits.
	if g := grant(wire.CmdRead, 128, 130); g != 130 || s.credits != 514 {
		t.Fatalf("granted %d, client holds %d", g, s.credits)
	}
	if g := grant(wire.CmdRead, 1, 9000); g != maxCredits-513 || s.credits != maxCredits {
		t.Fatalf("granted %d beyond the limit, client holds %d", g, s.credits)
	}
}

func TestInvalidCredits(t *testing.T) {
	for _, charge := range []uint16{1, 3} {
		h := wire.NewHeader(wire.CmdRead)
		h.CreditCharge = charge
		msg := append(h.Append(nil), make([]byte, 49)...)
		le.PutUint32(msg[68:], 128<<10)
		s := session{credits: 2}
		if _, err := s.process(msg); err == nil {
			t.Fatalf("accepted charge %d for 128 KiB with two credits", charge)
		}
	}
}

func writeFrame(w io.Writer, msg []byte) error {
	_, err := w.Write(append([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))}, msg...))
	return err
}

func TestBulkRoundTrip(t *testing.T) {
	for _, id := range []uint16{0, cipherAES128GCM, cipherAES256GCM, cipherAES128CCM} {
		b := newBenchSession(t, id)
		for _, n := range []int{1024, 4096, 16384, 65536, 65537, 1 << 20, maxIO} {
			data := make([]byte, n)
			rand.Read(data)
			for _, req := range [][]byte{b.writeRequest(data, 0), b.readRequest(n, 0)} {
				buf := getBuffer(len(req))
				copy(buf.data[:len(req)], req)
				r, err := b.s.handle(buf.data[:len(req)])
				buf.release()
				if err != nil {
					t.Fatal(err)
				}
				out, err := r.frame()
				if err != nil {
					t.Fatal(err)
				}
				if id != 0 {
					out, err = b.s.crypto.enc.open(out)
					if err != nil {
						t.Fatal(err)
					}
				} else if ok, err := b.signer.Verify(out); err != nil || !ok {
					t.Fatal("bad signature")
				}
				var h wire.Header
				if h.Parse(out) != nil || h.Status != 0 || len(out) < 72 || int(le.Uint32(out[68:])) != n {
					t.Fatalf("cipher %d, size %d: invalid response %#x", id, n, h.Status)
				}
				if h.Command == wire.CmdRead && !bytes.Equal(out[80:], data) {
					t.Fatalf("cipher %d: corrupted %d-byte read", id, n)
				}
				r.bulk.release()
			}
		}
	}
}

// The pipeline answers frames in order, seals with the reply's cipher,
// handles frames up to the maximum size, and rejects oversized frames.
func TestPipeline(t *testing.T) {
	server, client := net.Pipe()
	key := make([]byte, 16)
	rand.Read(key)
	enc, _ := newTransformCipher(cipherAES128GCM, key)
	result := make(chan error, 1)
	go func() {
		result <- pipeline(server, func(frame []byte) (reply, error) {
			if frame[0] == 'E' {
				return reply{msg: append([]byte(nil), frame...), seal: enc, session: 7}, nil
			}
			if frame[0] == 'X' {
				return reply{}, errors.New("handler failed")
			}
			return reply{msg: append([]byte("ok:"), frame...)}, nil
		})
	}()
	big := make([]byte, maxIO+100)
	rand.Read(big)
	big[0] = 'b'
	frames := [][]byte{[]byte("one"), big, append([]byte("E-sealed"), make([]byte, 100)...), []byte("two")}
	go func() {
		for _, f := range frames {
			writeFrame(client, f)
		}
	}()
	read := func() []byte {
		var h [4]byte
		if _, err := io.ReadFull(client, h[:]); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, int(h[1])<<16|int(h[2])<<8|int(h[3]))
		if _, err := io.ReadFull(client, b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, f := range frames {
		got := read()
		if f[0] == 'E' {
			plain, err := enc.open(got)
			if err != nil || !bytes.Equal(plain, f) {
				t.Fatalf("sealed reply: %v", err)
			}
			continue
		}
		if !bytes.Equal(got, append([]byte("ok:"), f...)) {
			t.Fatalf("reply %q out of order or corrupted", got[:min(len(got), 16)])
		}
	}
	go writeFrame(client, []byte("X"))
	select {
	case err := <-result:
		if err == nil || err.Error() != "handler failed" {
			t.Fatalf("pipeline returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pipeline did not stop after a handler error")
	}

	// A frame larger than maxFrame closes the connection.
	server, client = net.Pipe()
	go func() { result <- pipeline(server, func([]byte) (reply, error) { return reply{}, nil }) }()
	go client.Write([]byte{0, 0xff, 0xff, 0xff})
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("accepted an oversized frame")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("oversized frame was not rejected")
	}
}
