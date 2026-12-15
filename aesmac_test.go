package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/encryption"
	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
)

// RFC 4493, section 4.
func TestCMACVectors(t *testing.T) {
	key, _ := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
	msg, _ := hex.DecodeString("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
	s, err := newCMACSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int]string{
		0:  "bb1d6929e95937287fa37d129b756746",
		16: "070a16b46b4d4144f79bdd9dd04a287c",
		40: "dfa66747de9ae63030ca32611497c827",
		64: "51f0bebf7e3b9d92fc49741779363cfe",
	} {
		if got := s.sum(msg[:n]); hex.EncodeToString(got[:]) != want {
			t.Errorf("CMAC of %d bytes = %x, want %s", n, got, want)
		}
	}
}

// The fast signer and CCM must match go-smb-server's reference
// implementations for every length class, including multi-chunk messages.
func TestFastCryptoMatchesReference(t *testing.T) {
	key := make([]byte, 16)
	rand.Read(key)
	fast, _ := newCMACSigner(key)
	ref, _ := signing.NewSigner(key, signing.AlgoAESCMAC)
	refCCM, _ := encryption.NewAESCCM(key)
	ccm, _ := newCCM(key)
	for _, n := range []int{64, 65, 79, 80, 81, 4095, 4096, 16 << 10, 16<<10 + 1, 65536 + 64, 1<<20 + 7} {
		msg := make([]byte, n)
		rand.Read(msg)
		a, b := bytes.Clone(msg), bytes.Clone(msg)
		fast.Sign(a)
		ref.Sign(b)
		if !bytes.Equal(a, b) {
			t.Fatalf("signature of %d bytes differs from the reference", n)
		}
		if ok, err := fast.Verify(b); !ok || err != nil {
			t.Fatalf("Verify rejected a valid %d-byte message", n)
		}
		b[n-1] ^= 1
		if ok, _ := fast.Verify(b); ok {
			t.Fatalf("Verify accepted a modified %d-byte message", n)
		}

		sealed, err := refCCM.Seal(msg, 0x42)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := ccm.open(sealed)
		if err != nil || !bytes.Equal(plain, msg) {
			t.Fatalf("CCM could not open the reference's %d-byte transform: %v", n, err)
		}
		own, _ := ccm.seal(msg, 0x42)
		if plain, err := refCCM.Open(bytes.Clone(own)); err != nil || !bytes.Equal(plain, msg) {
			t.Fatalf("the reference could not open our %d-byte transform: %v", n, err)
		}
		own[len(own)-1] ^= 1
		if _, err := ccm.open(own); err == nil {
			t.Fatalf("CCM accepted a modified %d-byte transform", n)
		}
	}
}

func BenchmarkCMAC(b *testing.B) {
	s, _ := newCMACSigner(make([]byte, 16))
	msg := make([]byte, 1<<20)
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		s.sum(msg)
	}
}
