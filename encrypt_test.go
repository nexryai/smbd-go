package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Test vectors from Microsoft's "SMB 3.1.1 Encryption in Windows 10",
// appendix A. The client's EncryptionKey is the server's decryption key.
var encryptionVectors = []struct {
	name                    string
	cipher                  uint16
	sessionKey, preauth     string
	serverDec, serverEnc    string
	request, requestPlain   string
	response, responsePlain string
	responseNonce           string
}{
	{
		name:       "AES-128-GCM",
		cipher:     cipherAES128GCM,
		sessionKey: "419FDDF34C1E001909D362AE7FB6AF79",
		preauth:    "B23F3CBFD69487D9832B79B1594A367CDD950909B774C3A4C412B4FCEA9EDDDBA7DB256BA2EA30E977F11F9B113247578E0E915C6D2A513B8F2FCA5707DC8770",
		serverDec:  "A2F5E80E5D59103034F32E52F698E5EC",
		serverEnc:  "748C50868C90F302962A5C35F5F9A8BF",
		request: `FD534D42BD73D97D2BC9001BCAFAC0FDFF5FEEBCC7D6822D269CAF48904C664C0000000087000000
			0000010025000000001000006ECDD2A7AFC7B47763057A041B8FD4DAFFE990B70C9E09D36C084E02
			D14EF247F8BDE38ACF6256F8B1D3B56F77FBDEB312FEA5E92CBCC1ED8FB2EBBFAA75E49A4A394BB4
			4576545567C24D4C014D47C9FBDFDAFD2C4F9B72F8D256452620A299F48E29E53D6B61D1C13A19E9
			1AF013F00D17E3ABC2FC3D36C8C1B6B93973253852DBD442E46EE8`,
		requestPlain: `FE534D4240000100000000000900010008000000000000000500000000000000FFFE000001000000
			25000000001000000000000000000000000000000000000031007000170000000000000000000000
			0600000004000000010000000400000000000000000000007000000000000000536D623320656E63
			72797074696F6E2074657374696E67`,
		response: `FD534D42ACBE1CB7ED343ADF1725EF144D90D4B0E06831DD2E8EB7B4000000000000000050000000
			00000100250000000010000026BBBF949983A6C1C796559D0F2C510CB651D1F7B6AC8DED32A2A0B8
			F2D793A815C6F6B848D69767A215841A42D400AE6DDB5F0B44173A014973321FDD7950DA6179159B
			82E03C9E18A050FF0EA1C967`,
		responsePlain: `FE534D4240000100000000000900010001000000000000000500000000000000FFFE000001000000
			25000000001000000000000000000000000000000000000011000000170000000000000000000000`,
		responseNonce: "E06831DD2E8EB7B400000000",
	},
	{
		name:       "AES-128-CCM",
		cipher:     cipherAES128CCM,
		sessionKey: "07B7F69C1E2581662DF6987E88F9E891",
		preauth:    "DECF98A420718718F22090D3580FCC5E484BD310FA1268210C6E86335A8891E767F5BCD99FA5A7859D665AD07A73EA94E1BCDB7CFA69A6962A28A244138340B1",
		serverDec:  "DFAAA31AAE40A2485D47AC4DF09FDA1D",
		serverEnc:  "95C544AEF6072680DA1CE49A68A97FA6",
		request: `FD534D42E89551D666DAB8993488F5A97103116C9F6F1EAAD7E9F24AACD38F000000000087000000
			00000100210000000010000056A74778199A9D2B6E9C3A376FD88D27680694FED253A313BEB07381
			AE8689F973ACDB8D716E4477803BCE53A92E1B81FA3E965AD9AF2C89C08CE66A344664453B8FC881
			18EDC9814CF58E92AA465E6EFB09958A9FDAD96FBD55B36A710C30D5E7C64AD7B9449F9F17EDD024
			FE8BA79154F340A82740D1D5180C69B0A2DE6A4BA893BD55D3210E`,
		requestPlain: `FE534D4240000100000000000900010008000000000000000500000000000000FFFE000001000000
			21000000001000000000000000000000000000000000000031007000170000000000000000000000
			0500000004000000010000000400000000000000000000007000000000000000536D623320656E63
			72797074696F6E2074657374696E67`,
		response: `FD534D42DD33EC41A927DD51476FE887C2D3C136D96831DD2E8EB7B4000000000000000050000000
			000001002100000000100000F783157E0F6F1C055D746753CA16D20C21088E2A67564E056C2F68A7
			F14F226C3BD809B7A2D52E5FE4ECF49821BC6001733430CF174E2764B3CCB213AAD8BB9FBAF6C15E
			13D9120965390E004A96A3F7`,
		responsePlain: `FE534D4240000100000000000900010001000000000000000500000000000000FFFE000001000000
			21000000001000000000000000000000000000000000000011000000170000000000000000000000`,
	},
}

func TestEncryptionVectors(t *testing.T) {
	for _, v := range encryptionVectors {
		t.Run(v.name, func(t *testing.T) {
			c, err := newSessionCrypto(wire.DialectSMB311, v.cipher, unhex(t, v.sessionKey), unhex(t, v.preauth))
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(kdf(unhex(t, v.sessionKey), "SMBC2SCipherKey\x00", unhex(t, v.preauth), 128)); !strings.EqualFold(got, v.serverDec) {
				t.Fatalf("decryption key %s, want %s", got, v.serverDec)
			}
			if got := hex.EncodeToString(kdf(unhex(t, v.sessionKey), "SMBS2CCipherKey\x00", unhex(t, v.preauth), 128)); !strings.EqualFold(got, v.serverEnc) {
				t.Fatalf("encryption key %s, want %s", got, v.serverEnc)
			}
			if id, err := transformSession(unhex(t, v.request)); err != nil || id != le.Uint64(unhex(t, v.request)[44:]) {
				t.Fatalf("transform header: %#x, %v", id, err)
			}
			plain, err := c.dec.open(unhex(t, v.request))
			if err != nil || !bytes.Equal(plain, unhex(t, v.requestPlain)) {
				t.Fatalf("decrypted request %x, %v", plain, err)
			}
			// The server's own key opens the server's response.
			plain, err = c.enc.open(unhex(t, v.response))
			if err != nil || !bytes.Equal(plain, unhex(t, v.responsePlain)) {
				t.Fatalf("decrypted response %x, %v", plain, err)
			}
			if v.responseNonce != "" {
				sealed := c.enc.(gcmCipher).sealNonce(unhex(t, v.responsePlain), le.Uint64(unhex(t, v.response)[44:]), [12]byte(unhex(t, v.responseNonce)))
				if !bytes.Equal(sealed, unhex(t, v.response)) {
					t.Fatalf("sealed response\n%x\nwant\n%x", sealed, unhex(t, v.response))
				}
			}
			// Any flipped bit in the header's authenticated part, the tag,
			// or the ciphertext must be rejected.
			for _, off := range []int{4, 20, 40, 44, 60, len(unhex(t, v.request)) - 1} {
				bad := unhex(t, v.request)
				bad[off] ^= 1
				if _, err := c.dec.open(bad); err == nil {
					t.Errorf("accepted a request modified at byte %d", off)
				}
			}
			// The client-to-server key cannot open server-to-client data.
			if _, err := c.dec.open(unhex(t, v.response)); err == nil {
				t.Error("decryption key opened a response")
			}
		})
	}
}

func TestEncryptionRoundTripAndKeys(t *testing.T) {
	key := make([]byte, 16)
	rand.Read(key)
	preauth := make([]byte, 64)
	rand.Read(preauth)
	msg := bytes.Repeat([]byte("smb3 payload "), 9000)
	for _, tc := range []struct {
		dialect, cipher uint16
		keyLen          int
		name            string
	}{
		{wire.DialectSMB30, 0, 16, "AES-128-CCM"},
		{wire.DialectSMB302, 0, 16, "AES-128-CCM"},
		{wire.DialectSMB311, cipherAES128CCM, 16, "AES-128-CCM"},
		{wire.DialectSMB311, cipherAES128GCM, 16, "AES-128-GCM"},
		{wire.DialectSMB311, cipherAES256GCM, 32, "AES-256-GCM"},
	} {
		c, err := newSessionCrypto(tc.dialect, tc.cipher, key, preauth)
		if err != nil {
			t.Fatal(err)
		}
		if cipherName(c.id) != tc.name {
			t.Fatalf("dialect %#x cipher %d: got %s", tc.dialect, tc.cipher, cipherName(c.id))
		}
		sealed, err := c.enc.seal(msg, 0x1234)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(sealed, []byte("smb3 payload")) {
			t.Fatalf("%s: plaintext visible in the transform", tc.name)
		}
		if id, err := transformSession(sealed); err != nil || id != 0x1234 {
			t.Fatalf("%s: transform session %#x, %v", tc.name, id, err)
		}
		again, _ := c.enc.seal(msg, 0x1234)
		if bytes.Equal(sealed[20:36], again[20:36]) {
			t.Fatalf("%s: nonce reused", tc.name)
		}
		plain, err := c.enc.open(sealed)
		if err != nil || !bytes.Equal(plain, msg) {
			t.Fatalf("%s: round trip failed: %v", tc.name, err)
		}
	}
	// SMB 3.1.1 AES-256 keys use L=256 over the same label and context.
	if k := kdf(key, "SMBS2CCipherKey\x00", preauth, 256); len(k) != 32 || bytes.Equal(k[:16], kdf(key, "SMBS2CCipherKey\x00", preauth, 128)) {
		t.Fatal("AES-256 key derivation must differ from the 128-bit key")
	}
	if got := chooseCipher([]byte{3, 0, 3, 0, 4, 0, 2, 0}); got != cipherAES256GCM {
		t.Fatalf("chose %#x, want the first supported (AES-256-GCM)", got)
	}
	if got := chooseCipher([]byte{2, 0, 3, 0, 9, 0}); got != 0 {
		t.Fatalf("chose %#x from unsupported ciphers", got)
	}
	if got := chooseCipher([]byte{9, 0, 2, 0}); got != 0 {
		t.Fatalf("chose %#x from a truncated list", got)
	}
}

// encryptedSession returns an authenticated session that requires
// encryption, plus a client-side sealer and opener for it.
func encryptedSession(t *testing.T, id uint16) (*session, transformCipher, transformCipher, *signing.Signer) {
	t.Helper()
	key := make([]byte, 16)
	rand.Read(key)
	signer, err := signing.NewSigner(key, signing.AlgoAESCMAC)
	if err != nil {
		t.Fatal(err)
	}
	sessionKey, preauth := make([]byte, 16), make([]byte, 64)
	rand.Read(sessionKey)
	rand.Read(preauth)
	c, err := newSessionCrypto(wire.DialectSMB311, id, sessionKey, preauth)
	if err != nil {
		t.Fatal(err)
	}
	s := &session{service: &service{encryption: encryptionAuto}, dialect: wire.DialectSMB311, id: 0x77, signer: signer,
		crypto: c, encryptData: true, trees: map[uint32]int{}, files: map[[16]byte]*handle{}}
	clientEnc, _ := newTransformCipher(c.id, kdf(sessionKey, "SMBC2SCipherKey\x00", preauth, keyBits(c.id)))
	clientDec, _ := newTransformCipher(c.id, kdf(sessionKey, "SMBS2CCipherKey\x00", preauth, keyBits(c.id)))
	return s, clientEnc, clientDec, signer
}

func keyBits(id uint16) int {
	if id == cipherAES256GCM {
		return 256
	}
	return 128
}

func echoRequest(session uint64) []byte {
	h := wire.NewHeader(wire.CmdEcho)
	h.SessionId = session
	h.MessageId = 5
	h.Credit = 1
	return append(h.Append(nil), 4, 0, 0, 0)
}

func TestEncryptedSessionRequests(t *testing.T) {
	for _, id := range []uint16{cipherAES128CCM, cipherAES128GCM, cipherAES256GCM} {
		t.Run(cipherName(id), func(t *testing.T) {
			s, clientEnc, clientDec, signer := encryptedSession(t, id)

			// An encrypted request gets an encrypted, unsigned response.
			sealed, err := clientEnc.seal(echoRequest(s.id), s.id)
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.process(sealed)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := clientDec.open(out)
			if err != nil {
				t.Fatalf("response is not sealed with the server key: %v", err)
			}
			var h wire.Header
			if err := h.Parse(plain); err != nil || h.Status != 0 || h.Command != wire.CmdEcho || h.Flags&wire.FlagSigned != 0 || h.Signature != [16]byte{} {
				t.Fatalf("response header %+v, %v", h, err)
			}

			// A signed but unencrypted request is refused, with a signed reply.
			msg := echoRequest(s.id)
			h.Parse(msg)
			h.Flags |= wire.FlagSigned
			h.EncodeAt(msg)
			if err := signer.Sign(msg); err != nil {
				t.Fatal(err)
			}
			out, err = s.process(msg)
			if err != nil {
				t.Fatal(err)
			}
			if isTransform(out) || h.Parse(out) != nil || h.Status != wire.StatusAccessDenied {
				t.Fatalf("plain request: status %#x, transform %v", h.Status, isTransform(out))
			}
			if ok, err := signer.Verify(out); !ok || err != nil {
				t.Fatal("refusal is not signed")
			}

			// Tampering, a foreign session, or a forged key drops the connection.
			bad := append([]byte(nil), sealed...)
			bad[len(bad)-1] ^= 0x80
			if _, err := s.process(bad); err == nil {
				t.Fatal("accepted a tampered transform")
			}
			other, _ := clientEnc.seal(echoRequest(s.id+1), s.id+1)
			if _, err := s.process(other); err == nil {
				t.Fatal("accepted a transform for another session")
			}
			forged, _ := clientDec.seal(echoRequest(s.id), s.id)
			if _, err := s.process(forged); err == nil {
				t.Fatal("accepted a transform sealed with the server's key")
			}
			short := append([]byte(nil), sealed[:transformHeaderSize+10]...)
			le.PutUint32(short[36:], 10)
			if _, err := s.process(short); err == nil {
				t.Fatal("accepted a transform shorter than an SMB2 header")
			}

			// LOGOFF is answered with the old keys, which are then dropped.
			logoff := wire.NewHeader(wire.CmdLogoff)
			logoff.SessionId = s.id
			sealed, _ = clientEnc.seal(append(logoff.Append(nil), 4, 0, 0, 0), s.id)
			out, err = s.process(sealed)
			if err != nil {
				t.Fatal(err)
			}
			if plain, err = clientDec.open(out); err != nil || h.Parse(plain) != nil || h.Status != 0 {
				t.Fatalf("logoff response: %v", err)
			}
			if s.crypto != nil || s.encryptData {
				t.Fatal("keys survived LOGOFF")
			}
			if _, err := s.process(sealed); err == nil {
				t.Fatal("accepted an encrypted request after LOGOFF")
			}
		})
	}
}

func TestNegotiateOffersEncryption(t *testing.T) {
	ctx := func(typ uint16, data []byte) []byte {
		b := le.AppendUint16(nil, typ)
		b = le.AppendUint16(b, uint16(len(data)))
		b = append(b, 0, 0, 0, 0)
		return append(b, data...)
	}
	negotiate := func(dialect uint16, caps uint32, contexts ...[]byte) []byte {
		h := wire.NewHeader(wire.CmdNegotiate)
		msg := h.Append(nil)
		body := make([]byte, 36)
		le.PutUint16(body, 36)
		le.PutUint16(body[2:], 1)
		le.PutUint32(body[8:], caps)
		body = le.AppendUint16(body, dialect)
		if len(contexts) > 0 {
			for len(body)%8 != 0 {
				body = append(body, 0)
			}
			le.PutUint32(body[28:], uint32(64+len(body)))
			le.PutUint16(body[32:], uint16(len(contexts)))
			for i, c := range contexts {
				if i > 0 {
					for len(body)%8 != 0 {
						body = append(body, 0)
					}
				}
				body = append(body, c...)
			}
		}
		return append(msg, body...)
	}
	preauth := append(le.AppendUint16(le.AppendUint16(le.AppendUint16(nil, 1), 32), 1), make([]byte, 32)...)
	for _, tc := range []struct {
		name, mode string
		msg        []byte
		cipher     uint16
		caps       uint32
	}{
		{"3.1.1 GCM first", encryptionAuto, negotiate(wire.DialectSMB311, 0, ctx(wire.CtxPreauthIntegrity, preauth), ctx(wire.CtxEncryption, []byte{2, 0, 2, 0, 1, 0})), cipherAES128GCM, 0},
		{"3.1.1 off", encryptionOff, negotiate(wire.DialectSMB311, 0, ctx(wire.CtxPreauthIntegrity, preauth), ctx(wire.CtxEncryption, []byte{1, 0, 2, 0})), 0, 0},
		{"3.1.1 no context", encryptionAuto, negotiate(wire.DialectSMB311, 0, ctx(wire.CtxPreauthIntegrity, preauth)), 0, 0},
		{"3.0.2 capability", encryptionAuto, negotiate(wire.DialectSMB302, wire.CapEncryption), 0, wire.CapEncryption},
		{"3.0.2 without", encryptionRequired, negotiate(wire.DialectSMB302, 0), 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &session{service: &service{encryption: tc.mode}}
			out, err := s.process(tc.msg)
			if err != nil {
				t.Fatal(err)
			}
			if s.cipherID != tc.cipher || s.capabilities != tc.caps {
				t.Fatalf("cipher %#x caps %#x, want %#x %#x", s.cipherID, s.capabilities, tc.cipher, tc.caps)
			}
			var r wire.Header
			if err := r.Parse(out); err != nil || r.Status != 0 {
				t.Fatalf("negotiate status %#x, %v", r.Status, err)
			}
			if got := le.Uint32(out[64+24:]); got != tc.caps {
				t.Fatalf("response capabilities %#x, want %#x", got, tc.caps)
			}
			want := le.AppendUint16(le.AppendUint16(le.AppendUint16(nil, wire.CtxEncryption), 4), 0)
			want = append(want, 0, 0, 1, 0)
			want = le.AppendUint16(want, tc.cipher)
			if found := bytes.Contains(out, want); found != (tc.cipher != 0) {
				t.Fatalf("encryption context in response: %v, want %v", found, tc.cipher != 0)
			}
		})
	}
}
