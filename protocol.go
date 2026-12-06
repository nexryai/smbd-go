package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/sonroyaalmerol/go-smb-server/smb/auth"
	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/signing"
	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

var le = binary.LittleEndian

const maxIO = 65536
const securityMode = wire.SigningEnabled | wire.SigningRequired

type session struct {
	*service
	auth           auth.Authenticator
	signer         *signing.Signer
	dialect        uint16
	preauth        [64]byte
	remote         string
	negotiatedHash [64]byte
	signingContext bool
	capabilities   uint32         // server capabilities sent for SMB 3.0.x
	cipherID       uint16         // SMB 3.1.1 cipher, 0 if none
	crypto         *sessionCrypto // set when the session encrypts
	encryptData    bool           // Session.EncryptData
	id             uint64
	trees          map[uint32]int
	nextTree       uint32
	files          map[[16]byte]*handle
	pipes          map[[16]byte]*rpcPipe
}

func decodeName(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
func encodeName(s string) []byte {
	var b []byte
	for _, v := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, v)
	}
	return b
}
func nt(code uint32) error { return wire.NewNTError(code) }
func status(err error) uint32 {
	var e *wire.NTError
	switch {
	case err == nil:
		return wire.StatusSuccess
	case errors.As(err, &e):
		return e.Status
	case errors.Is(err, os.ErrNotExist):
		return wire.StatusObjectNameNotFound
	// syscall.ENOTEMPTY also matches os.ErrExist, so test it first.
	case errors.Is(err, syscall.ENOTEMPTY):
		return 0xc0000101
	case errors.Is(err, os.ErrExist):
		return wire.StatusObjectNameCollision
	case errors.Is(err, syscall.ENOTDIR):
		return wire.StatusNotADirectory
	case errors.Is(err, syscall.EISDIR):
		return wire.StatusFileIsADirectory
	case errors.Is(err, io.EOF):
		return wire.StatusEndOfFile
	default:
		return wire.StatusAccessDenied
	}
}
func header() []byte { return make([]byte, wire.HeaderSize) }

func (s *session) process(frame []byte) ([]byte, error) {
	// A legacy multi-protocol probe only invites a second, SMB2-format
	// negotiation. No SMB1 session or file commands are accepted.
	if s.dialect == 0 && len(frame) >= 35 && bytes.Equal(frame[:5], []byte("\xffSMBr")) && bytes.Contains(frame[35:], []byte("SMB 2.???\x00")) {
		h := wire.NewHeader(wire.CmdNegotiate)
		h.Flags = wire.FlagServerToRedir
		h.Credit = 1
		return s.negotiateResponse(wire.DialectWildcard, h.Append(nil)), nil
	}
	// Requests arrive in a TRANSFORM_HEADER once the session has keys
	// (smb3_decrypt_req). The whole compound is answered in one transform
	// with the keys in effect now, even if it ends with LOGOFF.
	crypto, sessionID := s.crypto, s.id
	encrypted := isTransform(frame)
	if encrypted {
		id, err := transformSession(frame)
		if err != nil {
			return nil, err
		}
		if crypto == nil || id != sessionID {
			return nil, errors.New("encrypted request without session keys")
		}
		if frame, err = crypto.dec.open(frame); err != nil {
			return nil, err
		}
	}
	out, err := s.processMessages(frame, encrypted)
	if err != nil || !encrypted {
		return out, err
	}
	return crypto.enc.seal(out, sessionID)
}

func (s *session) processMessages(frame []byte, encrypted bool) ([]byte, error) {
	var out []byte
	var previous wire.Header
	var lastID [16]byte
	for index := 0; ; index++ {
		var h wire.Header
		if err := h.Parse(frame); err != nil {
			return nil, err
		}
		if h.IsResponse() || h.StructureSize != 64 || index >= 64 {
			return nil, errors.New("invalid SMB request")
		}
		next := int(h.NextCommand)
		msg := frame
		if next != 0 {
			if next < 64 || next%8 != 0 || next > len(frame)-64 {
				return nil, errors.New("invalid compound offset")
			}
			msg = frame[:next]
		}
		// Encrypted messages are authenticated by the cipher and unsigned.
		if s.signer != nil && !encrypted {
			valid, err := s.signer.Verify(msg)
			if h.Flags&wire.FlagSigned == 0 || !valid || err != nil {
				return nil, errors.New("invalid SMB signature")
			}
		}
		if h.Command == wire.CmdSessionSetup && s.dialect == wire.DialectSMB311 && s.signer == nil {
			s.hashMessage(msg)
		}
		related := h.Flags&wire.FlagRelatedOps != 0
		if related && index == 0 {
			return nil, errors.New("missing compound predecessor")
		}
		if related {
			h.SessionId, h.TreeId = previous.SessionId, previous.TreeId
		} else {
			lastID = [16]byte{}
		}
		slog.Debug("SMB request", "remote", s.remote, "command", h.Command, "message_id", h.MessageId, "session_id", h.SessionId, "tree_id", h.TreeId, "dialect", s.dialect, "encrypted", encrypted)
		var reply []byte
		var err error
		switch {
		// Only error severity stops a related chain; warnings such as
		// STATUS_BUFFER_OVERFLOW still return data.
		case related && previous.Status>>30 == 3:
			err = nt(previous.Status)
		case s.encryptData && !encrypted && h.Command != wire.CmdNegotiate && h.Command != wire.CmdSessionSetup:
			// MS-SMB2 3.3.5.2.9: an encrypted session refuses plain requests.
			slog.Warn("unencrypted request refused", "remote", s.remote, "command", h.Command)
			err = nt(wire.StatusAccessDenied)
		default:
			reply, err = s.dispatch(&h, msg, &lastID)
		}
		h.Status = status(err)
		slog.Debug("SMB response", "remote", s.remote, "command", h.Command, "message_id", h.MessageId, "dialect", s.dialect, "status", fmt.Sprintf("%08x", h.Status))
		if err != nil && len(reply) == 0 {
			reply = (&wire.ErrorResponse{}).Append(header())
		}
		h.Flags = wire.FlagServerToRedir | (h.Flags & wire.FlagRelatedOps)
		h.Credit = max(1, min(h.Credit, 32))
		h.Signature = [16]byte{}
		h.NextCommand = 0
		if next != 0 {
			reply = append(reply, make([]byte, (-len(reply))&7)...)
			h.NextCommand = uint32(len(reply))
		}
		if s.signer != nil && !encrypted {
			h.Flags |= wire.FlagSigned
		}
		h.EncodeAt(reply)
		if s.dialect == wire.DialectSMB311 {
			switch {
			case h.Command == wire.CmdNegotiate && err == nil:
				s.hashMessage(msg)
				s.hashMessage(reply)
				s.negotiatedHash = s.preauth
			case h.Command == wire.CmdSessionSetup && h.Status == wire.StatusMoreProcessingRequired:
				s.hashMessage(reply)
			}
		}
		if s.signer != nil && !encrypted {
			if err := s.signer.Sign(reply); err != nil {
				return nil, err
			}
		}
		out = append(out, reply...)
		if h.Command == wire.CmdLogoff && err == nil {
			s.signer = nil
			s.crypto = nil
			s.encryptData = false
			s.id = 0
			s.preauth = s.negotiatedHash
			s.auth = ntlmssp.NewServer(s.service, serverName)()
		}
		if next == 0 {
			return out, nil
		}
		previous = h
		frame = frame[next:]
	}
}

func (s *session) negotiateResponse(dialect uint16, dst []byte) []byte {
	// GSS InitialContextToken for SPNEGO, offering the NTLMSSP OID.
	const mechanisms = "\x60\x1c\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x12\x30\x10\xa0\x0e\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
	r := wire.NegotiateResponse{ServerGuid: s.guid, SecurityMode: securityMode, DialectRevision: dialect, MaxReadSize: maxIO, MaxWriteSize: maxIO, MaxTransactSize: maxIO, SystemTime: wire.TimeToFiletime(time.Now()), SecurityBuffer: []byte(mechanisms)}
	if dialect == wire.DialectSMB30 || dialect == wire.DialectSMB302 {
		r.Capabilities = s.capabilities
	}
	if dialect == wire.DialectSMB311 {
		params := make([]byte, 38)
		le.PutUint16(params, 1)
		le.PutUint16(params[2:], 32)
		le.PutUint16(params[4:], 1)
		rand.Read(params[6:])
		r.Contexts = []wire.NegotiateContext{{Type: wire.CtxPreauthIntegrity, Data: params}}
		if s.signingContext {
			r.Contexts = append(r.Contexts, wire.NegotiateContext{Type: wire.CtxSigning, Data: []byte{1, 0, 1, 0}})
		}
		// build_encrypt_ctxt: answer with the one chosen cipher, if any.
		if s.cipherID != 0 {
			r.Contexts = append(r.Contexts, wire.NegotiateContext{Type: wire.CtxEncryption, Data: le.AppendUint16([]byte{1, 0}, s.cipherID)})
		}
	}
	return r.Append(dst)
}

func (s *session) hashMessage(msg []byte) {
	hash := sha512.New()
	hash.Write(s.preauth[:])
	hash.Write(msg)
	hash.Sum(s.preauth[:0])
}

func supportsAlgorithm(data []byte, offset int, algorithm uint16) bool {
	if len(data) < offset {
		return false
	}
	count := int(le.Uint16(data))
	if count > (len(data)-offset)/2 {
		return false
	}
	for i := 0; i < count; i++ {
		if le.Uint16(data[offset+2*i:]) == algorithm {
			return true
		}
	}
	return false
}
func (s *session) dispatch(h *wire.Header, msg []byte, lastID *[16]byte) ([]byte, error) {
	switch h.Command {
	case wire.CmdNegotiate:
		var req wire.NegotiateRequest
		if s.dialect != 0 || req.Parse(msg[64:]) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		var best uint16
		for _, d := range req.Dialects {
			if d == wire.DialectSMB30 || d == wire.DialectSMB302 || d == wire.DialectSMB311 || d == wire.DialectWildcard {
				best = max(best, d)
			}
		}
		if best == 0 {
			return nil, nt(wire.StatusNotSupported)
		}
		if best == wire.DialectSMB311 {
			hasSHA512 := false
			for _, ctx := range req.Contexts {
				switch ctx.Type {
				case wire.CtxPreauthIntegrity:
					hasSHA512 = supportsAlgorithm(ctx.Data, 4, 1)
				case wire.CtxSigning:
					if !supportsAlgorithm(ctx.Data, 2, 1) {
						return nil, nt(wire.StatusNotSupported)
					}
					s.signingContext = true
				case wire.CtxEncryption:
					if s.encryption != encryptionOff {
						s.cipherID = chooseCipher(ctx.Data)
					}
				}
			}
			if !hasSHA512 {
				return nil, nt(wire.StatusNotSupported)
			}
		}
		if best != wire.DialectWildcard {
			s.dialect = best
		}
		// SMB 3.0.x negotiates encryption with SMB2_GLOBAL_CAP_ENCRYPTION.
		if (best == wire.DialectSMB30 || best == wire.DialectSMB302) && req.Capabilities&wire.CapEncryption != 0 && s.encryption != encryptionOff {
			s.capabilities = wire.CapEncryption
		}
		return s.negotiateResponse(best, header()), nil
	case wire.CmdSessionSetup:
		var req wire.SessionSetupRequest
		if s.dialect == 0 || s.signer != nil || h.SessionId != s.id || req.Parse(msg) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		tokenIn, err := authenticationToken(req.SecurityBuffer)
		if err != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		res, err := s.auth.Accept(context.Background(), tokenIn)
		if err != nil {
			slog.Warn("authentication rejected", "remote", s.remote, "error", err)
			return nil, nt(wire.StatusLogonFailure)
		}
		if s.id == 0 {
			var b [8]byte
			rand.Read(b[:])
			s.id = le.Uint64(b[:]) | 1
		}
		h.SessionId = s.id
		token := res.OutputToken
		raw := bytes.HasPrefix(req.SecurityBuffer, []byte("NTLMSSP\x00"))
		if res.Identity == nil {
			token, err = ntlmChallenge(token, tokenIn, raw)
			if err != nil {
				return nil, err
			}
		} else if raw {
			token = nil
		}
		if res.Identity == nil {
			slog.Debug("authentication challenge", "remote", s.remote)
			return (&wire.SessionSetupResponse{SecurityBuffer: token}).Append(header()), nt(wire.StatusMoreProcessingRequired)
		}
		var flags uint16
		var crypto *sessionCrypto
		if s.capabilities&wire.CapEncryption != 0 || s.cipherID != 0 {
			// The keys use the same transcript as the signing key.
			crypto, err = newSessionCrypto(s.dialect, s.cipherID, res.SessionKey, s.preauth[:])
			if err != nil {
				return nil, err
			}
			flags = wire.SessionFlagEncryptData
		} else if s.encryption == encryptionRequired {
			slog.Warn("authentication refused: client does not support encryption", "remote", s.remote, "user", res.Identity.Username)
			return nil, nt(wire.StatusAccessDenied)
		}
		reply := (&wire.SessionSetupResponse{SessionFlags: flags, SecurityBuffer: token}).Append(header())
		cipher := "none"
		if crypto != nil {
			cipher = cipherName(crypto.id)
		}
		slog.Info("authentication succeeded", "remote", s.remote, "domain", res.Identity.Domain, "user", res.Identity.Username, "encryption", cipher)
		key := signing.DeriveSigningKey(res.SessionKey)
		if s.dialect == wire.DialectSMB311 {
			// SP800-108 counter mode; ksmbd_gen_smb311_signingkey uses
			// the transcript through the client's last SESSION_SETUP.
			mac := hmac.New(sha256.New, res.SessionKey)
			mac.Write([]byte("\x00\x00\x00\x01SMBSigningKey\x00\x00"))
			mac.Write(s.preauth[:])
			mac.Write([]byte("\x00\x00\x00\x80"))
			key = mac.Sum(nil)[:16]
		}
		s.signer, err = signing.NewSigner(key, signing.AlgoAESCMAC)
		s.crypto, s.encryptData = crypto, crypto != nil
		return reply, err
	}
	if s.signer == nil || h.SessionId != s.id {
		return nil, nt(wire.StatusUserSessionDeleted)
	}
	switch h.Command {
	case wire.CmdTreeConnect:
		var r wire.TreeConnectRequest
		if r.Parse(msg) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		parts := strings.Split(strings.TrimPrefix(decodeName(r.Path), `\\`), `\`)
		if len(parts) != 2 {
			return nil, nt(wire.StatusBadNetworkName)
		}
		if strings.EqualFold(parts[1], "IPC$") {
			h.TreeId = s.addTree(-1)
			slog.Info("share connected", "remote", s.remote, "share", "IPC$", "tree_id", h.TreeId)
			return (&wire.TreeConnectResponse{ShareType: wire.ShareTypePipe, MaximalAccess: 0x1f01ff}).Append(header()), nil
		}
		for i, sh := range s.shares {
			if strings.EqualFold(parts[1], sh.name) {
				h.TreeId = s.addTree(i)
				slog.Info("share connected", "remote", s.remote, "share", sh.name, "tree_id", h.TreeId)
				return (&wire.TreeConnectResponse{ShareType: wire.ShareTypeDisk, MaximalAccess: 0x1f01ff}).Append(header()), nil
			}
		}
		slog.Warn("share rejected", "remote", s.remote, "share", parts[1])
		return nil, nt(wire.StatusBadNetworkName)
	case wire.CmdLogoff:
		slog.Info("session logoff", "remote", s.remote, "session_id", h.SessionId)
		s.closeFiles(0)
		clear(s.trees)
		clear(s.pipes)
		return wire.LogoffResponse{}.Append(header()), nil
	case wire.CmdEcho:
		return wire.FlushResponseAppend(header()), nil
	}
	shareIndex, ok := s.trees[h.TreeId]
	if !ok {
		return nil, nt(wire.StatusNetworkNameDeleted)
	}
	if shareIndex < 0 {
		return s.pipeCommand(h, msg, lastID)
	}
	switch h.Command {
	case wire.CmdTreeDisconnect:
		slog.Debug("share disconnected", "remote", s.remote, "tree_id", h.TreeId)
		s.closeFiles(h.TreeId)
		delete(s.trees, h.TreeId)
		return wire.TreeDisconnectResponse{}.Append(header()), nil
	case wire.CmdCreate:
		return s.create(msg, lastID, h.TreeId, s.shares[shareIndex].root)
	case wire.CmdIoctl:
		var r wire.IoctlRequest
		if r.Parse(msg) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		if r.CtlCode != wire.FSCTLValidateNegotiateInfo {
			return nil, nt(wire.StatusNotSupported)
		}
		info := make([]byte, 24)
		if s.dialect != wire.DialectSMB311 {
			le.PutUint32(info, s.capabilities)
		}
		copy(info[4:], s.guid[:])
		le.PutUint16(info[20:], securityMode)
		le.PutUint16(info[22:], s.dialect)
		return wire.IoctlResponseAppend(header(), r.CtlCode, r.FileId, nil, info, le.Uint32(msg[112:])), nil
	default:
		return s.fileCommand(h, msg, *lastID)
	}
}

func (s *session) addTree(shareIndex int) uint32 {
	s.nextTree++
	s.trees[s.nextTree] = shareIndex
	return s.nextTree
}

func (s *session) closeFiles(tree uint32) {
	for id, f := range s.files {
		if tree == 0 || f.tree == tree {
			f.close(f.root)
			delete(s.files, id)
		}
	}
}
