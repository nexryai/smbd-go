package main

import (
	"bytes"
	"encoding/asn1"
	"errors"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
)

const serverName = "GOSMBD"

// Keep the authenticator's random challenge, and fill in the NetBIOS and
// DNS target attributes that ksmbd also supplies on the wire.
func ntlmChallenge(token, negotiate []byte, raw bool) ([]byte, error) {
	challenge, err := authenticationToken(token)
	if err != nil {
		return nil, err
	}
	if len(challenge) < 48 || len(negotiate) < 16 {
		return nil, errors.New("short NTLMSSP challenge or negotiate token")
	}
	flags := le.Uint32(challenge[20:]) & le.Uint32(negotiate[12:])
	flags |= ntlmssp.FlagNegotiateUnicode | ntlmssp.FlagNegotiateNTLM |
		ntlmssp.FlagTargetTypeServer | ntlmssp.FlagNegotiateTargetInfo | ntlmssp.FlagRequestTarget
	// There is no NTLM version structure or NTLM sealing on this SMB transport.
	flags &^= ntlmssp.FlagNegotiateVersion | ntlmssp.FlagNegotiateSeal
	reply := append([]byte(nil), challenge[:48]...)
	le.PutUint32(reply[20:], flags)
	name := encodeName(serverName)
	le.PutUint16(reply[12:], uint16(len(name)))
	le.PutUint16(reply[14:], uint16(len(name)))
	le.PutUint32(reply[16:], uint32(len(reply)))
	reply = append(reply, name...)
	off := len(reply)
	for _, attr := range []uint16{1, 2, 3, 4} {
		reply = le.AppendUint16(reply, attr)
		reply = le.AppendUint16(reply, uint16(len(name)))
		reply = append(reply, name...)
	}
	reply = le.AppendUint32(reply, 0)
	le.PutUint16(reply[40:], uint16(len(reply)-off))
	le.PutUint16(reply[42:], uint16(len(reply)-off))
	le.PutUint32(reply[44:], uint32(off))
	if raw {
		return reply, nil
	}
	return ntlmssp.WrapSPNEGOChallenge(reply)
}

// Extract the mechToken/responseToken field, not an arbitrary OCTET STRING
// elsewhere in the SPNEGO envelope. The authenticator receives raw NTLMSSP.
func authenticationToken(in []byte) ([]byte, error) {
	if bytes.HasPrefix(in, []byte("NTLMSSP\x00")) {
		return in, nil
	}
	var outer asn1.RawValue
	bad := errors.New("invalid SPNEGO token")
	rest, err := asn1.Unmarshal(in, &outer)
	if err != nil || len(rest) != 0 {
		return nil, bad
	}
	if outer.Class == asn1.ClassApplication && outer.Tag == 0 {
		var mechanism asn1.ObjectIdentifier
		rest, err = asn1.Unmarshal(outer.Bytes, &mechanism)
		if err != nil || !mechanism.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}) {
			return nil, bad
		}
		rest, err = asn1.Unmarshal(rest, &outer)
		if err != nil || len(rest) != 0 {
			return nil, bad
		}
	}
	if outer.Class != asn1.ClassContextSpecific || (outer.Tag != 0 && outer.Tag != 1) {
		return nil, bad
	}
	var fields []asn1.RawValue
	rest, err = asn1.Unmarshal(outer.Bytes, &fields)
	if err != nil || len(rest) != 0 {
		return nil, bad
	}
	for _, field := range fields {
		if field.Class == asn1.ClassContextSpecific && field.Tag == 2 {
			var token []byte
			rest, err = asn1.Unmarshal(field.Bytes, &token)
			if err == nil && len(rest) == 0 && bytes.HasPrefix(token, []byte("NTLMSSP\x00")) {
				return token, nil
			}
		}
	}
	return nil, bad
}
