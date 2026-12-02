package main

import (
	"bytes"
	"encoding/asn1"
	"errors"
)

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
