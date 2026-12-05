package main

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"log/slog"
	"strings"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
)

const (
	rpcRequest  = 0
	rpcResponse = 2
	rpcFault    = 3
	rpcBind     = 11
	rpcBindAck  = 12
)

var srvsvcSyntax = []byte("\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88\x03\x00\x00\x00")
var ndr32Syntax = []byte("\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60\x02\x00\x00\x00")
var inheritedFID = [16]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}

type rpcPipe struct {
	tree          uint32
	contexts      map[uint16]bool
	input, output []byte
}

func (s *session) pipeCommand(h *wire.Header, msg []byte, lastID *[16]byte) ([]byte, error) {
	body := msg[64:]
	switch h.Command {
	case wire.CmdTreeDisconnect:
		delete(s.trees, h.TreeId)
		for id, p := range s.pipes {
			if p.tree == h.TreeId {
				delete(s.pipes, id)
			}
		}
		return wire.TreeDisconnectResponse{}.Append(header()), nil
	case wire.CmdCreate:
		var r wire.CreateRequest
		if r.Parse(msg) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		name := strings.TrimLeft(decodeName(r.Name), `\`)
		slog.Debug("pipe open", "remote", s.remote, "name", name)
		if strings.HasPrefix(strings.ToLower(name), `pipe\`) {
			name = name[5:]
		}
		if !strings.EqualFold(name, "srvsvc") {
			return nil, nt(wire.StatusObjectNameNotFound)
		}
		if len(s.pipes) >= 32 {
			return nil, nt(wire.StatusInsufficientResources)
		}
		if s.pipes == nil {
			s.pipes = make(map[[16]byte]*rpcPipe)
		}
		rand.Read(lastID[:])
		s.pipes[*lastID] = &rpcPipe{tree: h.TreeId}
		return (&wire.CreateResponse{CreateAction: wire.FileOpened, FileAttributes: 0x80, FileId: *lastID}).Append(header()), nil
	}
	var offset int
	switch h.Command {
	case wire.CmdClose:
		offset = 8
	case wire.CmdRead, wire.CmdWrite:
		offset = 16
	case wire.CmdIoctl:
		offset = 8
	default:
		return nil, nt(wire.StatusNotSupported)
	}
	if len(body) < offset+16 {
		return nil, nt(wire.StatusInvalidParameter)
	}
	id := [16]byte(body[offset : offset+16])
	if h.Flags&wire.FlagRelatedOps != 0 && id == inheritedFID {
		id = *lastID
	}
	p := s.pipes[id]
	if p == nil || p.tree != h.TreeId {
		return nil, nt(wire.StatusInvalidHandle)
	}
	switch h.Command {
	case wire.CmdClose:
		delete(s.pipes, id)
		return (&wire.CloseResponse{}).Append(header()), nil
	case wire.CmdRead:
		var r wire.ReadRequest
		if r.Parse(msg) != nil || r.Length > maxIO {
			return nil, nt(wire.StatusInvalidParameter)
		}
		if len(p.output) == 0 {
			return nil, nt(0xc00000d9)
		} // STATUS_PIPE_EMPTY
		return wire.ReadResponseAppend(header(), p.read(r.Length)), nil
	case wire.CmdWrite:
		var r wire.WriteRequest
		if r.Parse(msg) != nil || len(r.Data)+len(p.input) > maxIO || len(p.output) != 0 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		p.input = append(p.input, r.Data...)
		if len(p.input) >= 16 && len(p.input) >= int(le.Uint16(p.input[8:])) {
			out, err := p.call(p.input, s.shares)
			p.input = nil
			if err != nil {
				return nil, err
			}
			p.output = out
		}
		return wire.WriteResponseAppend(header(), r.Length), nil
	case wire.CmdIoctl:
		if len(body) < 56 || le.Uint16(body) != 57 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		code := le.Uint32(body[4:])
		if code != wire.FSCTLPipeTransceive {
			return nil, nt(wire.StatusNotSupported)
		}
		if len(p.input) != 0 || len(p.output) != 0 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		start, count := int(le.Uint32(body[24:])), int(le.Uint32(body[28:]))
		if start < 120 || start > len(msg) || count > len(msg)-start {
			return nil, nt(wire.StatusInvalidParameter)
		}
		out, err := p.call(msg[start:start+count], s.shares)
		if err != nil {
			return nil, err
		}
		p.output = out
		data := p.read(le.Uint32(body[44:]))
		reply := wire.IoctlResponseAppend(header(), code, id, nil, data, le.Uint32(body[48:]))
		if len(p.output) > 0 {
			return reply, nt(0x80000005)
		} // STATUS_BUFFER_OVERFLOW
		return reply, nil
	}
	return nil, nt(wire.StatusNotSupported)
}

func (p *rpcPipe) read(limit uint32) []byte {
	n := min(len(p.output), int(limit))
	data := p.output[:n]
	p.output = p.output[n:]
	return data
}

func rpcReply(kind byte, call uint32, body []byte) []byte {
	h := make([]byte, 16)
	h[0], h[2], h[3], h[4] = 5, kind, 3, 0x10
	le.PutUint16(h[8:], uint16(len(h)+len(body)))
	le.PutUint32(h[12:], call)
	return append(h, body...)
}

func (p *rpcPipe) call(msg []byte, shares []share) ([]byte, error) {
	if len(msg) >= 16 {
		slog.Debug("rpc request", "ptype", msg[2], "flags", msg[3], "drep", fmt.Sprintf("%x", msg[4:8]), "frag_length", le.Uint16(msg[8:]), "auth_length", le.Uint16(msg[10:]), "length", len(msg))
	}
	if len(msg) < 16 || msg[0] != 5 || msg[1] != 0 || msg[3]&3 != 3 || le.Uint32(msg[4:]) != 0x10 || int(le.Uint16(msg[8:])) != len(msg) || le.Uint16(msg[10:]) != 0 {
		return nil, nt(wire.StatusInvalidParameter)
	}
	call := le.Uint32(msg[12:])
	b := msg[16:]
	switch msg[2] {
	case rpcBind:
		return p.bind(call, b)
	case rpcRequest:
		if len(b) < 8 || msg[3]&0x80 != 0 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		ctx, op := le.Uint16(b[4:]), le.Uint16(b[6:])
		reply := make([]byte, 8)
		le.PutUint16(reply[4:], ctx)
		if !p.contexts[ctx] || op != 15 {
			reply = le.AppendUint32(reply, 0x1c010002) // nca_s_op_rng_error
			reply = le.AppendUint32(reply, 0)
			return rpcReply(rpcFault, call, reply), nil
		}
		stub, err := shareEnum(b[8:], shares)
		if err != nil {
			return nil, err
		}
		le.PutUint32(reply, uint32(len(stub)))
		return rpcReply(rpcResponse, call, append(reply, stub...)), nil
	default:
		return nil, nt(wire.StatusNotSupported)
	}
}

func (p *rpcPipe) bind(call uint32, b []byte) ([]byte, error) {
	if len(b) < 12 || b[8] == 0 {
		return nil, nt(wire.StatusInvalidParameter)
	}
	contexts := make(map[uint16]bool)
	// BIND_ACK: transfer sizes, association ID and NUL-terminated secondary address.
	address := []byte("\\PIPE\\srvsvc\x00")
	reply := append([]byte(nil), b[:4]...)
	reply = le.AppendUint32(reply, 1)
	reply = le.AppendUint16(reply, uint16(len(address)))
	reply = append(reply, address...)
	reply = append(reply, make([]byte, (-len(reply))&3)...)
	reply = append(reply, b[8], 0, 0, 0)
	count := int(b[8])
	b = b[12:]
	for range count {
		if len(b) < 24 || int(b[2])*20 > len(b)-24 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		id, n := le.Uint16(b), int(b[2])
		result := uint16(2)
		reason := uint16(1)
		syntax := make([]byte, 20)
		if bytes.Equal(b[4:24], srvsvcSyntax) {
			reason = 2
			for i := 0; i < n; i++ {
				if bytes.Equal(b[24+i*20:44+i*20], ndr32Syntax) {
					result, reason = 0, 0
					syntax = ndr32Syntax
					contexts[id] = true
					break
				}
			}
		}
		reply = le.AppendUint16(reply, result)
		reply = le.AppendUint16(reply, reason)
		reply = append(reply, syntax...)
		b = b[24+n*20:]
	}
	if len(b) != 0 {
		return nil, nt(wire.StatusInvalidParameter)
	}
	p.contexts = contexts
	return rpcReply(rpcBindAck, call, reply), nil
}

func shareEnum(b []byte, shares []share) ([]byte, error) {
	invalid := nt(wire.StatusInvalidParameter)
	if len(b) < 4 {
		return nil, invalid
	}
	if le.Uint32(b) != 0 {
		if len(b) < 16 {
			return nil, invalid
		}
		count := int(le.Uint32(b[12:]))
		if count > (len(b)-16)/2 {
			return nil, invalid
		}
		end := 16 + ((count*2 + 3) &^ 3)
		if end > len(b) {
			return nil, invalid
		}
		b = b[end:]
	} else {
		b = b[4:]
	}
	if len(b) < 20 {
		return nil, invalid
	}
	level := le.Uint32(b)
	if le.Uint32(b[4:]) != level {
		return nil, invalid
	}
	if level > 1 {
		return appendU32(nil, level, level, 0, 0, 0, 124), nil // ERROR_INVALID_LEVEL
	}
	pos := 12
	if le.Uint32(b[8:]) != 0 {
		if len(b) < 28 || le.Uint32(b[12:]) != 0 || le.Uint32(b[16:]) != 0 {
			return nil, invalid
		}
		pos = 20
	}
	resume := le.Uint32(b[pos+4:])
	if resume != 0 && len(b) < pos+12 {
		return nil, invalid
	}
	type entry struct {
		name, comment string
		kind          uint32
	}
	entries := make([]entry, 0, len(shares)+1)
	for _, sh := range shares {
		kind := uint32(0)
		if strings.HasSuffix(sh.name, "$") {
			kind = 0x80000000
		}
		entries = append(entries, entry{name: sh.name, kind: kind})
	}
	entries = append(entries, entry{name: "IPC$", comment: "Remote IPC", kind: 0x80000003})
	total := uint32(len(entries))
	start := uint32(0)
	if resume != 0 {
		start = min(total, le.Uint32(b[pos+8:]))
	}
	budget := le.Uint32(b[pos:])
	entries = entries[start:]
	size := uint32(24)
	count := uint32(0)
	for _, e := range entries {
		size += 4 + uint32(len(ndrString(nil, e.name)))
		if level == 1 {
			size += 8 + uint32(len(ndrString(nil, e.comment)))
		}
		if size > budget {
			break
		}
		count++
	}
	entries = entries[:count]
	stub := appendU32(nil, level, level, 1, count)
	if count == 0 {
		stub = le.AppendUint32(stub, 0)
	} else {
		stub = appendU32(stub, 2, count)
	}
	for i, e := range entries {
		stub = le.AppendUint32(stub, uint32(3+i*2))
		if level == 1 {
			stub = appendU32(stub, e.kind, uint32(4+i*2))
		}
	}
	for _, e := range entries {
		stub = ndrString(stub, e.name)
		if level == 1 {
			stub = ndrString(stub, e.comment)
		}
	}
	stub = appendU32(stub, total, resume)
	if resume != 0 {
		stub = le.AppendUint32(stub, start+count)
	}
	result := uint32(0)
	if start+count < total {
		result = 234
	} // ERROR_MORE_DATA
	return le.AppendUint32(stub, result), nil
}

func appendU32(b []byte, values ...uint32) []byte {
	for _, v := range values {
		b = le.AppendUint32(b, v)
	}
	return b
}

func ndrString(b []byte, value string) []byte {
	data := encodeName(value + "\x00")
	n := uint32(len(data) / 2)
	b = appendU32(b, n, 0, n)
	b = append(b, data...)
	return append(b, make([]byte, (-len(b))&3)...)
}
