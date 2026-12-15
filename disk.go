package main

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
	"golang.org/x/sys/unix"
)

type handle struct {
	f             *os.File
	root          *os.Root
	tree          uint32
	name          string
	access        uint32 // granted access mask, generic rights mapped
	options       uint32 // CreateOptions
	deletePending bool
	pendingName   string
	pattern       string
}

func sharePath(raw []byte) (string, error) {
	if len(raw)%2 != 0 {
		return "", nt(wire.StatusInvalidParameter)
	}
	name := strings.ReplaceAll(decodeName(raw), `\`, "/")
	if name == "" {
		return ".", nil
	}
	if !fs.ValidPath(name) || strings.ContainsAny(name, ":\x00") {
		return "", os.ErrPermission
	}
	return name, nil
}

func (s *session) create(msg []byte, lastID *[16]byte, tree uint32, root *os.Root) ([]byte, error) {
	var r wire.CreateRequest
	if r.Parse(msg) != nil {
		return nil, nt(wire.StatusInvalidParameter)
	}
	if len(s.files) >= 1024 {
		return nil, nt(wire.StatusInsufficientResources)
	}
	name, err := sharePath(r.Name)
	if err != nil {
		return nil, err
	}
	slog.Debug("create requested", "remote", s.remote, "path", name, "disposition", r.CreateDisposition, "options", r.CreateOptions)
	fi, err := root.Lstat(name)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if exists && !fi.IsDir() && !fi.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	// smb2_open reports a name collision for FILE_CREATE before it compares
	// the requested and existing file types.
	if exists && r.CreateDisposition == wire.FileCreate {
		return nil, os.ErrExist
	}
	isDir := r.CreateOptions&wire.FileDirectoryFile != 0
	if exists {
		if isDir && !fi.IsDir() {
			return nil, syscall.ENOTDIR
		}
		if fi.IsDir() && r.CreateOptions&0x40 != 0 {
			return nil, syscall.EISDIR
		}
		isDir = fi.IsDir()
	}
	flags := unix.O_NOFOLLOW | unix.O_NONBLOCK
	if r.DesiredAccess&(0x40000000|0x10000000|2|4) != 0 {
		flags |= os.O_RDWR
	}
	action := wire.FileOpened
	switch r.CreateDisposition {
	case wire.FileOpen:
	case wire.FileCreate:
		if exists {
			return nil, os.ErrExist
		}
		flags |= os.O_CREATE | os.O_EXCL
	case wire.FileOpenIf:
		flags |= os.O_CREATE
	case wire.FileOverwrite:
		flags |= os.O_TRUNC | os.O_RDWR
		action = wire.FileOverwritten
	case wire.FileOverwriteIf, wire.FileSupersede:
		flags |= os.O_TRUNC | os.O_CREATE | os.O_RDWR
		action = wire.FileOverwritten
	default:
		return nil, nt(wire.StatusInvalidParameter)
	}
	if !exists && flags&os.O_CREATE != 0 {
		action = wire.FileCreated
	}
	if isDir {
		if flags&os.O_TRUNC != 0 {
			return nil, syscall.EISDIR
		}
		if !exists && flags&os.O_CREATE != 0 {
			if err := root.Mkdir(name, 0700); err != nil {
				return nil, err
			}
		}
		flags = unix.O_DIRECTORY | unix.O_NOFOLLOW
	}
	f, err := root.OpenFile(name, flags, 0600)
	if err != nil {
		return nil, err
	}
	fi, err = f.Stat()
	if err != nil || (!fi.Mode().IsRegular() && !fi.IsDir()) {
		f.Close()
		return nil, os.ErrPermission
	}
	// Do not accept delete-on-close on the share root.
	pending := r.CreateOptions&wire.FileDeleteOnClose != 0
	if pending && name == "." {
		f.Close()
		return nil, os.ErrPermission
	}
	rand.Read(lastID[:])
	s.files[*lastID] = &handle{f: f, root: root, tree: tree, name: name, access: mapAccess(r.DesiredAccess), options: r.CreateOptions, deletePending: pending}
	basic, standard := attributes(fi)
	resp := wire.CreateResponse{CreateAction: action, CreationTime: basic.CreationTime, LastAccessTime: basic.LastAccessTime, LastWriteTime: basic.LastWriteTime, ChangeTime: basic.ChangeTime, FileAttributes: basic.FileAttributes, AllocationSize: standard.AllocationSize, EndOfFile: standard.EndOfFile, FileId: *lastID}
	return resp.Append(header()), nil
}

// mapAccess expands generic rights as smb_map_generic_desired_access does.
// MAXIMUM_ALLOWED is reported as full access: the service user's OS
// permissions decide what actually succeeds.
func mapAccess(desired uint32) uint32 {
	const (
		genericRead    = 0x00120089
		genericWrite   = 0x00120116
		genericExecute = 0x001200a0
		genericAll     = 0x001f01ff
	)
	access := desired &^ 0xf2000000
	for bit, flags := range map[uint32]uint32{0x80000000: genericRead, 0x40000000: genericWrite, 0x20000000: genericExecute, 0x10000000: genericAll, 0x02000000: genericAll} {
		if desired&bit != 0 {
			access |= flags
		}
	}
	return access
}

func attributes(fi os.FileInfo) (wire.FileBasicInformation, wire.FileStandardInformation) {
	t := wire.TimeToFiletime(fi.ModTime())
	b := wire.FileBasicInformation{CreationTime: t, LastAccessTime: t, LastWriteTime: t, ChangeTime: t, FileAttributes: 0x80}
	st := fi.Sys().(*syscall.Stat_t)
	size := wire.FileStandardInformation{EndOfFile: uint64(fi.Size()), AllocationSize: uint64(st.Blocks) * 512, NumberOfLinks: uint32(st.Nlink)}
	if fi.IsDir() {
		b.FileAttributes = 0x10
		size.Directory = 1
		size.EndOfFile = 0
		size.AllocationSize = 0
	}
	return b, size
}

func (f *handle) checkName(root *os.Root) error {
	if f.name == "." {
		return os.ErrPermission
	}
	info, err := f.f.Stat()
	if err != nil {
		return err
	}
	current, err := root.Lstat(f.name)
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return os.ErrNotExist
	}
	return nil
}

// checkEmpty returns ENOTEMPTY (STATUS_DIRECTORY_NOT_EMPTY) for a directory
// that still has entries, using a separate descriptor so that a running
// directory enumeration on the handle keeps its position.
func (f *handle) checkEmpty() error {
	fi, err := f.f.Stat()
	if err != nil || !fi.IsDir() {
		return err
	}
	if err := f.checkName(f.root); err != nil {
		return err
	}
	d, err := f.root.OpenFile(f.name, unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(1)
	if len(names) > 0 {
		return syscall.ENOTEMPTY
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func (f *handle) close(root *os.Root) error {
	defer f.f.Close()
	if !f.deletePending {
		return nil
	}
	if err := f.checkName(root); err != nil {
		return err
	}
	return root.Remove(f.name)
}

// ksmbd_vfs_rename performs its no-replace check under a directory lock.
// Use the host's atomic no-replace operation relative to pinned parents.
func (f *handle) rename(root *os.Root, to string, replace bool) error {
	if err := f.checkName(root); err != nil {
		return err
	}
	if to == "." {
		return os.ErrPermission
	}
	// Like ksmbd_vfs_rename, never replace a symlink or other entry that
	// the share does not expose.
	if fi, err := root.Lstat(to); err == nil && !fi.IsDir() && !fi.Mode().IsRegular() {
		return os.ErrPermission
	}
	if replace {
		return root.Rename(f.name, to)
	}
	src, err := root.OpenFile(path.Dir(f.name), unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := root.OpenFile(path.Dir(to), unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dst.Close()
	return renameNoReplace(int(src.Fd()), path.Base(f.name), int(dst.Fd()), path.Base(to))
}

func (s *session) fileCommand(h *wire.Header, msg []byte, previous [16]byte, single *reply) ([]byte, error) {
	var off int
	switch h.Command {
	case wire.CmdClose, wire.CmdFlush, wire.CmdQueryDirectory:
		off = 8
	case wire.CmdRead, wire.CmdWrite, wire.CmdSetInfo:
		off = 16
	case wire.CmdQueryInfo:
		off = 24
	default:
		return nil, nt(wire.StatusNotSupported)
	}
	b := msg[64:]
	if len(b) < off+16 {
		return nil, nt(wire.StatusInvalidParameter)
	}
	id := [16]byte(b[off : off+16])
	if h.Flags&wire.FlagRelatedOps != 0 && id == inheritedFID {
		id = previous
	}
	f := s.files[id]
	if f == nil || f.tree != h.TreeId {
		return nil, nt(wire.StatusInvalidHandle)
	}
	if debugLog {
		if h.Command == wire.CmdQueryInfo || h.Command == wire.CmdSetInfo {
			slog.Debug("file operation", "remote", s.remote, "command", h.Command, "path", f.name, "info_type", b[2], "info_class", b[3])
		} else {
			slog.Debug("file operation", "remote", s.remote, "command", h.Command, "path", f.name)
		}
	}
	switch h.Command {
	case wire.CmdClose:
		var r wire.CloseResponse
		if le.Uint16(b[2:])&1 != 0 {
			fi, err := f.f.Stat()
			if err != nil {
				return nil, err
			}
			a, z := attributes(fi)
			r = wire.CloseResponse{Flags: 1, CreationTime: a.CreationTime, LastAccessTime: a.LastAccessTime, LastWriteTime: a.LastWriteTime, ChangeTime: a.ChangeTime, FileAttributes: a.FileAttributes, AllocationSize: z.AllocationSize, EndOfFile: z.EndOfFile}
		}
		delete(s.files, id)
		return r.Append(header()), f.close(f.root)
	case wire.CmdFlush:
		return wire.FlushResponseAppend(header()), f.f.Sync()
	case wire.CmdRead:
		var r wire.ReadRequest
		if r.Parse(msg) != nil || r.Length > maxIO {
			return nil, nt(wire.StatusInvalidParameter)
		}
		var reply []byte
		if single == nil || r.Length < minBulk {
			reply = wire.ReadResponseAlloc(header(), int(r.Length))
		} else {
			// Only initialize the fixed part; ReadAt fills the payload and
			// ReadResponseSetCount excludes any unread tail.
			single.bulk = getBuffer(transformHeaderSize + 80 + int(r.Length))
			dst := single.bulk.data[transformHeaderSize:]
			clear(dst[:wire.HeaderSize])
			reply = wire.ReadResponseAlloc(dst[:wire.HeaderSize], 0)
			reply = reply[:80+int(r.Length)]
		}
		n, err := f.f.ReadAt(reply[80:], int64(r.Offset))
		if n > 0 && errors.Is(err, io.EOF) {
			err = nil
		}
		return wire.ReadResponseSetCount(reply, 64, n), err
	case wire.CmdWrite:
		var r wire.WriteRequest
		if r.Parse(msg) != nil || r.Length > maxIO {
			return nil, nt(wire.StatusInvalidParameter)
		}
		n, err := f.f.WriteAt(r.Data, int64(r.Offset))
		return wire.WriteResponseAppend(header(), uint32(n)), err
	case wire.CmdQueryDirectory:
		return f.enumerate(f.root, msg)
	case wire.CmdQueryInfo:
		return f.queryInfo(b)
	case wire.CmdSetInfo:
		return s.setInfo(f, msg)
	default:
		return nil, nt(wire.StatusNotSupported)
	}
}
