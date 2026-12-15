package main

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"syscall"

	"github.com/sonroyaalmerol/go-smb-server/smb/wire"
	"golang.org/x/sys/unix"
)

func (s *session) setInfo(f *handle, msg []byte) ([]byte, error) {
	var r wire.SetInfoRequest
	if r.Parse(msg) != nil || r.InfoType != wire.InfoFile {
		return nil, nt(wire.StatusInvalidParameter)
	}
	b := r.Buffer
	switch r.FileInfoClass {
	case wire.FileDispositionInformation, 64:
		if len(b) < 1 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		if b[0]&1 != 0 {
			if f.name == "." {
				return nil, os.ErrPermission
			}
			// set_file_disposition_info refuses a non-empty directory here;
			// a failure at close would be ignored by clients.
			if err := f.checkEmpty(); err != nil {
				return nil, err
			}
		}
		f.deletePending = b[0]&1 != 0
	case wire.FileEndOfFileInformation:
		if len(b) < 8 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		if err := f.f.Truncate(int64(le.Uint64(b))); err != nil {
			return nil, err
		}
	case wire.FileRenameInformation, 65:
		if len(b) < 20 || int(le.Uint32(b[16:])) > len(b)-20 {
			return nil, nt(wire.StatusInvalidParameter)
		}
		to, err := sharePath(b[20 : 20+int(le.Uint32(b[16:]))])
		if err != nil {
			return nil, err
		}
		from := f.name
		if err := f.rename(f.root, to, b[0]&1 != 0); err != nil {
			return nil, err
		}
		for _, open := range s.files {
			if open.root == f.root && (open.name == from || strings.HasPrefix(open.name, from+"/")) {
				open.name = to + open.name[len(from):]
			}
		}
	case wire.FileBasicInfoClass:
		var a wire.FileBasicInformation
		if a.Parse(b) != nil {
			return nil, nt(wire.StatusInvalidParameter)
		}
		if a.LastAccessTime != 0 || a.LastWriteTime != 0 {
			fi, err := f.f.Stat()
			if err != nil {
				return nil, err
			}
			times := []unix.Timeval{unix.NsecToTimeval(fi.ModTime().UnixNano()), unix.NsecToTimeval(fi.ModTime().UnixNano())}
			for i, v := range []uint64{a.LastAccessTime, a.LastWriteTime} {
				if v != 0 && v != ^uint64(0) {
					times[i] = unix.NsecToTimeval(wire.FiletimeToTime(v).UnixNano())
				}
			}
			if err := unix.Futimes(int(f.f.Fd()), times); err != nil {
				return nil, err
			}
		}
	default:
		return nil, nt(wire.StatusNotSupported)
	}
	return wire.SetInfoResponseAppend(header()), nil
}

func (f *handle) queryInfo(b []byte) ([]byte, error) {
	fi, err := f.f.Stat()
	if err != nil {
		return nil, err
	}
	basic, standard := attributes(fi)
	if f.deletePending {
		standard.DeletePending = 1
	}
	inode := uint64(fi.Sys().(*syscall.Stat_t).Ino)
	var data []byte
	// fixed is the part of a variable-length structure that must fit in
	// the output buffer; the trailing name may be truncated.
	fixed := -1
	switch b[2] {
	case wire.InfoFile:
		name := encodeName(`\` + strings.ReplaceAll(f.name, "/", `\`))
		switch b[3] {
		case wire.FileBasicInfoClass:
			data = basic.Append(nil)
		case wire.FileStandardInfoClass:
			data = standard.Append(nil)
		case 6:
			data = le.AppendUint64(nil, inode)
		case 9:
			data = append(le.AppendUint32(nil, uint32(len(name))), name...)
			fixed = 4
		case wire.FileAllInformation:
			data = basic.Append(nil)
			data = standard.Append(data)
			data = le.AppendUint64(data, inode)
			data = append(data, make([]byte, 24)...)
			le.PutUint32(data[76:], 0x1f01ff)
			data = append(le.AppendUint32(data, uint32(len(name))), name...)
			fixed = 100
		case wire.FileNetworkOpenInformation:
			data = basic.Append(nil)[:32]
			data = le.AppendUint64(data, standard.AllocationSize)
			data = le.AppendUint64(data, standard.EndOfFile)
			data = le.AppendUint32(data, basic.FileAttributes)
			data = le.AppendUint32(data, 0)
		case 7: // FileEaInformation: no extended attributes are exposed.
			data = le.AppendUint32(nil, 0)
		case 8: // FileAccessInformation
			data = le.AppendUint32(nil, f.access)
		case 14: // FilePositionInformation: I/O uses explicit offsets.
			data = le.AppendUint64(nil, 0)
		case 16: // FileModeInformation
			data = le.AppendUint32(nil, f.options&0x100e)
		case 17: // FileAlignmentInformation
			data = le.AppendUint32(nil, 0)
		case 22: // FileStreamInformation: only the unnamed data stream,
			// omitted like get_file_stream_info when it does not fit.
			if !fi.IsDir() && le.Uint32(b[4:]) >= 24+14 {
				stream := encodeName("::$DATA")
				data = le.AppendUint32(nil, 0)
				data = le.AppendUint32(data, uint32(len(stream)))
				data = le.AppendUint64(data, standard.EndOfFile)
				data = le.AppendUint64(data, standard.AllocationSize)
				data = append(data, stream...)
			}
		case 28: // FileCompressionInformation: not compressed.
			data = le.AppendUint64(nil, standard.AllocationSize)
			data = append(data, make([]byte, 8)...)
		case 35:
			data = le.AppendUint32(nil, basic.FileAttributes)
			data = le.AppendUint32(data, 0)
		default:
			return nil, nt(wire.StatusNotSupported)
		}
	case wire.InfoFilesystem:
		data, err = f.fsInfo(b[3])
		if err != nil {
			return nil, err
		}
		switch b[3] {
		case wire.FileFsVolumeInformation:
			fixed = 18
		case wire.FileFsAttributeInformation:
			fixed = 12
		}
	default:
		return nil, nt(wire.StatusNotSupported)
	}
	return queryInfoReply(data, fixed, int(le.Uint32(b[4:])))
}

// queryInfoReply fits data into the client's output buffer. As in MS-FSA,
// a buffer too small for the fixed part fails with
// STATUS_INFO_LENGTH_MISMATCH (ksmbd's buffer_check_err), while a trailing
// name is truncated with the STATUS_BUFFER_OVERFLOW warning. Windows queries
// FileAllInformation with room for only a short name.
func queryInfoReply(data []byte, fixed, limit int) ([]byte, error) {
	if len(data) <= limit {
		return wire.QueryInfoResponseAppend(header(), data), nil
	}
	if fixed < 0 || limit < fixed {
		return nil, nt(statusInfoLengthMismatch)
	}
	return wire.QueryInfoResponseAppend(header(), data[:limit]), nt(statusBufferOverflow)
}

const (
	statusInfoLengthMismatch = 0xc0000004
	statusBufferOverflow     = 0x80000005
)

func (f *handle) fsInfo(class byte) ([]byte, error) {
	var st unix.Statfs_t
	if err := unix.Fstatfs(int(f.f.Fd()), &st); err != nil {
		return nil, err
	}
	var data []byte
	switch class {
	case wire.FileFsVolumeInformation:
		label := encodeName("files")
		data = make([]byte, 18)
		le.PutUint32(data[8:], 1)
		le.PutUint32(data[12:], uint32(len(label)))
		data = append(data, label...)
	case wire.FileFsAttributeInformation:
		name := encodeName("smbd-go")
		data = le.AppendUint32(nil, 7)
		data = le.AppendUint32(data, 255)
		data = le.AppendUint32(data, uint32(len(name)))
		data = append(data, name...)
	case wire.FileFsSizeInformation, wire.FileFsFullSizeInformation:
		data = le.AppendUint64(nil, st.Blocks)
		data = le.AppendUint64(data, st.Bavail)
		if class == wire.FileFsFullSizeInformation {
			data = le.AppendUint64(data, st.Bfree)
		}
		data = le.AppendUint32(data, uint32(st.Bsize)/512)
		data = le.AppendUint32(data, 512)
	case 4:
		data = le.AppendUint32(nil, 7)
		data = le.AppendUint32(data, 0x10)
	case wire.FileFsSectorSizeInformation:
		data = make([]byte, 28)
		for i := 0; i < 16; i += 4 {
			le.PutUint32(data[i:], 512)
		}
	default:
		return nil, nt(wire.StatusNotSupported)
	}
	return data, nil
}

func (f *handle) enumerate(root *os.Root, msg []byte) ([]byte, error) {
	var r wire.QueryDirectoryRequest
	if r.Parse(msg) != nil {
		return nil, nt(wire.StatusInvalidParameter)
	}
	fixed := map[byte]int{1: 64, 2: 68, 3: 94, 12: 12, 37: 104, 38: 80}[r.FileInformationClass]
	if fixed == 0 {
		return nil, nt(wire.StatusNotSupported)
	}
	if r.Flags&0x11 != 0 || f.pattern == "" {
		if _, err := f.f.Seek(0, 0); err != nil {
			return nil, err
		}
		f.pendingName = ""
		f.pattern = decodeName(r.FileName)
		if f.pattern == "" {
			f.pattern = "*"
		}
	}
	var entries []byte
	prev := -1
	for {
		name := f.pendingName
		if name == "" {
			names, err := f.f.Readdirnames(1)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			name = names[0]
		}
		f.pendingName = ""
		matched, _ := path.Match(strings.ToLower(f.pattern), strings.ToLower(name))
		if !matched {
			continue
		}
		info, err := root.Lstat(path.Join(f.name, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		encoded := encodeName(name)
		size := (fixed + len(encoded) + 7) &^ 7
		if len(entries)+size > int(min(r.OutputBufferLength, maxTransact)) {
			f.pendingName = name
			break
		}
		start := len(entries)
		entries = append(entries, make([]byte, size)...)
		entry := entries[start:]
		if prev >= 0 {
			le.PutUint32(entries[prev:], uint32(start-prev))
		}
		prev = start
		if fixed == 12 {
			le.PutUint32(entry[8:], uint32(len(encoded)))
		} else {
			b, z := attributes(info)
			copy(entry[8:40], b.Append(nil)[:32])
			le.PutUint64(entry[40:], z.EndOfFile)
			le.PutUint64(entry[48:], z.AllocationSize)
			le.PutUint32(entry[56:], b.FileAttributes)
			le.PutUint32(entry[60:], uint32(len(encoded)))
			if fixed == 104 || fixed == 80 {
				le.PutUint64(entry[fixed-8:], uint64(info.Sys().(*syscall.Stat_t).Ino))
			}
		}
		copy(entry[fixed:], encoded)
		if r.Flags&2 != 0 {
			break
		}
	}
	if len(entries) == 0 {
		if f.pendingName != "" {
			return nil, nt(wire.StatusBufferTooSmall)
		}
		return nil, nt(wire.StatusNoMoreFiles)
	}
	return wire.QueryInfoResponseAppend(header(), entries), nil
}
