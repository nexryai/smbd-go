//go:build linux || darwin

package main

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"

	"github.com/macos-fuse-t/go-smb2/vfs"
	"golang.org/x/sys/unix"
)

type disk struct {
	root    *os.Root
	mu      sync.Mutex
	next    vfs.VfsHandle
	handles map[vfs.VfsHandle]*os.File
	names   map[vfs.VfsHandle]string
}

func relative(p string) string {
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return "."
	}
	return p
}

func attrs(info os.FileInfo, err error) (*vfs.Attributes, error) {
	if err != nil {
		return nil, err
	}
	st, ok := vfs.CompatStat(info)
	if !ok {
		return nil, syscall.EIO
	}
	a := new(vfs.Attributes)
	switch {
	case info.IsDir():
		a.SetFileType(vfs.FileTypeDirectory)
	case info.Mode().IsRegular():
		a.SetFileType(vfs.FileTypeRegularFile)
	default:
		return nil, syscall.EACCES
	}
	a.SetDeviceNumber(st.Dev)
	a.SetInodeNumber(st.Ino)
	a.SetLinkCount(st.Nlink)
	a.SetSizeBytes(uint64(info.Size()))
	a.SetDiskSizeBytes(uint64(st.Blocks) * 512)
	a.SetUnixMode(uint32(info.Mode()))
	a.SetPermissions(vfs.NewPermissionsFromMode(uint32(info.Mode().Perm())))
	a.SetUID(st.UID)
	a.SetGID(st.GID)
	a.SetAccessTime(st.Atime)
	a.SetLastDataModificationTime(st.Mtime)
	a.SetLastStatusChangeTime(st.Ctime)
	a.SetBirthTime(st.Btime)
	return a, nil
}

func (d *disk) file(h vfs.VfsHandle) *os.File {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.handles[h] // os.File operations return ErrInvalid on a nil receiver.
}

func (d *disk) Open(p string, flags, mode int) (vfs.VfsHandle, error) {
	p = relative(p)
	f, err := d.root.OpenFile(p, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, os.FileMode(mode)&0700)
	if err != nil {
		return 0, err
	}
	if _, err := attrs(f.Stat()); err != nil {
		f.Close()
		return 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.names == nil {
		d.names = make(map[vfs.VfsHandle]string)
	}
	d.next++
	d.handles[d.next], d.names[d.next] = f, p
	return d.next, nil
}

func (d *disk) OpenDir(p string) (vfs.VfsHandle, error) { return d.Open(p, unix.O_DIRECTORY, 0) }
func (d *disk) Close(h vfs.VfsHandle) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := d.handles[h]
	delete(d.handles, h)
	delete(d.names, h)
	return f.Close()
}
func (d *disk) GetAttr(h vfs.VfsHandle) (*vfs.Attributes, error) {
	if h == 0 {
		return attrs(d.root.Stat("."))
	}
	return attrs(d.file(h).Stat())
}
func (d *disk) Lookup(h vfs.VfsHandle, p string) (*vfs.Attributes, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if h != 0 && d.handles[h] == nil {
		return nil, syscall.EBADF
	}
	return attrs(d.root.Lstat(path.Join(d.names[h], relative(p))))
}
func (d *disk) Mkdir(p string, mode int) (*vfs.Attributes, error) {
	p = relative(p)
	if err := d.root.Mkdir(p, os.FileMode(mode)&0700); err != nil {
		return nil, err
	}
	return attrs(d.root.Stat(p))
}
func (d *disk) Read(h vfs.VfsHandle, b []byte, off uint64, _ int) (int, error) {
	return d.file(h).ReadAt(b, int64(off))
}
func (d *disk) Write(h vfs.VfsHandle, b []byte, off uint64, _ int) (int, error) {
	return d.file(h).WriteAt(b, int64(off))
}
func (d *disk) FSync(h vfs.VfsHandle) error              { return d.file(h).Sync() }
func (d *disk) Flush(h vfs.VfsHandle) error              { return d.FSync(h) }
func (d *disk) Truncate(h vfs.VfsHandle, n uint64) error { return d.file(h).Truncate(int64(n)) }

func (d *disk) ReadDir(h vfs.VfsHandle, flags, max int) ([]vfs.DirInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := d.handles[h]
	if flags&vfs.ReadDirRestart != 0 {
		if _, err := f.Seek(0, 0); err != nil {
			return nil, err
		}
	}
	for {
		names, err := f.Readdirnames(max)
		if err != nil {
			return nil, err
		}
		var result []vfs.DirInfo
		for _, name := range names {
			a, err := attrs(d.root.Lstat(path.Join(d.names[h], name)))
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.EACCES) {
				continue
			}
			if err != nil {
				return nil, err
			}
			result = append(result, vfs.DirInfo{Name: name, Attributes: *a})
		}
		if len(result) > 0 {
			return result, nil
		}
		if max <= 0 || len(names) == 0 {
			return nil, io.EOF
		}
	}
}

func (d *disk) Unlink(h vfs.VfsHandle) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, err := d.currentName(h)
	if err != nil {
		return err
	}
	return d.root.Remove(p)
}

// A path can be replaced locally or by another connection after open.
func (d *disk) currentName(h vfs.VfsHandle) (string, error) {
	p := d.names[h]
	info, err := d.handles[h].Stat()
	if err != nil {
		return "", err
	}
	current, err := d.root.Lstat(p)
	if err != nil {
		return "", err
	}
	if p == "." || !os.SameFile(info, current) {
		return "", syscall.EACCES
	}
	return p, nil
}

func (d *disk) Rename(h vfs.VfsHandle, to string, replace int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	from, err := d.currentName(h)
	if err != nil {
		return err
	}
	to = relative(to)
	if replace == 0 {
		err = d.renameExclusive(from, to)
	} else {
		err = d.root.Rename(from, to)
	}
	if err != nil {
		return err
	}
	for id, p := range d.names {
		if p == from || strings.HasPrefix(p, from+"/") {
			d.names[id] = to + p[len(from):]
		}
	}
	return nil
}

// ksmbd_vfs_rename checks RENAME_NOREPLACE while holding the parent
// directory locks. A separate Stat then Rename would lose that guarantee.
func (d *disk) renameExclusive(from, to string) error {
	oldDir, oldName := path.Split(from)
	newDir, newName := path.Split(to)
	if oldName == "." || oldName == ".." || newName == "." || newName == ".." {
		return syscall.EINVAL
	}
	src, err := d.root.OpenFile(relative(oldDir), unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := d.root.OpenFile(relative(newDir), unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer dst.Close()
	return renameNoReplace(int(src.Fd()), oldName, int(dst.Fd()), newName)
}

func (d *disk) SetAttr(h vfs.VfsHandle, a *vfs.Attributes) (*vfs.Attributes, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f := d.handles[h]
	old, err := attrs(f.Stat())
	if err != nil {
		return nil, err
	}
	at, aset := a.GetAccessTime()
	mt, mset := a.GetLastDataModificationTime()
	if aset || mset {
		if !aset {
			at, _ = old.GetAccessTime()
		}
		if !mset {
			mt, _ = old.GetLastDataModificationTime()
		}
		err = unix.Futimes(int(f.Fd()), []unix.Timeval{unix.NsecToTimeval(at.UnixNano()), unix.NsecToTimeval(mt.UnixNano())})
		if err != nil {
			return nil, err
		}
	}
	return attrs(f.Stat())
}
func (d *disk) StatFS(_ vfs.VfsHandle) (*vfs.FSAttributes, error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var s unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &s); err != nil {
		return nil, err
	}
	return new(vfs.FSAttributes).SetBlockSize(uint64(s.Bsize)).SetIOSize(uint64(s.Bsize)).SetBlocks(s.Blocks).SetFreeBlocks(s.Bfree).SetAvailableBlocks(s.Bavail).SetFiles(s.Files).SetFreeFiles(s.Ffree), nil
}

func (*disk) Readlink(vfs.VfsHandle) (string, error) { return "", syscall.ENOTSUP }
func (*disk) Symlink(vfs.VfsHandle, string, int) (*vfs.Attributes, error) {
	return nil, syscall.ENOTSUP
}
func (*disk) Link(vfs.VfsNode, vfs.VfsNode, string) (*vfs.Attributes, error) {
	return nil, syscall.ENOTSUP
}
func (*disk) Listxattr(vfs.VfsHandle) ([]string, error)           { return nil, nil }
func (*disk) Getxattr(vfs.VfsHandle, string, []byte) (int, error) { return 0, syscall.ENOTSUP }
func (*disk) Setxattr(vfs.VfsHandle, string, []byte) error        { return syscall.ENOTSUP }
func (*disk) Removexattr(vfs.VfsHandle, string) error             { return syscall.ENOTSUP }
