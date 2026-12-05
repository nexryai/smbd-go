package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Request is one operation on the server's backing directory. Paths are
// slash-separated and relative to the oracle root, which contains one
// directory per share.
type Request struct {
	Op     string `json:"op"`
	Path   string `json:"path,omitempty"`
	Target string `json:"target,omitempty"`
	Off    int64  `json:"off,omitempty"`
	N      int64  `json:"n,omitempty"`
	Seed   uint64 `json:"seed,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	Data   []byte `json:"data,omitempty"`
	Abs    bool   `json:"abs,omitempty"`
}

// Response carries the result of a Request.
type Response struct {
	Err   string   `json:"err,omitempty"`
	Kind  string   `json:"kind,omitempty"`
	Sum   string   `json:"sum,omitempty"`
	Size  int64    `json:"size,omitempty"`
	Stat  *Stat    `json:"stat,omitempty"`
	Names []string `json:"names,omitempty"`
}

// Stat describes a backing path without following a final symlink.
type Stat struct {
	Exists  bool   `json:"exists"`
	Dir     bool   `json:"dir"`
	Regular bool   `json:"regular"`
	Symlink bool   `json:"symlink"`
	Size    int64  `json:"size"`
	Perm    uint32 `json:"perm"`
	ModTime int64  `json:"mtime"`
}

// Backing inspects and prepares the directory the server exports, either
// in-process or through a command running on the server host.
type Backing struct {
	call  func(Request) (Response, error)
	close func() error
}

// Local returns a Backing that operates on root in this process.
func Local(root string) (*Backing, error) {
	h, err := newHandler(root)
	if err != nil {
		return nil, err
	}
	return &Backing{call: func(r Request) (Response, error) { return h.handle(r), nil }, close: h.root.Close}, nil
}

// Remote starts argv, which must run Serve on the server host, and talks to
// it over stdin and stdout.
func Remote(argv []string) (*Backing, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty backing command")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	b, err := pipeBacking(in, out)
	b.close = func() error {
		in.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			cmd.Process.Kill()
			return errors.New("backing oracle did not exit")
		}
	}
	return b, err
}

// pipeBacking talks to an oracle that reads requests from in and writes
// responses to out.
func pipeBacking(in io.WriteCloser, out io.Reader) (*Backing, error) {
	scanner := bufio.NewScanner(out)
	scanner.Buffer(make([]byte, 1<<20), 64<<20)
	var mu sync.Mutex
	b := &Backing{close: in.Close}
	b.call = func(r Request) (Response, error) {
		mu.Lock()
		defer mu.Unlock()
		line, err := json.Marshal(r)
		if err != nil {
			return Response{}, err
		}
		if _, err := in.Write(append(line, '\n')); err != nil {
			return Response{}, fmt.Errorf("backing oracle: %w", err)
		}
		if !scanner.Scan() {
			return Response{}, fmt.Errorf("backing oracle exited: %v", scanner.Err())
		}
		var resp Response
		return resp, json.Unmarshal(scanner.Bytes(), &resp)
	}
	return b, nil
}

// Serve answers newline-delimited JSON requests for root until in ends.
func Serve(root string, in io.Reader, out io.Writer) error {
	h, err := newHandler(root)
	if err != nil {
		return err
	}
	defer h.root.Close()
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 1<<20), 64<<20)
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	for scanner.Scan() {
		var r Request
		resp := Response{Err: "malformed request", Kind: "other"}
		if err := json.Unmarshal(scanner.Bytes(), &r); err == nil {
			resp = h.handle(r)
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return scanner.Err()
}

type handler struct {
	dir  string
	root *os.Root
}

func newHandler(dir string) (*handler, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &handler{dir: dir, root: root}, nil
}

func (h *handler) handle(r Request) (resp Response) {
	err := h.do(r, &resp)
	if err != nil {
		resp = Response{Err: err.Error(), Kind: "other"}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			resp.Kind = "notexist"
		case errors.Is(err, fs.ErrExist):
			resp.Kind = "exist"
		}
	}
	return resp
}

func (h *handler) do(r Request, resp *Response) error {
	p := path.Clean(r.Path)
	switch r.Op {
	case "hash":
		f, err := h.root.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		var src io.Reader = f
		if r.Off != 0 || r.N >= 0 {
			n := r.N
			if n < 0 {
				n = fi.Size() - r.Off
			}
			src = io.NewSectionReader(f, r.Off, n)
		}
		resp.Sum, resp.Size, err = SumReader(src)
		if err == nil && r.Off == 0 && r.N < 0 {
			resp.Size = fi.Size()
		}
		return err
	case "stat":
		st := &Stat{}
		resp.Stat = st
		fi, err := h.root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		*st = Stat{Exists: true, Dir: fi.IsDir(), Regular: fi.Mode().IsRegular(), Symlink: fi.Mode()&fs.ModeSymlink != 0,
			Size: fi.Size(), Perm: uint32(fi.Mode().Perm()), ModTime: fi.ModTime().UnixNano()}
		return nil
	case "write":
		f, err := h.root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		var src io.Reader = Pattern(r.Seed).Reader(0, r.N)
		if r.Data != nil {
			src = bytes.NewReader(r.Data)
		}
		n, err := io.CopyBuffer(f, src, make([]byte, 1<<20))
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		resp.Size = n
		return err
	case "mkdir":
		return h.root.MkdirAll(p, 0700)
	case "remove":
		return h.root.RemoveAll(p)
	case "chmod":
		return h.root.Chmod(p, fs.FileMode(r.Mode))
	case "symlink":
		target := r.Target
		if r.Abs {
			target = filepath.Join(h.dir, filepath.FromSlash(r.Target))
		}
		return h.root.Symlink(target, p)
	case "list":
		f, err := h.root.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		names, err := f.Readdirnames(-1)
		sort.Strings(names)
		resp.Names = names
		return err
	case "truncate":
		f, err := h.root.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0600)
		if err != nil {
			return err
		}
		err = f.Truncate(r.N)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	case "rename":
		return h.root.Rename(p, path.Clean(r.Target))
	default:
		return fmt.Errorf("unknown op %q", r.Op)
	}
}

// Error is returned for failed backing operations.
type Error struct {
	Op, Path, Msg, Kind string
}

func (e *Error) Error() string { return fmt.Sprintf("backing %s %s: %s", e.Op, e.Path, e.Msg) }
func (e *Error) Is(target error) bool {
	return (e.Kind == "notexist" && target == fs.ErrNotExist) || (e.Kind == "exist" && target == fs.ErrExist)
}

func (b *Backing) do(r Request) (Response, error) {
	resp, err := b.call(r)
	if err != nil {
		return resp, err
	}
	if resp.Err != "" {
		return resp, &Error{Op: r.Op, Path: r.Path, Msg: resp.Err, Kind: resp.Kind}
	}
	return resp, nil
}

// Close stops the oracle.
func (b *Backing) Close() error { return b.close() }

// Hash returns the SHA-256 and size of the whole file.
func (b *Backing) Hash(p string) (string, int64, error) {
	resp, err := b.do(Request{Op: "hash", Path: p, N: -1})
	return resp.Sum, resp.Size, err
}

// HashRange returns the SHA-256 of n bytes at off and how many were read.
func (b *Backing) HashRange(p string, off, n int64) (string, int64, error) {
	resp, err := b.do(Request{Op: "hash", Path: p, Off: off, N: n})
	return resp.Sum, resp.Size, err
}

// Stat describes p without following a final symlink.
func (b *Backing) Stat(p string) (Stat, error) {
	resp, err := b.do(Request{Op: "stat", Path: p})
	if resp.Stat == nil {
		return Stat{}, err
	}
	return *resp.Stat, err
}

// WritePattern writes n bytes of Pattern(seed) to p with mode 0600 and
// returns their SHA-256.
func (b *Backing) WritePattern(p string, seed uint64, n int64) (string, error) {
	_, err := b.do(Request{Op: "write", Path: p, Seed: seed, N: n})
	return Pattern(seed).Sum(0, n), err
}

// WriteBytes replaces p with data.
func (b *Backing) WriteBytes(p string, data []byte) error {
	_, err := b.do(Request{Op: "write", Path: p, Data: data})
	return err
}

// Mkdir creates p and missing parents with mode 0700.
func (b *Backing) Mkdir(p string) error { _, err := b.do(Request{Op: "mkdir", Path: p}); return err }

// RemoveAll removes p and everything below it.
func (b *Backing) RemoveAll(p string) error {
	_, err := b.do(Request{Op: "remove", Path: p})
	return err
}

// Chmod changes the permission bits of p.
func (b *Backing) Chmod(p string, mode fs.FileMode) error {
	_, err := b.do(Request{Op: "chmod", Path: p, Mode: uint32(mode)})
	return err
}

// Symlink creates p pointing at target. With abs, target is relative to
// the oracle root and is stored as an absolute host path.
func (b *Backing) Symlink(target, p string, abs bool) error {
	_, err := b.do(Request{Op: "symlink", Path: p, Target: target, Abs: abs})
	return err
}

// List returns the sorted names in directory p.
func (b *Backing) List(p string) ([]string, error) {
	resp, err := b.do(Request{Op: "list", Path: p})
	return resp.Names, err
}

// Truncate creates p if needed and sets its size, leaving a sparse hole.
func (b *Backing) Truncate(p string, size int64) error {
	_, err := b.do(Request{Op: "truncate", Path: p, N: size})
	return err
}

// Rename moves from to to on the host.
func (b *Backing) Rename(from, to string) error {
	_, err := b.do(Request{Op: "rename", Path: from, Target: to})
	return err
}
