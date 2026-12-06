package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// tc is one end-to-end case. It owns a directory in each share named after
// the test, and every helper checks contents with SHA-256 on both the client
// mount and the server's backing directory.
type tc struct {
	*testing.T
	h   *harness
	dir string
}

func (h *harness) begin(t *testing.T) *tc {
	t.Helper()
	c := &tc{T: t, h: h, dir: path.Base(t.Name())}
	mark := h.log.mark()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("server events during %s:\n%s", t.Name(), h.log.notable(mark, 15))
			t.Logf("server log during %s:\n%s", t.Name(), h.log.since(mark, 30))
		}
	})
	if err := os.Mkdir(c.local(""), 0700); err != nil {
		t.Fatalf("create test directory through the client: %v", err)
	}
	st := c.stat("")
	if !st.Exists || !st.Dir || st.Perm != 0700 {
		t.Fatalf("backing test directory: %+v, want a 0700 directory", st)
	}
	return c
}

// local is the client path of rel inside the test directory of "files".
func (c *tc) local(rel string) string { return c.on("files", rel) }

// on is the client path of rel inside the test directory of share.
func (c *tc) on(share, rel string) string {
	return filepath.Join(c.h.mounts[share].dir, c.dir, filepath.FromSlash(rel))
}

// remote is the backing path of rel inside the test directory of "files".
func (c *tc) remote(rel string) string { return c.remoteOn("files", rel) }

func (c *tc) remoteOn(share, rel string) string { return path.Join(share, c.dir, rel) }

func (c *tc) stat(rel string) Stat {
	c.Helper()
	st, err := c.h.backing.Stat(c.remote(rel))
	if err != nil {
		c.Fatal(err)
	}
	return st
}

// write creates or truncates the client file and copies r into it.
func (c *tc) write(rel string, r io.Reader) (string, int64) {
	c.Helper()
	return c.writeAt(c.local(rel), r)
}

func (c *tc) writeAt(name string, r io.Reader) (string, int64) {
	c.Helper()
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		c.Fatal(err)
	}
	sum, n, err := SumReader(io.TeeReader(r, f))
	if err != nil {
		f.Close()
		c.Fatalf("write %s: %v", name, err)
	}
	if err := f.Close(); err != nil {
		c.Fatalf("close %s: %v", name, err)
	}
	return sum, n
}

func (c *tc) writePattern(rel string, seed uint64, n int64) string {
	c.Helper()
	sum, written := c.write(rel, Pattern(seed).Reader(0, n))
	if written != n {
		c.Fatalf("wrote %d of %d bytes", written, n)
	}
	return sum
}

func (c *tc) writeBytes(rel string, b []byte) string {
	c.Helper()
	sum, _ := c.write(rel, bytes.NewReader(b))
	return sum
}

// expect verifies the file through the client and on the backing store.
func (c *tc) expect(rel, sum string, size int64) {
	c.Helper()
	c.expectFile("files", rel, sum, size)
}

func (c *tc) expectFile(share, rel, sum string, size int64) {
	c.Helper()
	c.expectBacking(c.remoteOn(share, rel), sum, size)
	c.expectClient(c.on(share, rel), sum, size)
}

func (c *tc) expectClient(name, sum string, size int64) {
	c.Helper()
	fi, err := os.Stat(name)
	if err != nil {
		c.Fatalf("client stat: %v", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() != size {
		c.Fatalf("client %s: mode %v size %d, want a regular file of %d bytes", name, fi.Mode(), fi.Size(), size)
	}
	got, n := c.clientSum(name)
	if got != sum || n != size {
		c.Fatalf("client %s: sha256 %s (%d bytes), want %s (%d bytes)", name, got, n, sum, size)
	}
}

// expectClientEventually allows the client's attribute cache to expire
// before it must report the expected contents.
func (c *tc) expectClientEventually(name, sum string, size int64) {
	c.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		fi, err := os.Stat(name)
		if err == nil && fi.Size() == size {
			if got, n := c.clientSum(name); got == sum && n == size {
				return
			}
		}
		if time.Now().After(deadline) {
			c.expectClient(name, sum, size)
			return
		}
		c.Logf("client view of %s is stale (%v, %v); retrying", name, fi, err)
		time.Sleep(500 * time.Millisecond)
	}
}

func (c *tc) clientSum(name string) (string, int64) {
	c.Helper()
	f, err := os.Open(name)
	if err != nil {
		c.Fatalf("client open: %v", err)
	}
	defer f.Close()
	sum, n, err := SumReader(f)
	if err != nil {
		c.Fatalf("client read %s: %v", name, err)
	}
	return sum, n
}

func (c *tc) expectBacking(p, sum string, size int64) {
	c.Helper()
	st, err := c.h.backing.Stat(p)
	if err != nil {
		c.Fatal(err)
	}
	if !st.Regular || st.Size != size {
		c.Fatalf("backing %s: %+v, want a regular file of %d bytes", p, st, size)
	}
	got, n, err := c.h.backing.Hash(p)
	if err != nil {
		c.Fatal(err)
	}
	if got != sum || n != size {
		c.Fatalf("backing %s: sha256 %s (%d bytes), want %s (%d bytes)", p, got, n, sum, size)
	}
}

// expectGone verifies that rel exists neither on the client nor on the
// backing store.
func (c *tc) expectGone(rel string) {
	c.Helper()
	c.expectGoneOn("files", rel)
}

func (c *tc) expectGoneOn(share, rel string) {
	c.Helper()
	if _, err := os.Lstat(c.on(share, rel)); !errors.Is(err, fs.ErrNotExist) {
		c.Fatalf("client %s: %v, want not exist", c.on(share, rel), err)
	}
	st, err := c.h.backing.Stat(c.remoteOn(share, rel))
	if err != nil {
		c.Fatal(err)
	}
	if st.Exists {
		c.Fatalf("backing %s still exists: %+v", c.remoteOn(share, rel), st)
	}
}

// keep records a file that must survive until the remount check.
func (c *tc) keep(rel, sum string, size int64) { c.keepOn("files", rel, sum, size) }

func (c *tc) keepOn(share, rel, sum string, size int64) {
	c.h.ledger = append(c.h.ledger, kept{share: share, rel: path.Join(c.dir, rel), sum: sum, size: size})
}

// wantErr checks the error class of a failed client operation.
func (c *tc) wantErr(what string, err, target error) {
	c.Helper()
	if err == nil {
		c.Fatalf("%s succeeded, want %v", what, target)
	}
	if target != nil && !errors.Is(err, target) {
		c.Fatalf("%s: %v, want %v", what, err, target)
	}
}

func (c *tc) ok(err error) {
	c.Helper()
	if err != nil {
		c.Fatal(err)
	}
}

func (c *tc) list(rel string) []string {
	c.Helper()
	names, err := c.h.backing.List(c.remote(rel))
	if err != nil {
		c.Fatal(err)
	}
	return names
}

func (c *tc) clientList(rel string) map[string]int64 {
	c.Helper()
	entries, err := os.ReadDir(c.local(rel))
	if err != nil {
		c.Fatal(err)
	}
	out := make(map[string]int64)
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			c.Fatal(err)
		}
		size := fi.Size()
		if fi.IsDir() {
			size = -1
		}
		out[e.Name()] = size
	}
	return out
}

func (c *tc) expectBackingNames(rel string, want ...string) {
	c.Helper()
	slices.Sort(want)
	if got := c.list(rel); !slices.Equal(got, want) {
		c.Fatalf("backing %s holds %q, want %q", c.remote(rel), got, want)
	}
}

// model is an in-memory copy of a file that tests edit through the client.
type model struct {
	*tc
	rel  string
	data []byte
}

func (m *model) verify(step string) {
	m.Helper()
	m.Logf("%s: %d bytes, sha256 %s", step, len(m.data), SumBytes(m.data))
	m.expect(m.rel, SumBytes(m.data), int64(len(m.data)))
}

func (m *model) writeAt(b []byte, off int64) {
	if end := off + int64(len(b)); end > int64(len(m.data)) {
		m.data = append(m.data, make([]byte, end-int64(len(m.data)))...)
	}
	copy(m.data[off:], b)
}

func (m *model) truncate(n int64) {
	if n <= int64(len(m.data)) {
		m.data = m.data[:n]
	} else {
		m.data = append(m.data, make([]byte, n-int64(len(m.data)))...)
	}
}

const windowsClient = runtime.GOOS == "windows"

// firstDiff returns the index of the first differing byte, or -1.
func firstDiff(a, b []byte) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return min(len(a), len(b))
	}
	return -1
}

func filepathJoin(dir, rel string) string { return filepath.Join(dir, filepath.FromSlash(rel)) }

func longName(n int) string { return strings.Repeat("n", n) }

func seedOf(parts ...any) uint64 {
	var h uint64 = 14695981039346656037
	for _, b := range []byte(fmt.Sprint(parts...)) {
		h ^= uint64(b)
		h *= 1099511628211
	}
	return h
}
