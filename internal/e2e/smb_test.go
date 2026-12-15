package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSMB mounts the shares with the operating system's own SMB client and
// runs every case in order against the same server. The last case remounts
// and re-verifies everything the earlier cases left behind.
func TestSMB(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name string
		run  func(*tc)
	}{
		{"SizeBoundaries", testSizeBoundaries},
		{"ServerWrittenFiles", testServerWrittenFiles},
		{"SeekAndPartialRead", testSeekAndPartialRead},
		{"Edit", testEdit},
		{"AtomicReplace", testAtomicReplace},
		{"RenameAndMove", testRenameAndMove},
		{"NoReplaceRename", testNoReplaceRename},
		{"Errors", testErrors},
		{"Permissions", testPermissions},
		{"SymlinkEscape", testSymlinkEscape},
		{"DirectoryListing", testDirectoryListing},
		{"Concurrency", testConcurrency},
		{"Timestamps", testTimestamps},
		{"MultiShare", testMultiShare},
		{"LargeFile", testLargeFile},
		{"SparseBeyond4GiB", testSparseBeyond4GiB},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer h.watchdog(t)()
			c.run(h.begin(t))
		})
	}
	t.Run("Remount", func(t *testing.T) {
		defer h.watchdog(t)()
		testRemount(t, h)
	})
	t.Run("Encryption", func(t *testing.T) { testEncryption(t, h) })
}

// testEncryption checks, from the server's per-request log, that every
// session and every request after authentication of all the earlier cases
// (mounts, share listing, remounts) matches the configured policy.
func testEncryption(t *testing.T, h *harness) {
	w := h.log.stats()
	t.Logf("NOTICE: encryption %s: sessions by cipher %v, %d encrypted and %d plain requests after authentication", h.encryption, w.sessions, w.encrypted, w.plain)
	total := 0
	for _, n := range w.sessions {
		total += n
	}
	if total == 0 {
		t.Fatal("the server logged no authenticated sessions")
	}
	if w.refused > 0 {
		t.Errorf("the server refused %d unencrypted requests from the client", w.refused)
	}
	switch h.encryption {
	case "off":
		if w.sessions["none"] != total || w.encrypted != 0 {
			t.Fatalf("encryption off, but sessions %v and %d encrypted requests", w.sessions, w.encrypted)
		}
	default:
		if n := w.sessions["none"]; n > 0 {
			t.Fatalf("%d of %d sessions were not encrypted: %v", n, total, w.sessions)
		}
		if w.plain > 0 {
			t.Fatalf("%d requests after authentication were not encrypted, e.g.\n%s", w.plain, w.plainSample)
		}
		// A file-sized transfer must have happened inside transforms.
		if w.encrypted < 1000 {
			t.Fatalf("only %d encrypted requests", w.encrypted)
		}
	}
}

// watchdog fails a case that runs longer than SMBD_E2E_CASE_MINUTES
// (default 15) and force-unmounts the shares: a client blocked on an
// unresponsive server can otherwise hang in the kernel beyond go test's
// own timeout. It returns a function that disarms it.
func (h *harness) watchdog(t *testing.T) func() {
	limit := 15 * time.Minute
	if v := os.Getenv("SMBD_E2E_CASE_MINUTES"); v != "" {
		if n, err := time.ParseDuration(v + "m"); err == nil && n > 0 {
			limit = n
		}
	}
	mark := h.log.mark()
	timer := time.AfterFunc(limit, func() {
		t.Errorf("%s did not finish within %v; server log:\n%s", t.Name(), limit, h.log.since(mark, 40))
		for _, share := range shareNames {
			if err := h.forceUnmount(h.mounts[share]); err != nil {
				t.Errorf("force unmount %s: %v", share, err)
			}
		}
	})
	return func() { timer.Stop() }
}

// Sizes around the 512-byte sector, the 4 KiB page, the 64 KiB SMB I/O
// limit, and multi-megabyte files written through the client.
var boundarySizes = []int64{0, 1, 2, 511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537,
	131071, 131072, 131073, 1<<20 + 7, 8<<20 + 3}

func testSizeBoundaries(c *tc) {
	for _, n := range boundarySizes {
		name := fmt.Sprintf("client-%d.bin", n)
		sum := c.writePattern(name, seedOf(c.dir, n), n)
		c.expect(name, sum, n)
		if st := c.stat(name); st.Perm != 0600 {
			c.Fatalf("%s created with mode %o, want 600", name, st.Perm)
		}
		c.keep(name, sum, n)
	}
	listed := c.clientList("")
	for _, n := range boundarySizes {
		if size, ok := listed[fmt.Sprintf("client-%d.bin", n)]; !ok || size != n {
			c.Fatalf("directory listing reports %d bytes for client-%d.bin (present %v)", size, n, ok)
		}
	}
	if len(listed) != len(boundarySizes) {
		c.Fatalf("directory listing has %d entries, want %d: %v", len(listed), len(boundarySizes), listed)
	}
}

func testServerWrittenFiles(c *tc) {
	for _, n := range boundarySizes {
		name := fmt.Sprintf("server-%d.bin", n)
		sum, err := c.h.backing.WritePattern(c.remote(name), seedOf(c.dir, n), n)
		c.ok(err)
		c.expect(name, sum, n)
		c.keep(name, sum, n)
	}
	listed := c.clientList("")
	for _, n := range boundarySizes {
		if size := listed[fmt.Sprintf("server-%d.bin", n)]; size != n {
			c.Fatalf("directory listing reports %d bytes for server-%d.bin", size, n)
		}
	}
}

func testSeekAndPartialRead(c *tc) {
	const size = 3<<20 + 17
	p := Pattern(seedOf(c.dir))
	sum, err := c.h.backing.WritePattern(c.remote("data.bin"), uint64(p), size)
	c.ok(err)
	c.expect("data.bin", sum, size)
	f, err := os.Open(c.local("data.bin"))
	c.ok(err)
	defer f.Close()

	type span struct{ off, n int64 }
	spans := []span{{0, 1}, {0, size}, {65535, 2}, {65536 - 10, 20}, {1<<20 - 3, 65536 + 6},
		{size - 1, 1}, {size - 100, 100}, {131072, 65536}, {7, 3 * 65536}}
	rng := rand.New(rand.NewPCG(seedOf(c.dir), 1))
	for range 200 {
		off := rng.Int64N(size)
		spans = append(spans, span{off, min(1+rng.Int64N(300000), size-off)})
	}
	for i, s := range spans {
		got := make([]byte, s.n)
		n, err := f.ReadAt(got, s.off)
		if n != int(s.n) || (err != nil && !(errors.Is(err, io.EOF) && s.off+s.n == size)) {
			c.Fatalf("ReadAt(%d, %d) = %d, %v", s.off, s.n, n, err)
		}
		want := p.Sum(s.off, s.n)
		if SumBytes(got) != want {
			c.Fatalf("client range [%d,+%d): sha256 %s, want %s", s.off, s.n, SumBytes(got), want)
		}
		if i%10 == 0 {
			bsum, bn, err := c.h.backing.HashRange(c.remote("data.bin"), s.off, s.n)
			c.ok(err)
			if bsum != want || bn != s.n {
				c.Fatalf("backing range [%d,+%d): sha256 %s (%d bytes), want %s", s.off, s.n, bsum, bn, want)
			}
		}
	}

	// Reads that run into or start past end of file.
	buf := make([]byte, 100)
	n, err := f.ReadAt(buf, size-50)
	if n != 50 || !errors.Is(err, io.EOF) || SumBytes(buf[:n]) != p.Sum(size-50, 50) {
		c.Fatalf("ReadAt across EOF = %d, %v", n, err)
	}
	for _, off := range []int64{size, size + 1, size + 1<<20} {
		if n, err := f.ReadAt(buf, off); n != 0 || !errors.Is(err, io.EOF) {
			c.Fatalf("ReadAt(%d) past EOF = %d, %v", off, n, err)
		}
	}

	// Seek relative to the start, the current offset, and the end.
	seek := func(off int64, whence int, want int64) {
		c.Helper()
		got, err := f.Seek(off, whence)
		if err != nil || got != want {
			c.Fatalf("Seek(%d, %d) = %d, %v, want %d", off, whence, got, err, want)
		}
	}
	readSum := func(n, at int64) {
		c.Helper()
		b := make([]byte, n)
		if _, err := io.ReadFull(f, b); err != nil {
			c.Fatalf("read %d bytes at %d: %v", n, at, err)
		}
		if SumBytes(b) != p.Sum(at, n) {
			c.Fatalf("read at %d: sha256 mismatch", at)
		}
	}
	seek(0, io.SeekEnd, size)
	seek(-100, io.SeekEnd, size-100)
	readSum(100, size-100)
	if n, err := f.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		c.Fatalf("Read at EOF = %d, %v", n, err)
	}
	seek(10, io.SeekStart, 10)
	readSum(5, 10)
	seek(20, io.SeekCurrent, 35)
	readSum(7, 35)
	seek(-42, io.SeekCurrent, 0)
	readSum(65537, 0)

	// A sequential read with an odd buffer size reassembles the whole file.
	seek(0, io.SeekStart, 0)
	got, n64, err := SumReader(io.LimitReader(onlyReader{f}, size+1))
	if err != nil || got != sum || n64 != size {
		c.Fatalf("sequential read: %s (%d bytes), %v", got, n64, err)
	}
	c.keep("data.bin", sum, size)
}

// onlyReader hides WriterTo/ReaderFrom so io.Copy uses odd-sized reads.
type onlyReader struct{ r io.Reader }

func (o onlyReader) Read(b []byte) (int, error) { return o.r.Read(b[:min(len(b), 4093)]) }

func testEdit(c *tc) {
	m := &model{tc: c, rel: "doc.bin", data: Pattern(seedOf(c.dir)).Bytes(0, 1<<20+5)}
	c.writeBytes(m.rel, m.data)
	m.verify("initial")

	edit := func(step string, flag int, f func(*os.File)) {
		c.Helper()
		file, err := os.OpenFile(c.local(m.rel), flag, 0)
		c.ok(err)
		f(file)
		c.ok(file.Close())
		m.verify(step)
	}
	patch := func(off, n int64, seed uint64) func(*os.File) {
		return func(f *os.File) {
			b := Pattern(seed).Bytes(0, n)
			if _, err := f.WriteAt(b, off); err != nil {
				c.Fatalf("WriteAt(%d, %d): %v", off, n, err)
			}
			m.writeAt(b, off)
		}
	}
	edit("overwrite across a 64 KiB boundary", os.O_RDWR, patch(65530, 100, 1))
	edit("overwrite the first bytes", os.O_RDWR, patch(0, 10, 2))
	edit("overwrite the last byte", os.O_RDWR, patch(int64(len(m.data))-1, 1, 3))
	edit("append", os.O_WRONLY|os.O_APPEND, func(f *os.File) {
		b := Pattern(4).Bytes(0, 70000)
		if _, err := f.Write(b); err != nil {
			c.Fatal(err)
		}
		m.data = append(m.data, b...)
	})
	for _, n := range []int64{300001, 400000, 0, 12345} {
		edit(fmt.Sprintf("truncate to %d", n), os.O_RDWR, func(f *os.File) {
			c.ok(f.Truncate(n))
			m.truncate(n)
		})
	}
	edit("write past EOF leaves a zero-filled gap", os.O_RDWR, patch(int64(len(m.data))+123457, 999, 5))

	// Many small writes through one handle, then fsync: the backing file
	// must hold them before the handle is closed.
	f, err := os.OpenFile(c.local(m.rel), os.O_RDWR, 0)
	c.ok(err)
	rng := rand.New(rand.NewPCG(seedOf(c.dir), 2))
	for i := range 100 {
		off := rng.Int64N(int64(len(m.data)) + 4096)
		b := Pattern(uint64(100+i)).Bytes(0, 1+rng.Int64N(9000))
		if _, err := f.WriteAt(b, off); err != nil {
			c.Fatal(err)
		}
		m.writeAt(b, off)
	}
	c.ok(f.Sync())
	c.expectBacking(c.remote(m.rel), SumBytes(m.data), int64(len(m.data)))
	got := make([]byte, len(m.data))
	if _, err := f.ReadAt(got, 0); err != nil && !errors.Is(err, io.EOF) {
		c.Fatal(err)
	}
	if !bytes.Equal(got, m.data) {
		c.Fatal("reading through the writing handle returned stale data")
	}
	c.ok(f.Close())
	m.verify("100 random writes and fsync")

	// Reopening with O_TRUNC replaces the contents.
	m.data = Pattern(6).Bytes(0, 77777)
	c.writeBytes(m.rel, m.data)
	m.verify("rewrite with O_TRUNC")
	c.keep(m.rel, SumBytes(m.data), int64(len(m.data)))
}

// testAtomicReplace follows the write-fsync-rename pattern that editors and
// package managers use to replace a file.
func testAtomicReplace(c *tc) {
	var sum string
	var size int64
	for i := range 20 {
		size = int64(i*7919 + i*i*65536)
		f, err := os.OpenFile(c.local("config.tmp"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		c.ok(err)
		var n int64
		sum, n, err = SumReader(io.TeeReader(Pattern(seedOf(c.dir, i)).Reader(0, size), f))
		c.ok(err)
		if n != size {
			c.Fatalf("wrote %d of %d bytes", n, size)
		}
		c.ok(f.Sync())
		c.ok(f.Close())
		c.ok(os.Rename(c.local("config.tmp"), c.local("config")))
		c.expect("config", sum, size)
		c.expectGone("config.tmp")
	}
	if !windowsClient {
		// A reader that opened the old file keeps reading the old contents
		// after the name is replaced.
		old, err := os.Open(c.local("config"))
		c.ok(err)
		next := c.writePattern("config.tmp", seedOf(c.dir, "next"), 200000)
		c.ok(os.Rename(c.local("config.tmp"), c.local("config")))
		got, n, err := SumReader(old)
		old.Close()
		if err != nil || got != sum || n != size {
			c.Fatalf("old handle read %s (%d bytes), %v, want the replaced contents %s", got, n, err, sum)
		}
		sum, size = next, 200000
		c.expect("config", sum, size)
	}
	c.expectBackingNames("", "config")
	c.keep("config", sum, size)
}

func testRenameAndMove(c *tc) {
	sum := c.writePattern("a.bin", seedOf(c.dir, "a"), 300000)
	step := func(from, to string) {
		c.Helper()
		c.ok(os.Rename(c.local(from), c.local(to)))
		c.expect(to, sum, 300000)
		c.expectGone(from)
	}
	step("a.bin", "b.bin")
	c.ok(os.Mkdir(c.local("sub"), 0700))
	step("b.bin", "sub/b.bin")
	step("sub/b.bin", "sub/c.bin")
	step("sub/c.bin", "d.bin")
	c.ok(os.MkdirAll(c.local("雪/深い/階層"), 0700))
	step("d.bin", "雪/深い/階層/日本語ファイル🌲.bin")
	step("雪/深い/階層/日本語ファイル🌲.bin", "e.bin")

	// A case-only rename must change the stored name. Clients and backing
	// file systems may ignore case on lookup, so compare exact listings.
	caseStep := func(from, to string) {
		c.Helper()
		c.ok(os.Rename(c.local(from), c.local(to)))
		c.expect(to, sum, 300000)
		c.expectBackingNames("", to, "sub", "雪")
		if names := c.clientList(""); len(names) != 3 || names[to] != 300000 {
			c.Fatalf("client lists %v after renaming %s to %s", names, from, to)
		}
	}
	caseStep("e.bin", "CaseOnly.bin")
	caseStep("CaseOnly.bin", "caseonly.bin")

	// Moving a directory carries the whole tree.
	files := map[string]string{}
	sizes := map[string]int64{}
	for i, dir := range []string{"tree", "tree/a", "tree/a/b", "tree/a/b/c", "tree/d"} {
		c.ok(os.MkdirAll(c.local(dir), 0700))
		for j := range 6 {
			rel := path.Join(dir, fmt.Sprintf("f%d.bin", j))
			n := int64(i*100003 + j*65536 + j)
			files[rel] = c.writePattern(rel, seedOf(c.dir, rel), n)
			sizes[rel] = n
		}
	}
	moveTree := func(from, to string) {
		c.Helper()
		c.ok(os.Rename(c.local(from), c.local(to)))
		c.expectGone(from)
		next := map[string]string{}
		for rel, s := range files {
			if !strings.HasPrefix(rel, from+"/") {
				next[rel] = s
				continue
			}
			moved := to + rel[len(from):]
			c.expect(moved, s, sizes[rel])
			next[moved] = s
			sizes[moved] = sizes[rel]
		}
		for rel, s := range next {
			c.expect(rel, s, sizes[rel])
		}
		files = next
	}
	c.ok(os.Mkdir(c.local("dest"), 0700))
	moveTree("tree", "dest/moved")
	moveTree("dest/moved", "dest/移動済み")
	moveTree("dest/移動済み/a", "a-top")

	// Renaming a file that is still open. POSIX clients keep writing
	// through the handle into the renamed file; Windows opens files without
	// FILE_SHARE_DELETE and must refuse the rename until the handle closes.
	f, err := os.Create(c.local("open.bin"))
	c.ok(err)
	p := Pattern(seedOf(c.dir, "open"))
	_, err = io.Copy(f, p.Reader(0, 150000))
	c.ok(err)
	if windowsClient {
		c.wantErr("rename a file open without FILE_SHARE_DELETE", os.Rename(c.local("open.bin"), c.local("sub/opened.bin")), nil)
		c.expectBacking(c.remote("open.bin"), p.Sum(0, 150000), 150000)
		c.expectGone("sub/opened.bin")
		_, err = f.WriteAt(p.Bytes(150000, 150000), 150000)
		c.ok(err)
		c.ok(f.Close())
		c.ok(os.Rename(c.local("open.bin"), c.local("sub/opened.bin")))
	} else {
		c.ok(os.Rename(c.local("open.bin"), c.local("sub/opened.bin")))
		_, err = f.WriteAt(p.Bytes(150000, 150000), 150000)
		c.ok(err)
		c.ok(f.Close())
	}
	c.expect("sub/opened.bin", p.Sum(0, 300000), 300000)
	c.expectGone("open.bin")

	for rel, s := range files {
		c.keep(rel, s, sizes[rel])
	}
	c.keep("caseonly.bin", sum, 300000)
	c.keep("sub/opened.bin", p.Sum(0, 300000), 300000)
}

func testNoReplaceRename(c *tc) {
	src := c.writePattern("src.bin", seedOf(c.dir, "src"), 100000)
	dst := c.writePattern("dst.bin", seedOf(c.dir, "dst"), 70000)
	// Probe with a free destination first: some clients only check for an
	// existing destination locally and cannot send the request at all.
	err := renameNoReplace(c.local("src.bin"), c.local("new.bin"))
	if errors.Is(err, errNotSupported) {
		c.expect("src.bin", src, 100000)
		c.Skip("this client cannot send a rename that refuses to replace")
	}
	c.ok(err)
	c.expect("new.bin", src, 100000)
	c.expectGone("src.bin")
	err = renameNoReplace(c.local("new.bin"), c.local("dst.bin"))
	c.wantErr("rename onto an existing file without replace", err, fs.ErrExist)
	c.expect("new.bin", src, 100000)
	c.expect("dst.bin", dst, 70000)
	c.keep("new.bin", src, 100000)
	c.keep("dst.bin", dst, 70000)
}

func testErrors(c *tc) {
	sum := c.writePattern("existing.bin", seedOf(c.dir), 123456)
	intact := func() {
		c.Helper()
		c.expect("existing.bin", sum, 123456)
	}
	_, err := os.Open(c.local("missing.bin"))
	c.wantErr("open a missing file", err, fs.ErrNotExist)
	_, err = os.Open(c.local("missing-dir/file.bin"))
	c.wantErr("open below a missing directory", err, fs.ErrNotExist)
	_, err = os.OpenFile(c.local("missing-dir/file.bin"), os.O_WRONLY|os.O_CREATE, 0600)
	c.wantErr("create below a missing directory", err, fs.ErrNotExist)
	_, err = os.OpenFile(c.local("existing.bin"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	c.wantErr("exclusive create of an existing file", err, fs.ErrExist)
	intact()
	c.wantErr("mkdir over an existing file", os.Mkdir(c.local("existing.bin"), 0700), fs.ErrExist)
	intact()
	c.ok(os.Mkdir(c.local("dir"), 0700))
	c.wantErr("mkdir over an existing directory", os.Mkdir(c.local("dir"), 0700), fs.ErrExist)
	inner := c.writePattern("dir/inner.bin", seedOf(c.dir, "inner"), 4097)
	c.wantErr("remove a non-empty directory", os.Remove(c.local("dir")), nil)
	c.expect("dir/inner.bin", inner, 4097)
	c.wantErr("remove a missing file", os.Remove(c.local("missing.bin")), fs.ErrNotExist)
	c.wantErr("rename a missing file", os.Rename(c.local("missing.bin"), c.local("x.bin")), fs.ErrNotExist)
	c.wantErr("rename into a missing directory", os.Rename(c.local("existing.bin"), c.local("missing-dir/x.bin")), nil)
	intact()
	_, err = os.ReadDir(c.local("existing.bin"))
	c.wantErr("list a regular file as a directory", err, nil)
	_, err = os.ReadFile(c.local("dir"))
	c.wantErr("read a directory as a file", err, nil)
	intact()

	// A name longer than the 255 characters the server advertises.
	err = os.WriteFile(c.local(longName(300)), []byte("x"), 0600)
	c.wantErr("create a 300-character name", err, nil)
	c.expectBackingNames("", "dir", "existing.bin")

	// Removing files and directories is visible on the backing store.
	c.ok(os.Remove(c.local("dir/inner.bin")))
	c.expectGone("dir/inner.bin")
	c.ok(os.Remove(c.local("dir")))
	c.expectGone("dir")
	c.keep("existing.bin", sum, 123456)
}

// testPermissions checks that the server enforces the service user's OS
// permissions on files and directories prepared on the host.
func testPermissions(c *tc) {
	b := c.h.backing
	ro, err := b.WritePattern(c.remote("readonly.bin"), seedOf(c.dir, "ro"), 65537)
	c.ok(err)
	c.ok(b.Chmod(c.remote("readonly.bin"), 0400))
	_, err = os.OpenFile(c.local("readonly.bin"), os.O_RDWR, 0)
	c.wantErr("open a read-only file for writing", err, fs.ErrPermission)
	c.wantErr("overwrite a read-only file", os.WriteFile(c.local("readonly.bin"), []byte("x"), 0600), fs.ErrPermission)
	// The backing file is authoritative. The Linux CIFS client caches a
	// zero size after a refused O_TRUNC open until its attribute cache
	// expires, so give the client view a few seconds.
	c.expectBacking(c.remote("readonly.bin"), ro, 65537)
	c.expectClientEventually(c.local("readonly.bin"), ro, 65537)

	secret, err := b.WritePattern(c.remote("unreadable.bin"), seedOf(c.dir, "secret"), 4096)
	c.ok(err)
	c.ok(b.Chmod(c.remote("unreadable.bin"), 0))
	c.Cleanup(func() { b.Chmod(c.remote("unreadable.bin"), 0600) })
	_, err = os.ReadFile(c.local("unreadable.bin"))
	c.wantErr("read a mode 000 file", err, fs.ErrPermission)
	c.ok(b.Chmod(c.remote("unreadable.bin"), 0600))
	c.expect("unreadable.bin", secret, 4096)

	c.ok(b.Mkdir(c.remote("locked")))
	inside, err := b.WritePattern(c.remote("locked/inside.bin"), seedOf(c.dir, "inside"), 1000)
	c.ok(err)
	c.ok(b.Chmod(c.remote("locked"), 0500))
	c.Cleanup(func() { b.Chmod(c.remote("locked"), 0700) })
	c.wantErr("create in a read-only directory", os.WriteFile(c.local("locked/new.bin"), []byte("x"), 0600), fs.ErrPermission)
	c.wantErr("mkdir in a read-only directory", os.Mkdir(c.local("locked/sub"), 0700), fs.ErrPermission)
	c.wantErr("rename out of a read-only directory", os.Rename(c.local("locked/inside.bin"), c.local("moved.bin")), nil)
	c.expectBackingNames("locked", "inside.bin")
	c.expect("locked/inside.bin", inside, 1000)
	c.expectGone("moved.bin")
	c.ok(b.Chmod(c.remote("locked"), 0700))
	c.keep("readonly.bin", ro, 65537)
	c.keep("locked/inside.bin", inside, 1000)
}

// testSymlinkEscape plants symlinks on the host that point outside the
// share. The client must not be able to see, read, or write through them.
func testSymlinkEscape(c *tc) {
	b := c.h.backing
	secretPath := path.Join("outside", c.dir, "secret.bin")
	c.ok(b.Mkdir(path.Dir(secretPath)))
	secret, err := b.WritePattern(secretPath, seedOf(c.dir, "secret"), 5000)
	c.ok(err)
	c.ok(b.Symlink(secretPath, c.remote("abs-link"), true))
	c.ok(b.Symlink("../../"+secretPath, c.remote("rel-link"), false))
	c.ok(b.Symlink(path.Dir(secretPath), c.remote("dir-link"), true))
	c.ok(b.Symlink("/", c.remote("root-link"), false))
	visible := c.writePattern("visible.bin", seedOf(c.dir, "visible"), 777)

	if names := c.clientList(""); len(names) != 1 || names["visible.bin"] != 777 {
		c.Fatalf("client lists %v, want only visible.bin", names)
	}
	for _, link := range []string{"abs-link", "rel-link"} {
		_, err := os.ReadFile(c.local(link))
		c.wantErr("read through "+link, err, nil)
		c.wantErr("overwrite through "+link, os.WriteFile(c.local(link), []byte("pwned"), 0600), nil)
	}
	_, err = os.ReadFile(c.local("dir-link/secret.bin"))
	c.wantErr("read through a directory symlink", err, nil)
	c.wantErr("create through a directory symlink", os.WriteFile(c.local("dir-link/new.bin"), []byte("x"), 0600), nil)
	_, err = os.ReadDir(c.local("dir-link"))
	c.wantErr("list through a directory symlink", err, nil)
	_, err = os.ReadDir(c.local("root-link"))
	c.wantErr("list the host root through a symlink", err, nil)
	c.wantErr("rename over a symlink", os.Rename(c.local("visible.bin"), c.local("abs-link")), nil)
	c.expect("visible.bin", visible, 777)

	got, n, err := b.Hash(secretPath)
	c.ok(err)
	if got != secret || n != 5000 {
		c.Fatalf("outside file changed: %s (%d bytes)", got, n)
	}
	names, err := b.List(path.Dir(secretPath))
	c.ok(err)
	if !slices.Equal(names, []string{"secret.bin"}) {
		c.Fatalf("outside directory holds %q", names)
	}
	for _, link := range []string{"abs-link", "rel-link", "dir-link", "root-link"} {
		if st := c.stat(link); !st.Symlink {
			c.Fatalf("%s was replaced: %+v", link, st)
		}
	}
	c.keep("visible.bin", visible, 777)
}

func testDirectoryListing(c *tc) {
	const count = 500
	want := map[string]int64{}
	sums := map[string]string{}
	c.ok(os.Mkdir(c.local("many"), 0700))
	for i := range count {
		name := fmt.Sprintf("entry-%03d-%s.dat", i, longName(90))
		size := int64(i * 13)
		var sum string
		if i%2 == 0 {
			sum = c.writePattern("many/"+name, seedOf(c.dir, i), size)
		} else {
			var err error
			sum, err = c.h.backing.WritePattern(c.remote("many/"+name), seedOf(c.dir, i), size)
			c.ok(err)
		}
		want[name], sums[name] = size, sum
	}
	got := c.clientList("many")
	if len(got) != count {
		c.Fatalf("client lists %d entries, want %d", len(got), count)
	}
	for name, size := range want {
		if got[name] != size {
			c.Fatalf("client lists %s with %d bytes, want %d", name, got[name], size)
		}
	}
	names := c.list("many")
	if len(names) != count {
		c.Fatalf("backing holds %d entries, want %d", len(names), count)
	}
	for name, sum := range sums {
		c.expect("many/"+name, sum, want[name])
	}

	// A deep path is created, read, and removed through the client.
	deep := "deep"
	for i := range 24 {
		deep = path.Join(deep, fmt.Sprintf("level-%02d", i))
	}
	c.ok(os.MkdirAll(c.local(deep), 0700))
	deepSum := c.writePattern(deep+"/leaf.bin", seedOf(c.dir, "deep"), 99999)
	c.expect(deep+"/leaf.bin", deepSum, 99999)

	c.ok(os.RemoveAll(c.local("many")))
	c.expectGone("many")
	c.keep(deep+"/leaf.bin", deepSum, 99999)
}

func testConcurrency(c *tc) {
	const workers, perWorker = 8, 4
	type file struct {
		rel  string
		sum  string
		size int64
	}
	results := make(chan file, workers*perWorker)
	errs := make(chan error, workers*perWorker)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range perWorker {
				rel := fmt.Sprintf("w%d-%d.bin", w, i)
				size := int64(2<<20 + w*4099 + i)
				f, err := os.Create(c.local(rel))
				if err != nil {
					errs <- err
					return
				}
				sum, _, err := SumReader(io.TeeReader(Pattern(seedOf(c.dir, rel)).Reader(0, size), f))
				if cerr := f.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					errs <- fmt.Errorf("%s: %w", rel, err)
					return
				}
				results <- file{rel, sum, size}
			}
		})
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		c.Fatal(err)
	}
	var files []file
	for f := range results {
		files = append(files, f)
	}
	if len(files) != workers*perWorker {
		c.Fatalf("%d of %d concurrent writes finished", len(files), workers*perWorker)
	}

	// Read all files back concurrently, then verify on the backing store.
	readErrs := make(chan error, len(files))
	for _, f := range files {
		wg.Go(func() {
			r, err := os.Open(c.local(f.rel))
			if err != nil {
				readErrs <- err
				return
			}
			defer r.Close()
			sum, n, err := SumReader(r)
			if err == nil && (sum != f.sum || n != f.size) {
				err = fmt.Errorf("%s: concurrent read sha256 %s (%d bytes), want %s", f.rel, sum, n, f.sum)
			}
			readErrs <- err
		})
	}
	wg.Wait()
	close(readErrs)
	for err := range readErrs {
		c.ok(err)
	}
	for _, f := range files {
		c.expectBacking(c.remote(f.rel), f.sum, f.size)
		c.keep(f.rel, f.sum, f.size)
	}

	// Random ranges of one file read through a shared handle in parallel.
	shared := files[0]
	r, err := os.Open(c.local(shared.rel))
	c.ok(err)
	defer r.Close()
	p := Pattern(seedOf(c.dir, shared.rel))
	rangeErrs := make(chan error, workers)
	for w := range workers {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(w), 3))
			for range 50 {
				off := rng.Int64N(shared.size)
				n := min(1+rng.Int64N(200000), shared.size-off)
				b := make([]byte, n)
				if _, err := r.ReadAt(b, off); err != nil && !(errors.Is(err, io.EOF) && off+n == shared.size) {
					rangeErrs <- err
					return
				}
				if SumBytes(b) != p.Sum(off, n) {
					rangeErrs <- fmt.Errorf("parallel ReadAt(%d, %d) returned wrong data", off, n)
					return
				}
			}
			rangeErrs <- nil
		})
	}
	wg.Wait()
	close(rangeErrs)
	for err := range rangeErrs {
		c.ok(err)
	}
}

func testTimestamps(c *tc) {
	sum := c.writePattern("dated.bin", seedOf(c.dir), 54321)
	when := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	c.ok(os.Chtimes(c.local("dated.bin"), when, when))
	st := c.stat("dated.bin")
	if d := time.Unix(0, st.ModTime).Sub(when).Abs(); d > time.Second {
		c.Fatalf("backing mtime %v, want %v", time.Unix(0, st.ModTime).UTC(), when)
	}
	fi, err := os.Stat(c.local("dated.bin"))
	c.ok(err)
	if d := fi.ModTime().Sub(when).Abs(); d > time.Second {
		c.Fatalf("client mtime %v, want %v", fi.ModTime().UTC(), when)
	}
	c.expect("dated.bin", sum, 54321)

	// Writing afterwards moves the modification time forward again.
	f, err := os.OpenFile(c.local("dated.bin"), os.O_RDWR, 0)
	c.ok(err)
	_, err = f.WriteAt([]byte("x"), 0)
	c.ok(err)
	c.ok(f.Close())
	data := Pattern(seedOf(c.dir)).Bytes(0, 54321)
	data[0] = 'x'
	if st := c.stat("dated.bin"); time.Unix(0, st.ModTime).Before(when.AddDate(10, 0, 0)) {
		c.Fatalf("write did not update the backing mtime: %v", time.Unix(0, st.ModTime).UTC())
	}
	c.expect("dated.bin", SumBytes(data), 54321)
	c.keep("dated.bin", SumBytes(data), 54321)
}

func testMultiShare(c *tc) {
	names, err := c.h.listShares()
	if errors.Is(err, errNotSupported) {
		c.Log("share enumeration skipped: no listing tool on this host")
	} else {
		c.ok(err)
		for _, want := range shareNames {
			if !slices.Contains(names, want) {
				c.Fatalf("share list %q lacks %q", names, want)
			}
		}
	}
	c.ok(os.Mkdir(c.on("archive", ""), 0700))
	sum, _ := c.writeAt(c.on("archive", "only-here.bin"), Pattern(seedOf(c.dir, "archive")).Reader(0, 250000))
	c.expectFile("archive", "only-here.bin", sum, 250000)
	c.expectGoneOn("files", "only-here.bin")

	// A rename cannot cross shares; the client must copy instead.
	err = os.Rename(c.on("archive", "only-here.bin"), c.local("moved.bin"))
	c.wantErr("rename across shares", err, nil)
	c.expectFile("archive", "only-here.bin", sum, 250000)
	src, err := os.Open(c.on("archive", "only-here.bin"))
	c.ok(err)
	copied, n := c.writeAt(c.local("moved.bin"), src)
	src.Close()
	if copied != sum || n != 250000 {
		c.Fatalf("cross-share copy hashed %s (%d bytes)", copied, n)
	}
	c.ok(os.Remove(c.on("archive", "only-here.bin")))
	c.expect("moved.bin", sum, 250000)
	c.expectGoneOn("archive", "only-here.bin")
	keep := c.writePattern("kept.bin", seedOf(c.dir, "kept"), 1)
	archived, _ := c.writeAt(c.on("archive", "kept.bin"), bytes.NewReader([]byte("archive copy")))
	c.expectFile("archive", "kept.bin", archived, 12)
	c.expect("kept.bin", keep, 1)
	c.keep("moved.bin", sum, 250000)
	c.keepOn("archive", "kept.bin", archived, 12)
}

func testLargeFile(c *tc) {
	size := c.h.large
	p := Pattern(seedOf(c.dir))
	start := time.Now()
	sum, n := c.write("large.bin", p.Reader(0, size))
	elapsed := time.Since(start)
	if n != size {
		c.Fatalf("wrote %d of %d bytes", n, size)
	}
	c.Logf("NOTICE: wrote %d MiB in %v (%.1f MiB/s)", size>>20, elapsed.Round(time.Millisecond), float64(size)/(1<<20)/elapsed.Seconds())
	c.expectBacking(c.remote("large.bin"), sum, size)
	start = time.Now()
	c.expectClient(c.local("large.bin"), sum, size)
	elapsed = time.Since(start)
	c.Logf("NOTICE: read %d MiB in %v (%.1f MiB/s)", size>>20, elapsed.Round(time.Millisecond), float64(size)/(1<<20)/elapsed.Seconds())

	// Moving a large file is a metadata operation; spot-check ranges after.
	c.ok(os.Mkdir(c.local("moved"), 0700))
	c.ok(os.Rename(c.local("large.bin"), c.local("moved/large.bin")))
	c.expectGone("large.bin")
	c.expectBacking(c.remote("moved/large.bin"), sum, size)
	f, err := os.Open(c.local("moved/large.bin"))
	c.ok(err)
	defer f.Close()
	for _, off := range []int64{0, size / 3, size/2 - 1, size - 65536 - 7} {
		b := make([]byte, 65536+7)
		if _, err := f.ReadAt(b, off); err != nil {
			c.Fatalf("ReadAt(%d): %v", off, err)
		}
		if SumBytes(b) != p.Sum(off, int64(len(b))) {
			c.Fatalf("range at %d differs after the move", off)
		}
	}
	c.ok(f.Close())

	// Overwrite a region in the middle and check the whole file again.
	mid := size/2 - 1000
	patch := Pattern(seedOf(c.dir, "patch")).Bytes(0, 3<<20)
	w, err := os.OpenFile(c.local("moved/large.bin"), os.O_RDWR, 0)
	c.ok(err)
	_, err = w.WriteAt(patch, mid)
	c.ok(err)
	c.ok(w.Close())
	expected, _, err := SumReader(io.MultiReader(p.Reader(0, mid), bytes.NewReader(patch), p.Reader(mid+int64(len(patch)), size-mid-int64(len(patch)))))
	c.ok(err)
	c.expectBacking(c.remote("moved/large.bin"), expected, size)
	c.ok(os.Remove(c.local("moved/large.bin")))
	c.expectGone("moved/large.bin")
}

// testSparseBeyond4GiB extends a file past 4 GiB with ftruncate and checks
// data around the 2 GiB and 4 GiB offset boundaries. Linux and Windows send
// only the new end of file; macOS smbfs fills the extension with zeros.
func testSparseBeyond4GiB(c *tc) {
	const size = 1<<32 + 1<<20 + 123
	var f *os.File
	var err error
	if os.Getenv("SMBD_E2E_SPARSE_EXTEND") == "server" {
		// Where zero-filling 4 GiB through the client is impractical, the
		// host extends the file and the client only writes and reads.
		c.ok(c.h.backing.Truncate(c.remote("sparse.bin"), size))
		f, err = os.OpenFile(c.local("sparse.bin"), os.O_RDWR, 0)
		c.ok(err)
	} else {
		f, err = os.Create(c.local("sparse.bin"))
		c.ok(err)
		c.ok(f.Truncate(size))
	}
	type chunk struct {
		off  int64
		data []byte
	}
	var chunks []chunk
	// Non-overlapping chunks across the 2 GiB and 4 GiB boundaries.
	for i, off := range []int64{0, 1<<31 - 7, 1<<32 - 100, 1<<32 + 256<<10, size - 1000} {
		n := min(int64(65536+3), size-off)
		b := Pattern(seedOf(c.dir, i)).Bytes(0, n)
		if _, err := f.WriteAt(b, off); err != nil {
			c.Fatalf("WriteAt(%d): %v", off, err)
		}
		chunks = append(chunks, chunk{off, b})
	}
	c.ok(f.Close())
	fi, err := os.Stat(c.local("sparse.bin"))
	c.ok(err)
	if fi.Size() != size {
		c.Fatalf("client size %d, want %d", fi.Size(), size)
	}
	r, err := os.Open(c.local("sparse.bin"))
	c.ok(err)
	defer r.Close()
	for _, ch := range chunks {
		n := int64(len(ch.data))
		got := make([]byte, n)
		if _, err := r.ReadAt(got, ch.off); err != nil && !errors.Is(err, io.EOF) {
			c.Fatalf("ReadAt(%d): %v", ch.off, err)
		}
		bsum, bn, err := c.h.backing.HashRange(c.remote("sparse.bin"), ch.off, n)
		c.ok(err)
		if bsum != SumBytes(ch.data) || bn != n {
			c.Errorf("backing chunk at %d: sha256 %s (%d bytes), want %s", ch.off, bsum, bn, SumBytes(ch.data))
		}
		if i := firstDiff(got, ch.data); i >= 0 {
			c.Fatalf("client chunk at %d: sha256 %s, want %s; first difference at file offset %d (got %#x, want %#x)",
				ch.off, SumBytes(got), SumBytes(ch.data), ch.off+int64(i), got[i], ch.data[i])
		}
		if c.Failed() {
			c.FailNow()
		}
		if ch.off >= 4096 {
			hole := make([]byte, 4096)
			if _, err := r.ReadAt(hole, ch.off-4096); err != nil {
				c.Fatal(err)
			}
			if SumBytes(hole) != SumBytes(make([]byte, 4096)) {
				c.Fatalf("hole before %d is not zero-filled", ch.off)
			}
		}
	}
	// The whole-file checksum is computed on the server host only.
	var parts []io.Reader
	var at int64
	for _, ch := range chunks {
		parts = append(parts, Zeros(ch.off-at), bytes.NewReader(ch.data))
		at = ch.off + int64(len(ch.data))
	}
	parts = append(parts, Zeros(size-at))
	want, n, err := SumReader(io.MultiReader(parts...))
	c.ok(err)
	if n != size {
		c.Fatalf("expected stream has %d bytes", n)
	}
	c.expectBacking(c.remote("sparse.bin"), want, size)
	c.ok(r.Close())
	c.ok(os.Remove(c.local("sparse.bin")))
	c.expectGone("sparse.bin")
}

// testRemount mounts the shares again and re-verifies every file the
// earlier cases kept, so no check can be satisfied by client caches.
func testRemount(t *testing.T, h *harness) {
	h.remount(t)
	c := &tc{T: t, h: h}
	if len(h.ledger) == 0 {
		t.Fatal("no files were recorded for the remount check")
	}
	for _, k := range h.ledger {
		c.expectClient(filepathJoin(h.mounts[k.share].dir, k.rel), k.sum, k.size)
		c.expectBacking(path.Join(k.share, k.rel), k.sum, k.size)
	}
	t.Logf("verified %d files after remounting", len(h.ledger))
}
