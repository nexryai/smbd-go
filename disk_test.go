package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestShareNamesAndExclusiveRename(t *testing.T) {
	for _, name := range []string{`..\outside`, `sub\..\outside`, `/etc/passwd`, `file:stream`} {
		if _, err := sharePath(encodeName(name)); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if got, err := sharePath(encodeName(`sub\雪🌲`)); err != nil || got != "sub/雪🌲" {
		t.Fatalf("decoded name = %q, %v", got, err)
	}

	parent := t.TempDir()
	dir := filepath.Join(parent, "share")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.Symlink(parent, "outside"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("existing", []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := root.Create("source")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	h := handle{f: file, name: "source"}
	if err := h.rename(root, "existing", false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("exclusive rename: %v", err)
	}
	if err := h.rename(root, "outside/escaped", false); err == nil {
		t.Fatal("rename escaped share")
	}
	data, err := root.ReadFile("existing")
	if err != nil || string(data) != "keep" {
		t.Fatalf("destination = %q, %v", data, err)
	}
	for _, replace := range []bool{false, true} {
		if err := h.rename(root, "outside", replace); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("rename onto a symlink (replace=%v): %v", replace, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(dir, "outside")); err != nil || target != parent {
		t.Fatalf("symlink replaced: %q, %v", target, err)
	}
}

func TestDispositionRefusesNonEmptyDirectory(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.MkdirAll("full/child", 0700); err != nil {
		t.Fatal(err)
	}
	if err := root.Mkdir("empty", 0700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]uint32{"full": 0xc0000101, "empty": 0} {
		f, err := root.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		h := handle{f: f, root: root, name: name}
		if got := status(h.checkEmpty()); got != want {
			t.Errorf("%s: status %#x, want %#x", name, got, want)
		}
		f.Close()
	}
}

func TestQueryInfoTruncatesOnlyTrailingNames(t *testing.T) {
	data := make([]byte, 120)
	for _, c := range []struct {
		fixed, limit int
		status       uint32
		n            int
	}{
		{100, 200, 0, 120},
		{100, 104, 0x80000005, 104},
		{100, 99, 0xc0000004, 0},
		{-1, 119, 0xc0000004, 0},
	} {
		reply, err := queryInfoReply(data, c.fixed, c.limit)
		if status(err) != c.status {
			t.Errorf("fixed %d limit %d: status %#x, want %#x", c.fixed, c.limit, status(err), c.status)
		}
		if c.n > 0 && le.Uint32(reply[64+4:]) != uint32(c.n) {
			t.Errorf("fixed %d limit %d: %d bytes returned, want %d", c.fixed, c.limit, le.Uint32(reply[64+4:]), c.n)
		}
	}
}

func TestMapGenericAccess(t *testing.T) {
	for desired, want := range map[uint32]uint32{
		0x80000000: 0x00120089, // GENERIC_READ
		0xc0000000: 0x0012019f, // GENERIC_READ | GENERIC_WRITE
		0x10000000: 0x001f01ff, // GENERIC_ALL
		0x02000000: 0x001f01ff, // MAXIMUM_ALLOWED
		0x00100080: 0x00100080, // SYNCHRONIZE | FILE_READ_ATTRIBUTES
	} {
		if got := mapAccess(desired); got != want {
			t.Errorf("mapAccess(%#x) = %#x, want %#x", desired, got, want)
		}
	}
}
