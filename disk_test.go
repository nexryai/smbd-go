//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/macos-fuse-t/go-smb2/vfs"
)

func TestShareBoundaryAndRename(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "share")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, filepath.Join(dir, "outside")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	d := &disk{root: root, handles: make(map[vfs.VfsHandle]*os.File)}
	for _, name := range []string{"../escaped", "outside/escaped"} {
		if _, err := d.Open(name, os.O_CREATE|os.O_RDWR, 0600); err == nil {
			t.Fatalf("created %q outside share", name)
		}
	}
	h, err := d.Open("source", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close(h)
	if err := root.WriteFile("destination", []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := d.Rename(h, "destination", 0); !errors.Is(err, os.ErrExist) {
		t.Fatalf("non-replacing rename: %v", err)
	}
	if err := d.Rename(h, "outside/escaped", 0); err == nil {
		t.Fatal("rename escaped share")
	}
	if err := d.Rename(h, "destination", 1); err != nil {
		t.Fatal(err)
	}
	if err := d.Unlink(h); err != nil {
		t.Fatal(err)
	}
}
