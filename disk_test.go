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
}
