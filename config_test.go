package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenConfiguredShares(t *testing.T) {
	base := t.TempDir()
	for _, dir := range []string{"backing", "archive"} {
		if err := os.Mkdir(filepath.Join(base, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(base, "smbd.yaml")
	content := []byte("listen: '127.0.0.1:1445'\nshares:\n  files: backing\n  archive: ~/archive\n")
	if err := os.WriteFile(cfgPath, content, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := readConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := openShares(cfg.Shares, base, base)
	if err != nil {
		t.Fatal(err)
	}
	defer closeShares(shares)
	if len(shares) != 2 || shares[0].name != "archive" || shares[1].name != "files" {
		t.Fatalf("unexpected shares: %+v", shares)
	}
	if err := shares[0].root.WriteFile("marker", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := shares[1].root.Stat("marker"); !os.IsNotExist(err) {
		t.Fatalf("marker leaked into another share: %v", err)
	}
	if _, err := openShares(map[string]string{"files": "backing", "FILES": "archive"}, base, base); err == nil {
		t.Fatal("accepted case-insensitive duplicate share names")
	}
}
