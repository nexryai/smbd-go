package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"go.yaml.in/yaml/v3"
)

type config struct {
	Listen     string            `yaml:"listen"`
	Encryption string            `yaml:"encryption"`
	Shares     map[string]string `yaml:"shares"`
}

func readConfig(path string) (config, error) {
	f, err := os.Open(path)
	if err != nil {
		return config{}, err
	}
	defer f.Close()
	var cfg config
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return config{}, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return config{}, errors.New("configuration must have exactly one YAML document")
	}
	return cfg, nil
}

type share struct {
	name string
	root *os.Root
}

func openShares(dirs map[string]string, home, base string) ([]share, error) {
	if len(dirs) == 0 || len(dirs) > 64 {
		return nil, errors.New("configure between 1 and 64 disk shares")
	}
	names := make([]string, 0, len(dirs))
	for name := range dirs {
		names = append(names, name)
	}
	sort.Strings(names)
	var shares []share
	for i, name := range names {
		dir := dirs[name]
		if name == "" || strings.TrimSpace(name) != name || len(encodeName(name)) > 160 ||
			strings.ContainsAny(name, `"/\[]:|<>+=;,?*`) || strings.IndexFunc(name, unicode.IsControl) >= 0 ||
			strings.EqualFold(name, "IPC$") || dir == "" {
			closeShares(shares)
			return nil, fmt.Errorf("invalid share name or directory: %q", name)
		}
		for _, previous := range names[:i] {
			if strings.EqualFold(name, previous) {
				closeShares(shares)
				return nil, fmt.Errorf("duplicate share names: %q and %q", previous, name)
			}
		}
		if dir == "~" {
			dir = home
		} else if strings.HasPrefix(dir, "~/") {
			dir = filepath.Join(home, dir[2:])
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(base, dir)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			closeShares(shares)
			return nil, fmt.Errorf("share %q: %w", name, err)
		}
		shares = append(shares, share{name: name, root: root})
	}
	return shares, nil
}

func closeShares(shares []share) {
	for _, s := range shares {
		s.root.Close()
	}
}
