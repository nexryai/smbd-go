//go:build linux || darwin

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
)

type service struct {
	shares             []share
	username, password string
	guid               [16]byte
	encryption         string
}

func (s *service) LookupNTOWFv2(_ context.Context, domain, user string) ([]byte, error) {
	if !strings.EqualFold(user, s.username) {
		return nil, ntlmssp.ErrUnknownUser
	}
	return ntlmssp.NTOWFv2(s.password, user, domain), nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:1445", "TCP listen address")
	dir := flag.String("dir", "", "directory to share")
	share := flag.String("share", "files", "share name")
	configPath := flag.String("config", "", "YAML config (default: ~/.config/smbd.yaml)")
	encryptionMode := flag.String("encryption", "", "SMB3 encryption: auto, required, or off (default auto)")
	debug := flag.Bool("debug", false, "enable per-command debug logging (also DEBUG_MODE=1)")
	flag.Parse()
	setupLogging(*debug || debugMode())
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		log.Fatal("run as the share owner, not root")
	}
	password := os.Getenv("SMBD_PASSWORD")
	if password == "" {
		log.Fatal("set SMBD_PASSWORD")
	}
	account, err := user.LookupId(fmt.Sprint(os.Geteuid()))
	if err != nil {
		log.Fatal(err)
	}
	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if (*dir != "" && explicit["config"]) || (*dir == "" && explicit["share"]) {
		log.Fatal("use either -dir [-share] or -config")
	}
	cfg := config{Shares: map[string]string{*share: *dir}}
	var base string
	if *dir == "" {
		path := *configPath
		if path == "" {
			path = filepath.Join(account.HomeDir, ".config", "smbd.yaml")
		}
		cfg, err = readConfig(path)
		if err != nil {
			log.Fatal(err)
		}
		base = filepath.Dir(path)
	}
	if cfg.Listen != "" && !explicit["listen"] {
		*listen = cfg.Listen
	}
	mode := *encryptionMode
	if mode == "" {
		mode = cfg.Encryption
	}
	if mode == "" {
		mode = encryptionAuto
	}
	if !validEncryption(mode) {
		log.Fatalf("encryption must be auto, required, or off, not %q", mode)
	}
	shares, err := openShares(cfg.Shares, account.HomeDir, base)
	if err != nil {
		log.Fatal(err)
	}
	defer closeShares(shares)
	s := service{shares: shares, username: account.Username, password: password, encryption: mode}
	rand.Read(s.guid[:])
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	for _, sh := range shares {
		slog.Info("sharing", "path", sh.root.Name(), "share", sh.name, "listen", ln.Addr().String(), "user", s.username, "encryption", s.encryption)
	}
	slots := make(chan struct{}, 32)
	for {
		slots <- struct{}{}
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			remote := c.RemoteAddr().String()
			start := time.Now()
			slog.Info("connection accepted", "remote", remote)
			err := s.serve(c)
			switch {
			case err == nil || errors.Is(err, io.EOF):
				slog.Info("connection closed", "remote", remote, "duration", time.Since(start).Round(time.Millisecond))
			default:
				slog.Warn("connection closed", "remote", remote, "duration", time.Since(start).Round(time.Millisecond), "error", err)
			}
		}()
	}
}

func (s *service) serve(c net.Conn) error {
	session := session{service: s, remote: c.RemoteAddr().String(), files: make(map[[16]byte]*handle), trees: make(map[uint32]int), auth: ntlmssp.NewServer(s, serverName)()}
	defer session.closeFiles(0)
	fc := transport.NewFramedConn(c)
	for {
		c.SetDeadline(time.Now().Add(5 * time.Minute))
		msg, err := fc.ReadMessage()
		if err != nil {
			return err
		}
		response, err := session.process(msg)
		if err != nil {
			return err
		}
		if err := fc.WriteMessage(response); err != nil {
			return err
		}
	}
}

func debugMode() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DEBUG_MODE"))) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

func setupLogging(debug bool) {
	level := slog.LevelInfo
	if debug {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
}
