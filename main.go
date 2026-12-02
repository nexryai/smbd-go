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
	"net"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
	"github.com/sonroyaalmerol/go-smb-server/smb/transport"
)

type service struct {
	root                      *os.Root
	share, username, password string
	guid                      [16]byte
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
	flag.Parse()
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		log.Fatal("run as the share owner, not root")
	}
	password := os.Getenv("SMBD_PASSWORD")
	if password == "" || *dir == "" || *share == "" || strings.ContainsAny(*share, `/\:`) || strings.EqualFold(*share, "IPC$") {
		log.Fatal("specify -dir, a valid share name and SMBD_PASSWORD")
	}
	account, err := user.LookupId(fmt.Sprint(os.Geteuid()))
	if err != nil {
		log.Fatal(err)
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	s := service{root: root, share: *share, username: account.Username, password: password}
	rand.Read(s.guid[:])
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("sharing %s as %s on %s (%s)", *dir, *share, ln.Addr(), s.username)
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
			if err := s.serve(c); err != nil && !errors.Is(err, io.EOF) {
				log.Printf("%s: %v", c.RemoteAddr(), err)
			}
		}()
	}
}

func (s *service) serve(c net.Conn) error {
	session := session{service: s, files: make(map[[16]byte]*handle), auth: ntlmssp.NewServer(s, "GOSMBD")()}
	defer session.closeFiles()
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
