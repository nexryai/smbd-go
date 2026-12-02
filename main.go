//go:build linux || darwin

package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"

	smb "github.com/macos-fuse-t/go-smb2/server"
	"github.com/macos-fuse-t/go-smb2/vfs"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:1445", "TCP listen address")
	dir := flag.String("dir", "", "directory to share")
	share := flag.String("share", "files", "SMB share name")
	flag.Parse()
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		log.Fatal("run as the account that owns the share, not root")
	}
	account, err := user.LookupId(fmt.Sprint(os.Geteuid()))
	if err != nil {
		log.Fatal(err)
	}
	password := os.Getenv("SMBD_PASSWORD")
	if *dir == "" || password == "" || *share == "" || strings.ContainsAny(*share, `/\:`) || strings.EqualFold(*share, "IPC$") {
		log.Fatal("specify -dir, a valid share name and SMBD_PASSWORD")
	}
	root, err := os.OpenRoot(*dir)
	if err != nil {
		log.Fatal(err)
	}
	defer root.Close()
	if os.Getenv("SMBD_CONNECTED") == "1" {
		conn, err := net.FileConn(os.Stdin)
		if err != nil {
			log.Fatal(err)
		}
		auth := &smb.NTLMAuthenticator{NbName: "GOSMBD", NbDomain: "WORKGROUP", UserPassword: map[string]string{account.Username: password}}
		server := smb.NewServer(&smb.ServerConfig{MaxIOReads: 8, MaxIOWrites: 8}, auth,
			map[string]vfs.VFSFileSystem{*share: &disk{root: root, handles: make(map[vfs.VfsHandle]*os.File)}})
		listener := &connectedListener{conn: conn, done: make(chan struct{})}
		go server.ServeListener(listener)
		<-listener.done
		return
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("sharing %s as %s on %s (%s)", *dir, *share, listener.Addr(), account.Username)
	// NTLM challenge and session state in the protocol engine are mutable.
	// Give each connection its own process, with the same unprivileged UID.
	slots := make(chan struct{}, 32)
	for {
		slots <- struct{}{}
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer func() { <-slots }()
			if err := runWorker(conn.(*net.TCPConn)); err != nil {
				log.Printf("connection: %v", err)
			}
		}()
	}
}

func runWorker(conn *net.TCPConn) error {
	fd, err := conn.File()
	conn.Close()
	if err != nil {
		return err
	}
	defer fd.Close()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Stdin, cmd.Stderr = fd, os.Stderr
	cmd.Env = append(os.Environ(), "SMBD_CONNECTED=1")
	return cmd.Run()
}

// Adapt the inherited socket to the protocol engine's listener API.
type connectedListener struct {
	conn     net.Conn
	done     chan struct{}
	accepted bool
}

func (l *connectedListener) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *connectedListener) Close() error   { return l.conn.Close() }
func (l *connectedListener) Accept() (net.Conn, error) {
	if l.accepted {
		<-l.done
		return nil, net.ErrClosed
	}
	l.accepted = true
	return &workerConn{Conn: l.conn, done: l.done}, nil
}

type workerConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *workerConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}
