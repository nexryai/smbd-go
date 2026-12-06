package e2e

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The harness is configured through environment variables so that the same
// tests run against a server on this host or inside a WSL or Lima VM:
//
//	SMBD_E2E=1                 enable the tests
//	SMBD_E2E_SERVER=PATH       start this smbd-go binary locally
//	SMBD_E2E_SERVER_CMD=JSON   argv that starts smbd-go on another host;
//	                           {password}, {host} and {port} are substituted
//	SMBD_E2E_BACKING_CMD=JSON  argv running smbd-e2e-backing on that host
//	SMBD_E2E_HOST, SMBD_E2E_USER
//	                           address and account of a remote server
//	SMBD_E2E_PORT              server port (remote default 445, local default
//	                           a free port); macOS share enumeration needs 445
//	SMBD_E2E_LISTEN_PORT       port a local server listens on when the host
//	                           redirects SMBD_E2E_PORT to it
//	SMBD_E2E_LARGE_MIB         size of the large-file test (default 256)
//	SMBD_E2E_LOG=PATH          also write the complete server log here
//	SMBD_E2E_ENCRYPTION        server encryption setting: required (default),
//	                           auto, or off; the Encryption case checks that
//	                           every request on the wire matches it
type harness struct {
	host, user, password string
	port                 int
	backing              *Backing
	large                int64
	mounts               map[string]*mount
	ledger               []kept
	log                  *serverLog
	encryption           string
}

type kept struct {
	share, rel, sum string
	size            int64
}

var shareNames = []string{"files", "archive"}

func newHarness(t *testing.T) *harness {
	if os.Getenv("SMBD_E2E") == "" {
		t.Skip("set SMBD_E2E=1 to run the native-client end-to-end tests")
	}
	h := &harness{password: randomHex(16), large: 256, mounts: make(map[string]*mount), log: &serverLog{}, encryption: "required"}
	if v := os.Getenv("SMBD_E2E_ENCRYPTION"); v != "" {
		h.encryption = v
	}
	addSecret(h.password)
	if v := os.Getenv("SMBD_E2E_LARGE_MIB"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			t.Fatalf("SMBD_E2E_LARGE_MIB=%q", v)
		}
		h.large = n
	}
	h.large = h.large<<20 + 4321
	var argv, env []string
	var err error
	if bin := os.Getenv("SMBD_E2E_SERVER"); bin != "" {
		root := t.TempDir()
		if h.backing, err = Local(root); err != nil {
			t.Fatal(err)
		}
		u, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		h.user, h.host, h.port = u.Username, "127.0.0.1", freePort(t)
		if v := os.Getenv("SMBD_E2E_PORT"); v != "" {
			if h.port, err = strconv.Atoi(v); err != nil {
				t.Fatalf("SMBD_E2E_PORT=%q", v)
			}
		}
		listen := strconv.Itoa(h.port)
		if v := os.Getenv("SMBD_E2E_LISTEN_PORT"); v != "" {
			listen = v
		}
		argv = []string{bin, "-config", filepath.Join(root, "smbd.yaml"), "-listen", net.JoinHostPort(h.host, listen)}
		env = append(os.Environ(), "SMBD_PASSWORD="+h.password)
	} else {
		h.host, h.user = os.Getenv("SMBD_E2E_HOST"), os.Getenv("SMBD_E2E_USER")
		h.port = 445
		if v := os.Getenv("SMBD_E2E_PORT"); v != "" {
			if h.port, err = strconv.Atoi(v); err != nil {
				t.Fatalf("SMBD_E2E_PORT=%q", v)
			}
		}
		server, backing := jsonArgv(t, "SMBD_E2E_SERVER_CMD"), jsonArgv(t, "SMBD_E2E_BACKING_CMD")
		if h.host == "" || h.user == "" {
			t.Fatal("a remote server needs SMBD_E2E_HOST and SMBD_E2E_USER")
		}
		if h.backing, err = Remote(backing); err != nil {
			t.Fatal(err)
		}
		r := strings.NewReplacer("{password}", h.password, "{host}", h.host, "{port}", strconv.Itoa(h.port))
		for _, a := range server {
			argv = append(argv, r.Replace(a))
		}
	}
	t.Cleanup(func() {
		if err := h.backing.Close(); err != nil {
			t.Errorf("backing oracle: %v", err)
		}
	})
	for _, dir := range append(shareNames, "outside") {
		if err := h.backing.Mkdir(dir); err != nil {
			t.Fatal(err)
		}
	}
	cfg := "encryption: " + h.encryption + "\nshares:\n  files: files\n  archive: archive\n"
	if err := h.backing.WriteBytes("smbd.yaml", []byte(cfg)); err != nil {
		t.Fatal(err)
	}
	// Per-request debug logs show whether each request was encrypted.
	argv = append(argv, "-debug")
	h.startServer(t, argv, env)
	h.mountAll(t)
	return h
}

func jsonArgv(t *testing.T, name string) []string {
	var argv []string
	if err := json.Unmarshal([]byte(os.Getenv(name)), &argv); err != nil || len(argv) == 0 {
		t.Fatalf("%s must be a JSON array of strings: %v", name, err)
	}
	return argv
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// serverLog keeps the tail of the server output for failure reports and
// optionally mirrors the whole stream to SMBD_E2E_LOG.
type serverLog struct {
	mu      sync.Mutex
	lines   []string
	dropped int
	file    *os.File
	wire    wireStats
}

// wireStats counts what the server logged about every request and session,
// independent of the bounded line buffer.
type wireStats struct {
	sessions    map[string]int // authenticated sessions by cipher
	encrypted   int            // requests that arrived in a transform
	plain       int            // other requests after authentication
	plainSample string
	refused     int // "unencrypted request refused" warnings
}

func (l *serverLog) count(line string) {
	field := func(key string) string {
		i := strings.Index(line, " "+key+"=")
		if i < 0 {
			return ""
		}
		v, _, _ := strings.Cut(line[i+len(key)+2:], " ")
		return v
	}
	switch {
	case strings.Contains(line, `msg="authentication succeeded"`):
		if l.wire.sessions == nil {
			l.wire.sessions = map[string]int{}
		}
		l.wire.sessions[field("encryption")]++
	case strings.Contains(line, `msg="SMB request"`):
		switch {
		case field("encrypted") == "true":
			l.wire.encrypted++
		// NEGOTIATE (0) and SESSION_SETUP (1) are never encrypted.
		case field("command") != "0" && field("command") != "1":
			l.wire.plain++
			if l.wire.plainSample == "" {
				l.wire.plainSample = line
			}
		}
	case strings.Contains(line, `msg="unencrypted request refused"`):
		l.wire.refused++
	}
}

func (l *serverLog) stats() wireStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.wire
	w.sessions = maps.Clone(w.sessions)
	return w
}

// mark returns a position for since.
func (l *serverLog) mark() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped + len(l.lines)
}

// since returns at most the last n lines logged after mark, without the
// fields that repeat on every line.
func (l *serverLog) since(mark, n int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for i := len(l.lines) - 1; i >= max(mark-l.dropped, 0) && len(out) < n; i-- {
		if line := compactLog(l.lines[i]); line != "" {
			out = append(out, line)
		}
	}
	slices.Reverse(out)
	return strings.Join(out, "\n")
}

// notable returns at most the last n non-debug lines logged after mark,
// such as connections, authentication, and warnings.
func (l *serverLog) notable(mark, n int) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for i := len(l.lines) - 1; i >= max(mark-l.dropped, 0) && len(out) < n; i-- {
		if !strings.Contains(l.lines[i], "level=DEBUG") {
			out = append(out, compactLog(l.lines[i]))
		}
	}
	slices.Reverse(out)
	return strings.Join(out, "\n")
}

func compactLog(line string) string {
	if strings.Contains(line, `msg="SMB request"`) {
		return ""
	}
	var keep []string
	for _, f := range strings.Fields(line) {
		key, _, _ := strings.Cut(f, "=")
		switch key {
		case "time", "level", "remote", "session_id", "dialect", "tree_id":
			continue
		}
		keep = append(keep, f)
	}
	return strings.Join(keep, " ")
}

func (l *serverLog) consume(r io.Reader) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 64<<10), 1<<20)
	for s.Scan() {
		l.mu.Lock()
		if l.file != nil {
			fmt.Fprintln(l.file, s.Text())
		}
		l.lines = append(l.lines, s.Text())
		l.count(s.Text())
		if len(l.lines) > 300000 {
			n := len(l.lines) - 200000
			l.lines = append(l.lines[:0], l.lines[n:]...)
			l.dropped += n
		}
		l.mu.Unlock()
	}
}

func (l *serverLog) contains(substr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func (l *serverLog) tail() string { return l.since(0, 60) }

func (h *harness) startServer(t *testing.T, argv, env []string) {
	if path := os.Getenv("SMBD_E2E_LOG"); path != "" {
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		h.log.file = f
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	logged := make(chan struct{})
	go func() { h.log.consume(out); close(logged) }()
	exited := make(chan error, 1)
	go func() { <-logged; exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
		}
		if t.Failed() {
			t.Logf("server log tail:\n%s", h.log.tail())
		}
		if h.log.file != nil {
			h.log.file.Close()
		}
	})
	// smbd-go logs the shares after net.Listen succeeds. Waiting for that
	// line instead of dialing works even where this test binary may not
	// reach the VM directly (macOS local network privacy), while the
	// system SMB client can.
	addr := net.JoinHostPort(h.host, strconv.Itoa(h.port))
	deadline := time.Now().Add(90 * time.Second)
	for !h.log.contains("msg=sharing") {
		select {
		case err := <-exited:
			exited <- err
			t.Fatalf("server exited before listening: %v\n%s", err, h.log.tail())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not start listening on %s:\n%s", addr, h.log.tail())
		}
		time.Sleep(250 * time.Millisecond)
	}
}

type mount struct {
	share, dir string
	// slot is the platform's mount point or drive letter.
	slot string
}

func (h *harness) mountAll(t *testing.T) {
	for i, share := range shareNames {
		m, err := h.mount(share, i)
		if err != nil {
			t.Fatalf("mount %s: %v", share, err)
		}
		h.mounts[share] = m
		t.Cleanup(func() {
			if err := h.unmount(m); err != nil {
				t.Errorf("unmount %s: %v", share, err)
			}
			releaseSlot(m)
		})
		if err := h.checkDialect(m); err != nil {
			t.Fatalf("%s: %v", share, err)
		}
	}
}

// remount drops every client mount and mounts the shares again, so that
// following reads cannot be served from the client's caches.
func (h *harness) remount(t *testing.T) {
	for _, share := range shareNames {
		m := h.mounts[share]
		if err := h.unmount(m); err != nil {
			t.Fatalf("unmount %s: %v", share, err)
		}
	}
	for _, share := range shareNames {
		m := h.mounts[share]
		if err := h.mountAt(m); err != nil {
			t.Fatalf("remount %s: %v", share, err)
		}
		if err := h.checkDialect(m); err != nil {
			t.Fatalf("%s: %v", share, err)
		}
	}
}

func (h *harness) mount(share string, index int) (*mount, error) {
	m := &mount{share: share}
	if err := newSlot(m, index); err != nil {
		return nil, err
	}
	if err := h.mountAt(m); err != nil {
		releaseSlot(m)
		return nil, err
	}
	return m, nil
}

// run executes a client tool. A mount that cannot reach the server may
// otherwise block for a long time, so every command has a deadline.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("%w after %v", ctx.Err(), 3*time.Minute)
	}
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(redact(args), " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

var secrets []string
var secretsMu sync.Mutex

func addSecret(s string) {
	secretsMu.Lock()
	secrets = append(secrets, s)
	secretsMu.Unlock()
}

func redact(args []string) []string {
	secretsMu.Lock()
	defer secretsMu.Unlock()
	out := make([]string, len(args))
	for i, a := range args {
		for _, s := range secrets {
			a = strings.ReplaceAll(a, s, "****")
		}
		out[i] = a
	}
	return out
}

func retry(attempts int, f func() error) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = f(); err == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	return err
}

var errNotSupported = errors.New("not supported by this client")
