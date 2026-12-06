package e2e

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPatternIsSeekable(t *testing.T) {
	p := Pattern(42)
	whole := p.Bytes(0, 3*BlockSize+17)
	for _, s := range [][2]int64{{0, 1}, {BlockSize - 1, 2}, {BlockSize, BlockSize}, {5, 3*BlockSize + 12}} {
		if got := p.Bytes(s[0], s[1]); !bytes.Equal(got, whole[s[0]:s[0]+s[1]]) {
			t.Fatalf("range %v differs from the sequential stream", s)
		}
	}
	if p.Sum(0, int64(len(whole))) != SumBytes(whole) {
		t.Fatal("Sum differs from SumBytes")
	}
	if bytes.Equal(Pattern(43).Bytes(0, 64), whole[:64]) || bytes.Equal(whole[:64], whole[BlockSize:BlockSize+64]) {
		t.Fatal("seeds or blocks repeat")
	}
}

func TestBackingOracleOverStdio(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the oracle runs on the Unix server host")
	}
	root := t.TempDir()
	outside := t.TempDir()
	reqR, reqW := io.Pipe()
	respR, respW := io.Pipe()
	go func() { Serve(root, reqR, respW); respW.Close() }()
	cmd, err := pipeBacking(reqW, respR)
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.Close()

	if err := cmd.Mkdir("files/a/b"); err != nil {
		t.Fatal(err)
	}
	sum, err := cmd.WritePattern("files/a/b/x", 7, 100000)
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := cmd.Hash("files/a/b/x")
	if err != nil || got != sum || n != 100000 {
		t.Fatalf("hash = %s %d %v, want %s", got, n, err, sum)
	}
	got, n, err = cmd.HashRange("files/a/b/x", 70000, 50000)
	if err != nil || n != 30000 || got != Pattern(7).Sum(70000, 30000) {
		t.Fatalf("range hash = %s %d %v", got, n, err)
	}
	if err := cmd.Chmod("files/a/b/x", 0400); err != nil {
		t.Fatal(err)
	}
	st, err := cmd.Stat("files/a/b/x")
	if err != nil || !st.Regular || st.Perm != 0400 || st.Size != 100000 {
		t.Fatalf("stat = %+v, %v", st, err)
	}
	if st, err := cmd.Stat("files/missing"); err != nil || st.Exists {
		t.Fatalf("missing stat = %+v, %v", st, err)
	}
	if _, _, err := cmd.Hash("files/missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing hash: %v", err)
	}
	if err := cmd.Symlink("files/a", "files/link", true); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(root, "files", "link")); err != nil || target != filepath.Join(root, "files", "a") {
		t.Fatalf("absolute symlink = %q, %v", target, err)
	}
	if st, _ := cmd.Stat("files/link"); !st.Symlink {
		t.Fatalf("link stat = %+v", st)
	}
	// The oracle itself must stay inside its root.
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := cmd.WriteBytes("escape/pwned", []byte("x")); err == nil {
		t.Fatal("oracle wrote through a symlink out of its root")
	}
	if err := cmd.WriteBytes("files/empty", nil); err != nil {
		t.Fatal(err)
	}
	if got, n, err := cmd.Hash("files/empty"); err != nil || n != 0 || got != SumBytes(nil) {
		t.Fatalf("empty file hash = %s %d %v", got, n, err)
	}
	if err := cmd.Truncate("files/sparse", 1<<20); err != nil {
		t.Fatal(err)
	}
	if got, n, err := cmd.Hash("files/sparse"); err != nil || n != 1<<20 || got != SumBytes(make([]byte, 1<<20)) {
		t.Fatalf("sparse file hash = %s %d %v", got, n, err)
	}
	if names, err := cmd.List("files"); err != nil || len(names) != 4 {
		t.Fatalf("list = %q, %v", names, err)
	}
	if err := cmd.RemoveAll("files/a"); err != nil {
		t.Fatal(err)
	}
	if st, _ := cmd.Stat("files/a"); st.Exists {
		t.Fatal("RemoveAll left the directory")
	}
}

func TestServerLogWireStats(t *testing.T) {
	var l serverLog
	l.consume(strings.NewReader(strings.Join([]string{
		`time=t level=INFO msg="authentication succeeded" remote=a:1 domain="" user=u encryption=AES-128-GCM`,
		`time=t level=DEBUG msg="SMB request" remote=a:1 command=1 message_id=2 session_id=0 tree_id=0 dialect=785 encrypted=false`,
		`time=t level=DEBUG msg="SMB request" remote=a:1 command=3 message_id=3 session_id=9 tree_id=0 dialect=785 encrypted=true`,
		`time=t level=DEBUG msg="SMB request" remote=a:1 command=8 message_id=4 session_id=9 tree_id=1 dialect=785 encrypted=false`,
		`time=t level=WARN msg="unencrypted request refused" remote=a:1 command=8`,
		`time=t level=INFO msg="authentication succeeded" remote=b:1 domain=D user=u encryption=none`,
	}, "\n")))
	w := l.stats()
	if w.sessions["AES-128-GCM"] != 1 || w.sessions["none"] != 1 || w.encrypted != 1 || w.plain != 1 || w.refused != 1 || !strings.Contains(w.plainSample, "message_id=4") {
		t.Fatalf("stats %+v", w)
	}
}
