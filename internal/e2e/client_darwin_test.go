package e2e

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

// The macOS client is the kernel smbfs, mounted with mount_smbfs as the
// test user.
func newSlot(m *mount, _ int) error {
	dir, err := os.MkdirTemp("", "smbd-e2e-"+m.share+"-")
	m.slot, m.dir = dir, dir
	return err
}

// releaseSlot removes the empty mount point; it never removes contents.
func releaseSlot(m *mount) { os.Remove(m.slot) }

func (h *harness) url(share string) string {
	return fmt.Sprintf("//%s:%s@%s:%d/%s", url.PathEscape(h.user), url.PathEscape(h.password), h.host, h.port, share)
}

func (h *harness) mountAt(m *mount) error {
	_, err := run("mount_smbfs", "-N", h.url(m.share), m.dir)
	return err
}

func (h *harness) unmount(m *mount) error {
	err := retry(10, func() error { _, err := run("umount", m.dir); return err })
	if err != nil {
		_, err = run("diskutil", "unmount", "force", m.dir)
	}
	return err
}

var smbVersion = regexp.MustCompile(`SMB_VERSION\s+SMB_3`)

// forceUnmount detaches the mount even while requests are blocked.
func (h *harness) forceUnmount(m *mount) error {
	_, err := run("diskutil", "unmount", "force", m.dir)
	if err != nil {
		_, err = run("umount", "-f", m.dir)
	}
	return err
}

func (h *harness) checkDialect(m *mount) error {
	out, err := run("smbutil", "statshares", "-m", m.dir)
	if err != nil {
		return err
	}
	if !smbVersion.MatchString(out) {
		return fmt.Errorf("expected an SMB 3 session:\n%s", out)
	}
	return nil
}

func (h *harness) listShares() ([]string, error) {
	out, err := run("smbutil", "view", "-N", h.url(""))
	if err != nil {
		// The client explains enumeration failures only in the unified log.
		logs, _ := run("log", "show", "--last", "1m", "--style", "compact", "--predicate",
			`process == "smbutil" OR senderImagePath CONTAINS[c] "smb" OR subsystem CONTAINS[c] "smb"`)
		var lines []string
		for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
			if !strings.Contains(line, "quantum size") && !strings.Contains(line, "compression algorithm") {
				lines = append(lines, line)
			}
		}
		return nil, fmt.Errorf("%w\nunified log:\n%s", err, strings.Join(lines[max(0, len(lines)-8):], "\n"))
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[1] == "Disk" {
			names = append(names, f[0])
		}
	}
	return names, nil
}

func renameNoReplace(from, to string) error {
	err := unix.RenamexNp(from, to, unix.RENAME_EXCL)
	if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL) {
		return errNotSupported
	}
	if err != nil {
		return &os.LinkError{Op: "renamex_np", Old: from, New: to, Err: err}
	}
	return nil
}
