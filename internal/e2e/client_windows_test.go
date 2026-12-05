package e2e

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// The Windows client is the built-in SMB redirector, mapped to a drive
// letter with net use.
func newSlot(m *mount, index int) error {
	letters := os.Getenv("SMBD_E2E_DRIVES")
	if letters == "" {
		letters = "ST"
	}
	if index >= len(letters) {
		return fmt.Errorf("SMBD_E2E_DRIVES=%q has no letter for share %d", letters, index)
	}
	m.slot = letters[index:index+1] + ":"
	m.dir = m.slot + `\`
	return nil
}

func releaseSlot(*mount) {}

func (h *harness) unc(share string) string { return `\\` + h.host + `\` + share }

func (h *harness) mountAt(m *mount) error {
	args := []string{"use", m.slot, h.unc(m.share), h.password, `/user:GOSMBD\` + h.user, "/persistent:no"}
	if h.port != 445 {
		args = append(args, "/tcpport:"+strconv.Itoa(h.port))
	}
	_, err := run("net", args...)
	return err
}

func (h *harness) unmount(m *mount) error {
	return retry(10, func() error { _, err := run("net", "use", m.slot, "/delete", "/y"); return err })
}

// forceUnmount drops the drive mapping even with open handles.
func (h *harness) forceUnmount(m *mount) error {
	_, err := run("net", "use", m.slot, "/delete", "/y")
	return err
}

func (h *harness) checkDialect(m *mount) error {
	script := fmt.Sprintf("Get-SmbConnection -ServerName '%s' | Where-Object ShareName -eq '%s' | Select-Object -ExpandProperty Dialect", h.host, m.share)
	out, err := run("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return err
	}
	for _, d := range strings.Fields(out) {
		if !strings.HasPrefix(d, "3.") {
			return fmt.Errorf("expected an SMB 3 dialect, got %q", out)
		}
	}
	if strings.TrimSpace(out) == "" {
		return fmt.Errorf("no SMB connection to %s", h.unc(m.share))
	}
	return nil
}

func (h *harness) listShares() ([]string, error) {
	out, err := run("net", "view", `\\`+h.host, "/all")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[1] == "Disk" {
			names = append(names, f[0])
		}
	}
	return names, nil
}

// MoveFile without MOVEFILE_REPLACE_EXISTING asks the server for a rename
// with ReplaceIfExists cleared.
func renameNoReplace(from, to string) error {
	f, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := syscall.MoveFile(f, t); err != nil {
		return &os.LinkError{Op: "MoveFile", Old: from, New: to, Err: err}
	}
	return nil
}
