package e2e

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// The Linux client is the kernel CIFS module, mounted through sudo with a
// credentials file so that the password never appears in argv.
func newSlot(m *mount, _ int) error {
	dir, err := os.MkdirTemp("", "smbd-e2e-"+m.share+"-")
	m.slot, m.dir = dir, dir
	return err
}

// releaseSlot removes the empty mount point; it never removes contents.
func releaseSlot(m *mount) { os.Remove(m.slot) }

func (h *harness) mountAt(m *mount) error {
	cred, err := os.CreateTemp("", "smbd-e2e-cred-")
	if err != nil {
		return err
	}
	defer os.Remove(cred.Name())
	fmt.Fprintf(cred, "username=%s\npassword=%s\n", h.user, h.password)
	if err := cred.Close(); err != nil {
		return err
	}
	opts := fmt.Sprintf("vers=3.1.1,port=%d,credentials=%s,uid=%d,gid=%d,file_mode=0600,dir_mode=0700",
		h.port, cred.Name(), os.Getuid(), os.Getgid())
	_, err = run("sudo", "-n", "mount", "-t", "cifs", "//"+h.host+"/"+m.share, m.dir, "-o", opts)
	return err
}

func (h *harness) unmount(m *mount) error {
	return retry(10, func() error { _, err := run("sudo", "-n", "umount", m.dir); return err })
}

// forceUnmount detaches the mount even while requests are blocked.
func (h *harness) forceUnmount(m *mount) error {
	_, err := run("sudo", "-n", "umount", "-f", "-l", m.dir)
	return err
}

func (h *harness) checkDialect(m *mount) error {
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[1] == m.dir {
			if f[2] != "cifs" || !strings.Contains(","+f[3]+",", ",vers=3.1.1,") {
				return fmt.Errorf("expected an SMB 3.1.1 CIFS mount, got %s %s", f[2], f[3])
			}
			return nil
		}
	}
	return fmt.Errorf("%s is not mounted", m.dir)
}

func (h *harness) listShares() ([]string, error) {
	if _, err := exec.LookPath("smbclient"); err != nil {
		if os.Getenv("CI") != "" {
			return nil, err
		}
		return nil, errNotSupported
	}
	cmd := exec.Command("smbclient", "-g", "-L", h.host, "-p", strconv.Itoa(h.port), "-U", h.user,
		"--option=client min protocol=SMB3")
	cmd.Env = append(os.Environ(), "PASSWD="+h.password)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("smbclient: %w: %s", err, out)
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Split(line, "|"); len(f) >= 2 && f[0] == "Disk" {
			names = append(names, f[1])
		}
	}
	return names, nil
}

func renameNoReplace(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) {
		return errNotSupported
	}
	if err != nil {
		return &os.LinkError{Op: "renameat2", Old: from, New: to, Err: err}
	}
	return nil
}
