# smbd-go

smbd-go is a small Go SMB3 file server. Run it as the user whose files you want to share. Each instance serves one OS account and can export multiple shares. The daemon runs on Linux and macOS and refuses to start as root.

## Quick start

Build with Go 1.26 or later. The SMB username is your OS username (`id -un`); set a separate SMB password.

```bash
CGO_ENABLED=0 go build -o smbd-go .
mkdir -p "$HOME/share"
read -rsp 'SMB password: ' SMBD_PASSWORD; echo
export SMBD_PASSWORD
./smbd-go -dir "$HOME/share" -share files
```

To mount from the same Linux host (the mount helper prompts for the SMB password):

```bash
sudo mkdir -p /mnt/files
sudo mount -t cifs //127.0.0.1/files /mnt/files \
  -o "username=$(id -un),port=1445,vers=3.1.1,uid=$(id -u),gid=$(id -g)"
```

The default listener is `127.0.0.1:1445`. To serve other hosts, bind to the IP address of the appropriate interface. To serve multiple OS users, run a separate instance under each account, with its own listener.

## Install a package

Prebuilt packages are available from the [smbd-go documentation](https://nexryai.github.io/smbd-go/installation/), which covers signed APT, DNF, and pacman repositories and a Gentoo binhost for x86-64 and ARM64. The packages include a systemd user unit; see the [documentation](https://nexryai.github.io/smbd-go/configuration/) for enabling it as the share owner. Set `DEBUG_MODE=1` in `~/.config/smbd-go.env` for per-command logs; connection, authentication, and share events are logged by default.

## Configure multiple shares

Save the following as `~/.config/smbd.yaml` and run `./smbd-go` without `-dir`:

```yaml
listen: "127.0.0.1:1445"
encryption: auto
shares:
  files: "~/share"
  archive: "/srv/archive"
```

The directories must exist at startup. Paths starting with `~/` are relative to the service user's home directory; other relative paths are relative to the configuration file. Use `-config` to select a different file or `-listen` to override its listener. For a single share, use `-dir` with the optional `-share` flag.

Authenticated clients can list shares through `IPC$` via the `srvsvc` named pipe. For example:

```bash
smbclient -L 127.0.0.1 -p 1445 -U "$(id -un)"
```

## Encryption

SMB 3 encryption is on by default. The `encryption` setting in the configuration file, or the `-encryption` flag, selects the policy:

| Value | Behavior |
|---|---|
| `auto` (default) | Every session whose client supports encryption must encrypt all traffic after authentication. Clients without encryption support fall back to signing. |
| `required` | Same, and clients that cannot encrypt are refused at session setup. |
| `off` | Traffic is signed but not encrypted. |

SMB 3.0 and 3.0.2 use AES-128-CCM. SMB 3.1.1 uses the client's preferred cipher among AES-128-GCM, AES-128-CCM, and AES-256-GCM. The keys derive from the NTLMv2 session key, so the protection depends on a strong SMB password. The `authentication succeeded` log line shows the cipher of each session.

## Supported features

- SMB 3.0, 3.0.2, and 3.1.1 with NTLMv2, mandatory AES-CMAC signing, and SMB 3 encryption (AES-128-CCM, AES-128-GCM, AES-256-GCM). SMB 3.1.1 uses SHA-512 preauthentication integrity.
- File and directory creation, listing, reads, writes, renames, and deletion. Filesystem operations are scoped with `os.Root` and use the service user's OS permissions.
- Share enumeration (`NetrShareEnum`, levels 0 and 1).

## Testing

`CGO_ENABLED=0 go test ./...` runs the unit tests. The end-to-end tests in `internal/e2e` mount the shares with the operating system's own SMB client and compare SHA-256 checksums on the mount and in the backing directory. On Linux they need `cifs-utils` and passwordless `sudo` for `mount`:

```bash
CGO_ENABLED=0 go build -o /tmp/smbd-go .
SMBD_E2E=1 SMBD_E2E_SERVER=/tmp/smbd-go CGO_ENABLED=0 go test ./internal/e2e -run TestSMB -v
```

CI runs the same tests with the Linux, macOS, and Windows clients, including Linux servers in a Lima VM (macOS client) and in WSL 2 (Windows client).

## Limitations

- Kerberos, AES-256-CCM, distributed locks and leases, Windows ACLs, and alternate data streams are outside the current scope.
