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
shares:
  files: "~/share"
  archive: "/srv/archive"
```

The directories must exist at startup. Paths starting with `~/` are relative to the service user's home directory; other relative paths are relative to the configuration file. Use `-config` to select a different file or `-listen` to override its listener. For a single share, use `-dir` with the optional `-share` flag.

Authenticated clients can list shares through `IPC$` via the `srvsvc` named pipe. For example:

```bash
smbclient -L 127.0.0.1 -p 1445 -U "$(id -un)"
```

## Supported features

- SMB 3.0, 3.0.2, and 3.1.1 with NTLMv2 and mandatory AES-CMAC signing. SMB 3.1.1 uses SHA-512 preauthentication integrity. Signing does not encrypt file contents.
- File and directory creation, listing, reads, writes, renames, and deletion. Filesystem operations are scoped with `os.Root` and use the service user's OS permissions.
- Share enumeration (`NetrShareEnum`, levels 0 and 1). Kerberos, SMB encryption, distributed locks and leases, Windows ACLs, and alternate data streams are outside the current scope.
