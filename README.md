# go-smbd

go-smbd is a small Go SMB3 file server. Run it as the user whose files you want to share. Each instance serves one OS account and can export multiple shares. The daemon runs on Linux and macOS and refuses to start as root.

## Quick start

Build with Go 1.26 or later. The SMB username is your OS username (`id -un`); set a separate SMB password.

```bash
CGO_ENABLED=0 go build -o go-smbd .
mkdir -p "$HOME/share"
read -rsp 'SMB password: ' SMBD_PASSWORD; echo
export SMBD_PASSWORD
./go-smbd -dir "$HOME/share" -share files
```

To mount from the same Linux host (the mount helper prompts for the SMB password):

```bash
sudo mkdir -p /mnt/files
sudo mount -t cifs //127.0.0.1/files /mnt/files \
  -o "username=$(id -un),port=1445,vers=3.1.1,uid=$(id -u),gid=$(id -g)"
```

The default listener is `127.0.0.1:1445`. To serve other hosts, bind to the IP address of the appropriate interface. To serve multiple OS users, run a separate instance under each account, with its own listener.

## Configure multiple shares

Save the following as `~/.config/smbd.yaml` and run `./go-smbd` without `-dir`:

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

This repository implements negotiation, session, tree and handle management, compound requests, share enumeration, and filesystem operations. It uses the low-level packages from the MIT-licensed [`go-smb-server`](https://github.com/sonroyaalmerol/go-smb-server/tree/v0.2.0) for packet codecs, NTLMv2, AES-CMAC, and TCP framing. Platform-specific operations use `golang.org/x/sys/unix`, and configuration uses `go.yaml.in/yaml/v3`.

## Linux ksmbd references

Development used a clone of the upstream Linux repository at [v6.12 (`adc218676eef`)](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a/fs/smb/server) as a reference. The C source is not incorporated.

| Kernel reference | Go implementation |
|---|---|
| `smb2pdu.c`: `smb2_tree_connect`, `smb2_open` | Select a share in an authenticated session and scope file handles to its tree. |
| `smb2pdu.c`: `create_smb2_pipe`, `fsctl_pipe_transceive`; `mgmt/user_session.c`: `ksmbd_session_rpc_open` | Open a tree-scoped `IPC$` pipe and carry `srvsvc` requests over it. |
| `smb2pdu.c`: `smb3_check_sign_req`, `smb3_set_sign_rsp` | Verify and sign each compound message, including its 8-byte alignment padding. |
| `auth.c`: `ksmbd_gen_smb311_signingkey` | Derive the SMB 3.1.1 signing key from the preauthentication transcript. |
| `vfs.c`: `ksmbd_vfs_rename` | Scope renames to a share and use an atomic OS operation for no-replace renames. |

## Tests

Run `CGO_ENABLED=0 go test ./...`. The [native client workflow](.github/workflows/smb.yml) mounts the test share with Linux CIFS, macOS `mount_smbfs`, and Windows `New-SmbMapping` and checks file contents from both sides. The Windows job runs the daemon in WSL and uses the Windows SMB client. The Linux job also checks that `smbclient` discovers both configured shares.
