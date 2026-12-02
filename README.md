# go-smbd

共有元のユーザーとして動く、小規模な Go 製 SMB3 ファイルサーバー。1 サービスで 1 アカウント・1 ディレクトリを公開します。Linux と macOS 上で動作し、root での起動は拒否します。

## 起動

Go 1.26 以降と Bash の例です。認証名は `id -un`、パスワードは OS のログインパスワードとは独立です。

```bash
CGO_ENABLED=0 go build -o go-smbd .
mkdir -p "$HOME/share"
read -rsp 'SMB password: ' SMBD_PASSWORD; echo
export SMBD_PASSWORD
./go-smbd -dir "$HOME/share" -share files -listen 127.0.0.1:1445
```

Linux クライアントからの接続例（パスワードはマウント時に入力）:

```bash
sudo mkdir -p /mnt/files
sudo mount -t cifs //127.0.0.1/files /mnt/files \
  -o "username=$(id -un),port=1445,vers=3.1.1,uid=$(id -u),gid=$(id -g)"
```

デフォルトはループバックの TCP 1445 番です。LAN に公開するには `-listen` に共有用インターフェースの IP を指定します。複数ユーザーの場合は、それぞれの OS アカウントで、別々の待受アドレスまたはポートを使って起動してください。

## 実装範囲

- SMB 3.0 / 3.0.2 / 3.1.1、NTLMv2 認証、AES-CMAC 署名（必須）。3.1.1 の事前認証には SHA-512 を使用します。署名は内容を暗号化しません。
- `\\ホスト\共有名` を直接指定して接続し、ファイルやディレクトリを作成・列挙・読み書き・改名・削除できます。ファイルアクセスは `os.Root` と OS のユーザー権限で制限します。
- ksmbd の全機能を移植したものではありません。共有一覧取得、Kerberos、SMB 暗号化、分散ロック・リース、Windows ACL、代替データストリームは対象外です。

交渉、セッション・ツリー・ハンドル管理、複合要求、ファイル操作は本リポジトリで実装しています。パケットの型・エンコード、NTLMv2、AES-CMAC、TCP フレーミングには MIT の [`go-smb-server`](https://github.com/sonroyaalmerol/go-smb-server/tree/v0.2.0) の低レベルパッケージを使用し、同モジュールのサーバーやファイルシステム実装は使いません。OS 固有の操作は `golang.org/x/sys/unix` を使用します。

## 参照した ksmbd

Linux 公式リポジトリを clone し、[v6.12 (`adc218676eef`)](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a/fs/smb/server) の以下の挙動を参照しました。カーネルの C コードは取り込んでいません。

| カーネル内の参照箇所 | Go 側の対応 |
|---|---|
| `smb2pdu.c`: `smb2_tree_connect`, `smb2_open` | 認証済みセッションで共有を選び、ハンドル単位でファイルを操作する |
| `smb2pdu.c`: `smb3_check_sign_req`, `smb3_set_sign_rsp` | 複合要求と応答の各メッセージを、8 バイト境界のパディングを含めて検証・署名する |
| `auth.c`: `ksmbd_gen_smb311_signingkey` | 3.1.1 の認証トランスクリプトを署名鍵の導出に使用する |
| `vfs.c`: `ksmbd_vfs_rename` | 共有内で改名し、上書き禁止時はアトミックな OS 操作を使う |

## テスト

`CGO_ENABLED=0 go test ./...`。GitHub Actions の [SMB native clients](.github/workflows/smb.yml) は Linux の CIFS、macOS の `mount_smbfs`、Windows の `New-SmbMapping` でマウントし、クライアントと共有元の双方から内容を検証します。Windows ジョブではサーバーのみ WSL 上で起動します。
