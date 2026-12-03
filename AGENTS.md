# 開発ルール

- Go のビルド、開発中の実行、テスト、CI は `CGO_ENABLED=0` で行う。
- 作業は検証できる小さな単位に分け、こまめに `git commit -S` で署名済みコミットを作る。
- 変更を検証して署名済みコミットを作成したら、個別の確認を待たずに `origin` へ通常の push を行い、そのコミットの GitHub Actions を完了まで監視する。失敗時はログを調べ、修正できるものは署名済みコミットで修正・再 push し、最新の実行結果を報告する。強制 push は別途承認を得る。
- SMB の処理を変更する際は、Linux カーネルの公式リポジトリを clone し、チェックアウトした `fs/smb/server/` (ksmbd) のソースコードを読む。参照したコミットと対応する処理を記録する。sparse checkout でもよい。
- GitHub Actions には実際にサーバーを起動し、Linux、macOS、Windows 各 OS の SMB クライアントからマウントしてファイル操作を検証するテストを書く。
- サーバーは共有元の一般ユーザーの権限で起動する。root での常駐や接続ごとの UID 切り替えは行わず、複数ユーザーには別々のサービスを使う。
- プロジェクトは MIT ライセンスとする。ksmbd や AGPL の実装は挙動の参考に留め、コードのコピーやリンクはしない。プロトコルの制御とファイル操作は自前で実装し、依存は必要最小限にする。

## 実装と依存関係

交渉、セッション・ツリー・ハンドル管理、複合要求、共有一覧取得、ファイル操作はこのリポジトリで実装する。パケットのエンコード・デコード、NTLMv2、AES-CMAC、TCP フレーミングには MIT ライセンスの [`go-smb-server`](https://github.com/sonroyaalmerol/go-smb-server/tree/v0.2.0) の低レベルパッケージを使用する。OS 固有の操作には `golang.org/x/sys/unix`、設定の読み込みには `go.yaml.in/yaml/v3` を使用する。

## Linux ksmbd の参照箇所

公式リポジトリを clone し、[v6.12 (`adc218676eef`)](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a/fs/smb/server) を参照した。

| カーネルの参照箇所 | Go 側の対応 |
|---|---|
| `smb2pdu.c`: `smb2_tree_connect`, `smb2_open` | 認証済みセッション内で共有を選び、ファイルハンドルをそのツリーに関連づける。 |
| `smb2pdu.c`: `create_smb2_pipe`, `fsctl_pipe_transceive`、`mgmt/user_session.c`: `ksmbd_session_rpc_open` | `IPC$` のパイプをツリーに関連づけ、`srvsvc` の要求を処理する。 |
| `smb2pdu.c`: `smb3_check_sign_req`, `smb3_set_sign_rsp` | 複合メッセージごとに、8 バイト境界のパディングを含めて署名・検証する。 |
| `auth.c`: `ksmbd_gen_smb311_signingkey` | 事前認証トランスクリプトから SMB 3.1.1 の署名鍵を導出する。 |
| `auth.c`: `ksmbd_build_ntlmssp_challenge_blob` | NTLMv2 のチャレンジで NetBIOS・DNS のターゲット属性を返す。 |
| `vfs.c`: `ksmbd_vfs_rename` | 共有の範囲内で改名し、上書き禁止時は OS のアトミックな操作を使う。 |

## パッケージとドキュメント

- `docs/` は Astro と Fumapress のドキュメントで、`https://nexryai.github.io/smbd-go/` をルートに公開する。パッケージリポジトリも同じ Pages サイトに置く。
- `.github/workflows/pages.yml` がドキュメントのビルド、DEB / RPM / pacman / Gentoo binpkg のビルド、署名、Pages へのデプロイを担当する。このリポジトリにパッケージ用のシェルスクリプトは置かず、手順はワークフローの YAML に書く。
- `packaging/systemd/smbd-go.service` を各パッケージに同梱し、`/usr/lib/systemd/user/` に配置する。ユーザー単位のサービスとして動かし、root 用の systemd ユニットは提供しない。
- `main` への push と pull request では `0.0.0` として全パッケージをビルド・検証するが、Pages へは公開しない。`vMAJOR.MINOR.PATCH` タグを push したときだけ、署名鍵を使って公開する。
- GitHub Actions のシークレット `PACKAGE_GPG_PRIVATE_KEY` に ASCII-armored の秘密鍵、必要なら `PACKAGE_GPG_PASSPHRASE` にパスフレーズを登録する。公開鍵は Pages の `smbd-go-archive-keyring.asc`、指紋は `smbd-go-archive-keyring.fingerprint` に出力される。
- Pages はリポジトリ設定で Source を「GitHub Actions」にしておく。`configure-pages` の自動有効化は `GITHUB_TOKEN` では行えない。
- 公開済みより古いバージョンのタグは Pages を置き換えないようワークフローで拒否する。公開した鍵はローテーションしない前提で、漏えい時は新しい鍵とリポジトリの移行が必要になる。

## テスト

ローカルでは `CGO_ENABLED=0 go test ./...` を実行する。[ネイティブクライアントのワークフロー](.github/workflows/smb.yml) は Linux の CIFS、macOS の `mount_smbfs`、Windows の `net use` で共有をマウントし、読み書きした内容をクライアントと共有元の両方で確認する。Windows ジョブではサーバーを WSL 上で動かす。Linux ジョブでは `smbclient` で設定した両方の共有を列挙できることも確認する。
