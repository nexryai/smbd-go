# 開発ルール

- Go のビルド、開発中の実行、テスト、CI は `CGO_ENABLED=0` で行う。
- 作業は検証できる小さな単位に分け、こまめに `git commit -S` で署名済みコミットを作る。
- 変更を検証して署名済みコミットを作成したら、個別の確認を待たずに `origin` へ通常の push を行い、そのコミットの GitHub Actions を完了まで監視する。失敗時はログを調べ、修正できるものは署名済みコミットで修正・再 push し、最新の実行結果を報告する。強制 push は別途承認を得る。
- SMB の処理を変更する際は、Linux カーネルの公式リポジトリを clone し、チェックアウトした `fs/smb/server/` (ksmbd) のソースコードを読む。参照したコミットと対応する処理を記録する。sparse checkout でもよい。
- GitHub Actions には実際にサーバーを起動し、Linux、macOS、Windows 各 OS の SMB クライアントからマウントしてファイル操作を検証するテストを書く。
- サーバーは共有元の一般ユーザーの権限で起動する。root での常駐や接続ごとの UID 切り替えは行わず、複数ユーザーには別々のサービスを使う。
- プロジェクトは MIT ライセンスとする。ksmbd や AGPL の実装は挙動の参考に留め、コードのコピーやリンクはしない。プロトコルの制御とファイル操作は自前で実装し、依存は必要最小限にする。

## 実装と依存関係

交渉、セッション・ツリー・ハンドル管理、複合要求、共有一覧取得、ファイル操作はこのリポジトリで実装する。パケットのエンコード・デコード、NTLMv2、AES-CMAC、AES-128-CCM と SMB 3.0 の暗号鍵導出、TCP フレーミングには MIT ライセンスの [`go-smb-server`](https://github.com/sonroyaalmerol/go-smb-server/tree/v0.2.0) の低レベルパッケージを使用する。AES-GCM と SMB 3.1.1 の鍵導出は Go 標準ライブラリで実装する (ライブラリの CCM は 128 ビット鍵のみのため AES-256-CCM は扱わない)。OS 固有の操作には `golang.org/x/sys/unix`、設定の読み込みには `go.yaml.in/yaml/v3` を使用する。

## Linux ksmbd の参照箇所

公式リポジトリを clone し、[v6.12 (`adc218676eef`)](https://github.com/torvalds/linux/tree/adc218676eef25575469234709c2d87185ca223a/fs/smb/server) を参照した。

| カーネルの参照箇所 | Go 側の対応 |
|---|---|
| `smb2ops.c`: `SMB2_GLOBAL_CAP_LARGE_MTU`、`smb2pdu.c`: `smb2_set_rsp_credits`、`smb2misc.c`: `smb2_validate_credit_charge` | 大容量 I/O を交渉し、接続単位でクレジットを管理する。READ・WRITE は 64 KiB ごとに 1 クレジットを必要とする。 |
| `smb2pdu.c`: `smb2_tree_connect`, `smb2_open` | 認証済みセッション内で共有を選び、ファイルハンドルをそのツリーに関連づける。 |
| `smb2pdu.c`: `create_smb2_pipe`, `fsctl_pipe_transceive`、`mgmt/user_session.c`: `ksmbd_session_rpc_open` | `IPC$` のパイプをツリーに関連づけ、`srvsvc` の要求を処理する。 |
| `smb2pdu.c`: `smb3_check_sign_req`, `smb3_set_sign_rsp` | 複合メッセージごとに、8 バイト境界のパディングを含めて署名・検証する。 |
| `auth.c`: `ksmbd_gen_smb311_signingkey` | 事前認証トランスクリプトから SMB 3.1.1 の署名鍵を導出する。 |
| `auth.c`: `ksmbd_build_ntlmssp_challenge_blob` | NTLMv2 のチャレンジで NetBIOS・DNS のターゲット属性を返す。 |
| `vfs.c`: `ksmbd_vfs_rename` | 共有の範囲内で改名し、上書き禁止時は OS のアトミックな操作を使う。改名先がシンボリックリンクなど共有に見せない種類なら拒否する。 |
| `smb2pdu.c`: `smb2_open` | `FILE_CREATE` で既存の名前を開くと、種類の比較より先に `STATUS_OBJECT_NAME_COLLISION` を返す。 |
| `smb2pdu.c`: `set_file_disposition_info` | 空でないディレクトリへの削除予約を `STATUS_DIRECTORY_NOT_EMPTY` で拒否する（CLOSE 時のエラーはクライアントに無視される）。 |
| `smb2pdu.c`: `buffer_check_err`, `get_file_all_info` | 出力バッファが固定部分より小さければ `STATUS_INFO_LENGTH_MISMATCH`、末尾の名前だけ入らなければ切り詰めて `STATUS_BUFFER_OVERFLOW` を返す。 |
| `smb2pdu.c`: `decode_encrypt_ctxt`, `build_encrypt_ctxt`、`smb2ops.c` の `SMB2_GLOBAL_CAP_ENCRYPTION` | SMB 3.1.1 ではクライアントの提示順で最初に対応する暗号 (AES-128-GCM / AES-128-CCM / AES-256-GCM) を選び、SMB 3.0.x では能力ビットで暗号化を交渉する。検証用 IOCTL の Capabilities も同じ値にする。 |
| `auth.c`: `ksmbd_gen_smb30_encryptionkey`, `ksmbd_gen_smb311_encryptionkey`, `generate_key` | 署名鍵と同じ事前認証ハッシュから暗号鍵を導出する。AES-256 では L=256 で 32 バイトの鍵にする。 |
| `smb2pdu.c`: `smb2_sess_setup`, `smb3_decrypt_req`, `smb3_encrypt_resp`, `fill_transform_hdr`、`server.c`: `__handle_ksmbd_work` | セッションに `SMB2_SESSION_FLAG_ENCRYPT_DATA` を付け、TRANSFORM_HEADER の要求を復号し、複合応答全体を乱数ノンスで暗号化する。暗号化した要求と応答は署名しない。 |
| `smb2pdu.c`: `smb2_get_info_file`、`smb_common.c`: `smb_map_generic_desired_access` | Windows が問い合わせる EA・アクセス・位置・モード・アラインメント・ストリーム・圧縮の各情報クラスに応答する。 |

## パッケージとドキュメント

- `docs/` は Astro と Fumapress のドキュメントで、`https://nexryai.github.io/smbd-go/` をルートに公開する。パッケージリポジトリも同じ Pages サイトに置く。
- `.github/workflows/pages.yml` がドキュメントのビルド、DEB / RPM / pacman / Gentoo binpkg のビルド、署名、Pages へのデプロイを担当する。このリポジトリにパッケージ用のシェルスクリプトは置かず、手順はワークフローの YAML に書く。
- `packaging/systemd/smbd-go.service` を各パッケージに同梱し、`/usr/lib/systemd/user/` に配置する。ユーザー単位のサービスとして動かし、root 用の systemd ユニットは提供しない。
- `main` への push と pull request では `0.0.0` として全パッケージをビルド・検証するが、Pages へは公開しない。`vMAJOR.MINOR.PATCH` タグを push したときだけ、署名鍵を使って公開する。
- GitHub Actions のシークレット `PACKAGE_GPG_PRIVATE_KEY` に ASCII-armored の秘密鍵、必要なら `PACKAGE_GPG_PASSPHRASE` にパスフレーズを登録する。公開鍵は Pages の `smbd-go-archive-keyring.asc`、指紋は `smbd-go-archive-keyring.fingerprint` に出力される。
- Pages はリポジトリ設定で Source を「GitHub Actions」にしておく。`configure-pages` の自動有効化は `GITHUB_TOKEN` では行えない。
- 公開済みより古いバージョンのタグは Pages を置き換えないようワークフローで拒否する。公開した鍵はローテーションしない前提で、漏えい時は新しい鍵とリポジトリの移行が必要になる。

## テスト

ローカルでは `CGO_ENABLED=0 go test ./...` を実行する。エンドツーエンドテストは `internal/e2e` に Go で書き、シェルスクリプトは置かない。`SMBD_E2E=1` のときだけ動き、OS 標準の SMB クライアントでマウントした共有と、サーバー側の共有元ディレクトリの両方で SHA-256 を照合する。共有元は同じホストなら直接、VM 内なら `internal/e2e/cmd/smbd-e2e-backing` を `wsl` や `limactl shell` 越しに起動して調べる。

[ネイティブクライアントのワークフロー](.github/workflows/smb.yml) は次の組み合わせで同じテストを実行する。

| サーバー | クライアント |
|---|---|
| Linux (同一ホスト) | Linux の CIFS (`mount -t cifs`) |
| macOS (同一ホスト) | macOS の smbfs (`mount_smbfs`) |
| Linux (Intel Mac 上の Lima VM、静的ポート転送) | macOS の smbfs |
| Linux (WSL 2) | Windows のリダイレクタ (`net use`) |

テストはサイズ境界、シークと部分読み出し、編集と切り詰め、アトミックな置き換え、同一共有内の移動、異常系と権限、共有外へのシンボリックリンク、大量のエントリ、並行アクセス、タイムスタンプ、複数共有、巨大ファイル (`SMBD_E2E_LARGE_MIB`)、4 GiB を超えるスパースファイルを扱い、最後に再マウントして残したファイルを検証する。サーバーは常にデバッグログ付きで動かし、最後の Encryption ケースで、`SMBD_E2E_ENCRYPTION` (required・auto・off) に応じて認証後のすべての要求が暗号化されている (off なら暗号化されていない) ことを確かめる。Linux CIFS は required と off、macOS ネイティブと Windows は auto、Lima は required で実行する。失敗したケースは、その間のサーバーのデバッグログとともに GitHub Actions のアノテーションに出て、結果と所要時間はジョブのサマリーに出る。各ケースは `SMBD_E2E_CASE_MINUTES` を超えると失敗とし、共有を強制アンマウントする。

macOS の smbfs は `ftruncate` による拡張を 0 の書き込みで埋めるため、ネスト仮想化の Lima ジョブだけは `SMBD_E2E_SPARSE_EXTEND=server` で 4 GiB 超への拡張を共有元側で行い、クライアントは境界をまたぐ読み書きだけを行う。macOS の `smbutil view` は URL のポートを無視して 445 番で RPC を開くため、macOS クライアントのジョブでは pf で `127.0.0.1:445` を一般ユーザーのリスナーへ転送する。
