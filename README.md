# no-open-local

`LD_PRELOAD` を使って、glibc の動的リンクアプリケーションからローカルやプライベート IP 宛ての通信を拒否する Linux 向けツールです。

## ビルドとインストール

glibc を使用する Linux と C コンパイラ、`make` が必要です。

```sh
make
sudo make install
```

インストール先の既定値は `/usr/local` です。ビルドしたディレクトリから直接実行する場合は、インストールを省略できます。

## 使い方

```sh
no-open-local curl https://example.com/
```

ビルドしたディレクトリから実行する場合は `./no-open-local` を使います。たとえば次の接続は拒否されます。

```sh
./no-open-local curl --noproxy '*' http://127.0.0.1/
```

wrapper は起動するコマンドにライブラリを読み込ませます。対象の `connect`、`send`、`sendto`、`sendmsg`、`sendmmsg` で拒否した通信は `EACCES` を返します。

### 追加の拒否アドレス

IPv4、IPv6 の単一アドレスまたは CIDR を指定できます。カンマか空白で区切ります。

```sh
no-open-local --deny-cidrs "203.0.113.17,198.51.100.0/24" \
  curl https://example.com/

NO_OPEN_LOCAL_DENY_CIDRS="203.0.113.17,2606:4700:4700::/48" \
  no-open-local curl https://example.com/
```

`--deny-cidrs` は複数回指定できます。環境変数と併用すると両方の値を使います。不正な値がある場合は IPv4/IPv6 宛てをすべて拒否します。wrapper のオプションを `--` で終了できます。

### 既定の拒否対象

- IPv4 のループバック、プライベート、リンクローカル、共有アドレス空間、マルチキャストなどの特殊用途範囲
- IPv6 のループバック、リンクローカル、ユニークローカル、マルチキャストなど
- ホスト自身の IP アドレス、IPv4 の directed broadcast、Unix domain socket

`/etc/resolv.conf` の `nameserver` にある IP のポート 53 は、名前解決のために許可します。追加の拒否指定はこの例外より優先されます。DNS の応答に含まれる IP も接続時に判定します。

### 制約

`LD_PRELOAD` は対象シンボルを経由する通信に適用されます。静的リンク、secure-execution、直接のシステムコールなどは対象外です。プロキシ経由の場合、プロキシが接続する先は判定できません。強制的な通信制御には、network namespace や egress firewall などを併用してください。

## 開発

ソースリポジトリで glibc Linux 上のテストを実行します。

```sh
make test
```

macOS では Docker を使って同じテストを実行できます。

```sh
make docker-test
```

Docker コマンドとイメージ名は `DOCKER`、`DOCKER_TEST_IMAGE` で変更できます。GitHub Actions でも Ubuntu 上で `make test` を実行します。

## リリース

`main` への push で tagpr がリリース PR を作成・更新します。PR をマージするとタグと Release の下書きが作成されます。workflow はタグから `no-open-local.tar.gz` を生成し、build provenance attestation を発行してから下書きに添付し、公開します。

アーカイブにはテスト、Docker、GitHub Actions などの開発用ファイルを含めません。リポジトリ設定の Actions の Workflow permissions で、GitHub Actions による PR 作成を許可してください。リリースブランチを変更する場合は `.tagpr` と `.github/workflows/release.yml` を合わせて変更します。

### 配布物の検証

`OWNER/REPO` を配布元に置き換えて実行します。

```sh
gh attestation verify no-open-local.tar.gz --repo OWNER/REPO
```

GitHub Free、Pro、Team で attestation を利用できるのは公開リポジトリです。非公開・内部リポジトリでは GitHub Enterprise Cloud が必要です。

Immutable Releases を使う場合は、リポジトリの **Settings → Releases → Enable release immutability** を有効にします。以後の公開時にタグと添付ファイルが固定されます。指定タグの Release と添付ファイルは次のように検証できます。

```sh
gh release verify v1.2.3 --repo OWNER/REPO
gh release verify-asset v1.2.3 no-open-local.tar.gz --repo OWNER/REPO
```
