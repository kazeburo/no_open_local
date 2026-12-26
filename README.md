# no-open-local

`LD_PRELOAD` を使い、動的リンクされた glibc アプリケーションからローカル／プライベート宛ての通信を拒否する Linux 向けの補助ツールです。

## ビルドと実行

```sh
make
./no-open-local curl http://127.0.0.1/
```

## テスト

glibc Linux上で、Dockerを使わずに以下を実行します。ローカルの`connect(127.0.0.1)`が`EACCES`で拒否されることを検査します。

```sh
make test
```

GitHub ActionsでもUbuntu runner上で同じ`make test`を実行します。macOSではライブラリを直接ビルドできないため、macOS上から試す場合はDockerを使う`make docker-test`を利用してください。

## リリース

`main`へのpushでtagprがリリースPRを作成・更新します。リリースPRをマージするとtagprがタグとGitHub Releaseの下書きを作ります。workflowは`no-open-local.tar.gz`のattestationを生成して下書きに添付し、公開します。アーカイブ内のトップディレクトリにはタグ名を含め、テスト、Docker、GitHub Actionsなどの開発用ファイルは除外します。`.tagpr`はタグのみでバージョン管理する設定です。

初回設定時はGitHubリポジトリの **Settings → Actions → General → Workflow permissions** で、GitHub Actionsによるpull requestの作成を許可してください。デフォルトブランチが`main`以外の場合は`.tagpr`と`.github/workflows/release.yml`のブランチ名を合わせて変更してください。

Immutable Releasesを有効にする場合は、リポジトリの **Settings → Releases → Enable release immutability** を選択してください。設定は今後公開するReleaseに適用されます。公開後はタグと添付ファイルが固定されます。リリースの検証には以下も使えます。

```sh
gh release verify v1.2.3 --repo OWNER/REPO
gh release verify-asset v1.2.3 no-open-local.tar.gz --repo OWNER/REPO
```

Releaseの`no-open-local.tar.gz`にはGitHub Actionsのbuild provenance attestationを生成します。ダウンロード後、GitHub CLIで検証できます。

```sh
gh attestation verify no-open-local.tar.gz --repo OWNER/REPO
```

`OWNER/REPO`は配布元リポジトリに置き換えてください。GitHub Free、Pro、Teamでは公開リポジトリで利用できます。非公開・内部リポジトリではGitHub Enterprise Cloudが必要です。

禁止された宛先への `connect(2)`、`sendto(2)`、`sendmsg(2)`、`sendmmsg(2)` は `-1` と `errno=EACCES` を返します。拒否された通信はアプリケーション側で接続エラーとして扱われます。

環境変数`NO_OPEN_LOCAL_DENY_CIDRS`で、追加で拒否するIPv4/IPv6アドレスやCIDRを指定できます。カンマまたは空白で区切り、CIDRなしのアドレスは単一IPとして扱います。

```sh
NO_OPEN_LOCAL_DENY_CIDRS="203.0.113.17,198.51.100.0/24,2606:4700:4700::/48" \
  ./no-open-local curl https://example.com/
```

同じ値はコマンドオプションでも指定できます。`--deny-cidrs`は複数回指定でき、環境変数が設定されている場合はその値にも追加されます。

```sh
./no-open-local --deny-cidrs "203.0.113.17,198.51.100.0/24" \
  curl https://example.com/
```

コマンド自身のオプションが`--deny-cidrs`と同じ名前の場合は、`--`でwrapperのオプションを終了できます。

設定値に不正な要素がある場合は、誤って通信を許可しないようIPv4/IPv6宛てをすべて拒否します。

インストールする場合:

```sh
sudo make install
no-open-local command [args...]
```

### macOSでの開発

このライブラリはglibc Linux専用です。macOSではDocker DesktopなどのLinuxコンテナ環境を使い、リポジトリをマウントしてコンテナ内でビルド・実行します。

```sh
docker build -t no-open-local-dev .
docker run --rm -it -v "$PWD:/work" -w /work no-open-local-dev \
  sh -c 'make clean all && ./no-open-local curl https://example.com/'
```

ローカル宛てを拒否する動作は、プロキシを経由せずに確認できます。以下は`127.0.0.1`への接続を強制する例で、接続エラーになるのが期待される結果です。

```sh
docker run --rm -it -v "$PWD:/work" -w /work no-open-local-dev \
  sh -c 'make clean all && ./no-open-local curl --noproxy "*" --connect-timeout 2 --resolve example.com:80:127.0.0.1 http://example.com/'
```

Makefileから実行する場合は、リポジトリのルートで`make docker-test`を実行します。このターゲットはDockerイメージをビルドし、同じ`make test`をコンテナ内で実行します。Dockerコマンドやイメージ名は`DOCKER`、`DOCKER_TEST_IMAGE`で変更できます。

wrapperとライブラリはコンテナ内で実行されます。名前解決の許可対象となるDNSサーバーは、macOS側ではなくコンテナ内の`/etc/resolv.conf`から読み取ります。

## 拒否する宛先

- IPv4: private、loopback、link-local（クラウドの link-local metadata endpoint を含む）、shared address space、IETF special-purpose、benchmark、multicast、reserved 範囲
- IPv6: unspecified、loopback、link-local、site-local、unique-local、multicast、IPv4-mapped / deprecated IPv4-compatible、documentation 範囲
- `getifaddrs(3)` で列挙できるホスト自身の IP アドレスと IPv4 directed broadcast
- Unix domain socket

ただし、起動時に `/etc/resolv.conf` の `nameserver` として列挙されたIPアドレスについては、DNSのUDP/TCPポート53への通信を許可します。この例外はDNS問い合わせ用の通信だけで、同じIPの他ポートや、DNS応答後の接続先には適用しません。設定ファイルはプロセス起動時に読み込みます。

## 制約

これは**サンドボックスではなく、SSRF対策の補助層**です。`LD_PRELOAD` は動的リンクされた glibc プログラムの対象シンボルを横取りしますが、静的リンク、setuid など secure-execution 中のプログラム、直接の `syscall(2)`、別の libc、独自ネットワーク実装、別プロセス／コンテナの通信は保護しません。接続後に別手段で通信するコードや、同一ホストの proxy 経由通信もこの判定だけでは防げません。

本番の強制境界には、network namespace、seccomp、ホスト／コンテナの egress firewall 等を併用してください。宛先 IP での判定なので DNS の名前自体は制限しませんが、通常の `connect` や宛先指定 send API に解決後の IP が渡れば、その IP を判定します。
