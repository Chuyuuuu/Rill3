# 快速开始

[English](../en/getting-started.md) · **简体中文**

请从 [Rill/4 v1.0.0](https://github.com/Chuyuuuu/Rill3/releases/tag/v1.0.0) 下载客户端和服务端，或用 `main` 分支同一版本的源码构建两端。仓库地址与 Go 模块路径仍为 `github.com/Chuyuuuu/Rill3`。

旧版 `v1.1.1-alpha` 属于 `legacy` 分支的 Rill/3。跨协议版本不能只看版本号大小，迁移到 Rill/4 时须**同步升级客户端和服务端**。

下面示例使用 **Rill/4 纯 UDP、零主动数据冗余配置**。Rill/4 不使用 FEC。CLI 默认允许竞速，需要在**两端分别**设置 `-no-racing`，关闭首包、数据报和收尾重传的跨路径副本。按需重传、确认、填充和路径管理仍会消耗流量。

## 环境要求

- 从源码编译需要 **Go 1.25+**，见 [go.mod](../../go.mod)。
- Linux 服务端建议启用 `fq` 队列调度并适当增大 UDP 套接字缓冲区，以获得最佳高 BDP 表现。

## 从源码编译

已下载二进制文件可跳过编译。下文的 `bin/rill` 对应 `rill-server-<os>-<arch>`，`bin/rill-client` 对应 `rill-cli-<os>-<arch>`，请替换为本机的可执行文件路径。

```sh
go build -trimpath -o bin/rill ./cmd/rill
go build -trimpath -o bin/rill-client ./cmd/rill-client

# 交叉编译 Linux 服务端示例
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/rill-server-linux-amd64 ./cmd/rill
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/rill-server-linux-arm64 ./cmd/rill

# 可选桌面客户端，需要安装 Gio 的原生构建依赖
go build -trimpath -o bin/rill-gui ./cmd/rill-gui
```

### 编译 macOS 原生客户端应用

构建 Apple Silicon + Intel Universal 原生 Gio 应用（`Rill.app`）及 DMG 安装包：

```sh
./build/macos/build-app.sh
```

产物输出至 `bin/dist/Rill.app` 与 `bin/dist/Rill-macOS-universal.dmg`。

## 生成身份密钥

客户端与服务端各自生成身份密钥，**仅交换公开 `.crt` 文件**，切勿泄露 `.key` 私钥：

```sh
# 客户端
bin/rill keygen -role client -identity ~/.config/rill

# 服务端
bin/rill keygen -role server -identity /etc/rill
```

双方身份目录均需存放自身 `.key`/`.crt` 以及对端 `.crt`（客户端：`client.key`、`client.crt`、`server.crt`；服务端：`server.key`、`server.crt`、`client.crt`）。

## 服务端启动

通过 UDP 承载 QUIC v1 和 TLS 1.3。示例监听 IPv4，需要 IPv6 时加 `-dual` 在同一端口监听两个地址族。选择服务账号可绑定的端口，并在客户端填写相同端口。省略 `-reality-listen` 即可关闭可选的 TCP 监听。

```sh
bin/rill server -identity /etc/rill -listen 0.0.0.0:8443 \
  -cover quic -quic-cc rill -no-racing
```

常用服务端参数：

- `-dual`：同时在 IPv6 `[::]` 监听同端口。
- `-cover reality|masque|upgen|quic|auto|webrtc|raw`：外层传输协议栈（默认 `reality`；兼容旧配置别名 `mimic` 映射至 `quic`）。
- `-reality-dest`：裸 IP `-cover reality` 模式下的双栈 HTTP/3 + HTTPS + PQ 回落转发目标（默认 `www.cloudflare.com:443`；设为 `off` 时静默丢弃未认证连接）。
- `-quic-cc rill|cubic` 用于选择 QUIC v1 的拥塞控制模式。默认的 `rill` 模式使用 Rill/4 耦合拥塞控制，并支持协商启用 RFC 9001 1-RTT 快速路径。`cubic` 模式使用 `quic-go` 默认的 Cubic 控制器。
- `-stealth off|standard|high`：流量整形强度（默认 `standard`）。
- `-handshake-split auto|off|bwr`：Phase-1 BWR 握手多路径拆分开关（默认 `auto`）。
- `-port-range`：可选多端口或端口段（例如 `443,8443` 或 `20000-20031`）。
- `-initial` 和 `-mbps` 分别设置 UDP 起始发送速率和聚合上限，默认值为 `40` 和 `1000` Mbps。默认 `-target-mbps 0` 表示自适应调速。
- `-workers`：每端口 `SO_REUSEPORT` UDP 读协程数量。

认证版本一致也不能保证数据帧兼容，Rill/4 无法解码 Rill/3 的编码修复帧。

升级时，请从启动脚本中移除 `-fec-min` 和 `-no-fec`。命令行仍接受这两个参数，但会提示已弃用并忽略其值。客户端仍能导入带有 `fec_min`、`no_fec` 的旧 JSON 配置和带有 `fec`、`nofec` 的旧链接，重新导出时会省略这些设置。

## 客户端启动

### 方式一：`rill client`（SOCKS5 TCP + UDP）

将 `SERVER_IPV4` 换成服务端地址。双栈 UDP 需要在客户端增加 `-alternate "[SERVER_IPV6]:8443"`，并在服务端启用 `-dual`。隧道仅走 UDP 时，本地 SOCKS5 仍可代理 TCP 应用。

```sh
bin/rill client -identity ~/.config/rill \
  -server SERVER_IPV4:8443 -cover quic -quic-cc rill \
  -no-racing -tcp-rail off -no-update-check -listen 127.0.0.1:18780
```

### 方式二：`rill-client`（混合 SOCKS5 + HTTP/HTTPS、URI 与多节点 JSON）

导出的链接和 JSON **都包含客户端私钥**，请妥善保管。以下命令在身份目录下创建新文件，遇到已有文件会停止。

```sh
(
  umask 077
  set -Ce
  bin/rill-client export-url -identity ~/.config/rill \
    -server SERVER_IPV4:8443 -cover quic -no-racing -tcp-rail off > ~/.config/rill/client.uri
  bin/rill-client export-config -identity ~/.config/rill \
    -server SERVER_IPV4:8443 -cover quic -no-racing -tcp-rail off > ~/.config/rill/client.json
)
```

JSON 中对应的设置为 `"no_racing": true` 和 `"tcp_rail": "off"`，URI 中为 `noracing=1` 和 `tcp=off`。多入口、多网卡、MASQUE 与握手拆流分别对应 `entries`、`interfaces`（`ifaces`）、`handshake_split`（`split`）、`masque_path`（`mpath`）与 `tls_insecure`（`insecure`）。两端 CLI 默认启用 `-elastic=true`（空闲保持单通道，按需弹性扩容）。使用默认端口时只启动一个客户端。

```sh
bin/rill-client -c ~/.config/rill/client.json -no-update-check

# 已有多节点配置时可选用以下命令
bin/rill-client -c ~/.config/rill/rill3-nodes.json -list
bin/rill-client -c ~/.config/rill/rill3-nodes.json -node hk -no-update-check
bin/rill-client -c ~/.config/rill/rill3-nodes.json -all -no-update-check
```

无参数启动时，`rill-client` 依次查找 `./rill-client.json`、`~/.config/rill/rill3-nodes.json` 和 `~/.config/rill/client.json`。可用 `-c` 指定文件。也支持 `-url 'rill://…'`，但命令行参数可能出现在终端历史或进程列表中。`-no-update-check` 用于跳过启动时的 GitHub 版本检查。

### 方式三：`rill-gui`（原生桌面 GUI、TTY 菜单与后台守护）

```sh
# 启动原生 GPU 桌面客户端
bin/rill-gui

# 交互式终端编号菜单（Unix）
bin/rill-gui -tty

# 无头后台守护模式并自动连接
bin/rill-gui -daemon -connect
```

## 可选 TCP 传输

如需 TLS over TCP，可在服务端加 `-reality-listen 0.0.0.0:8443`，在客户端加 `-reality SERVER_IPV4:8443` 并将 `-tcp-rail` 设为 `auto` 或 `always`。只提供 `-reality` 且不指定 UDP 服务器时，客户端直接通过 TCP 建连。这些模式不属于上面的纯 UDP 配置，详见[传输选择](architecture.md)。

## 外层传输模式、多入口中继与多网卡聚合

- **裸 IP 默认双栈 REALITY（`-cover reality`）** — 无需自有域名与 CA 证书，未认证流量在 L4 透明转发至默认双栈 HTTP/3 + PQ 回落目标站（`-reality-dest`，默认 `www.cloudflare.com:443`）：

  ```sh
  bin/rill server -identity /etc/rill -listen 0.0.0.0:443 -reality-listen 0.0.0.0:443 \
    -cover reality -reality-dest www.cloudflare.com:443 -sni www.cloudflare.com
  bin/rill-client -identity ~/.config/rill -server SERVER_IP:443 -reality SERVER_IP:443 \
    -cover reality -sni www.cloudflare.com
  ```

- **真实域名 HTTP/3 MASQUE + HTTP/2 HTTPT（`-cover masque`）** — 拥有自有域名时优先推荐。配置 `-acme-domain`（可选 `-acme-email`、`-acme-cache`、`-acme-http :80`）或自动热重载的 `-tls-cert`/`-tls-key`，配合 `-web-fallback`（反代）或 `-web-root`（静态站）、可选 `-masque-path` 与滚动升级开关 `-allow-legacy-auth`：

  ```sh
  bin/rill server -identity /etc/rill -listen 0.0.0.0:443 -reality-listen 0.0.0.0:443 \
    -cover masque -acme-domain edge.example.com -web-fallback https://127.0.0.1:8080
  bin/rill-client -identity ~/.config/rill -server edge.example.com:443 -reality edge.example.com:443 \
    -cover masque -sni edge.example.com
  ```

  客户端支持 `-ca` 指定自定义根证书，或 `-tls-insecure` 跳过 X.509 CA 校验（仍强制校验服务端 Ed25519 钉扎签名）。

- **UPGen（`-cover upgen`）** — 适用于任意端口的可选按对端帧封装传输，未认证数据包零字节静默丢弃；两端同时传入 `-cover upgen` 即可启用。

- **无状态多入口中继（`rill relay`）与多网卡多归属（`-interfaces`）** — 在多个边缘节点部署无状态中继汇聚至后端 Core（`-core-ingress` / `-core-tcp-ingress` / `-relay-psk`），客户端通过 `-entries` 与 `-interfaces auto`（或逗号分隔的物理网卡名）实现跨入口与跨网卡并发：

  ```sh
  # 后端 Rill Core
  bin/rill server -identity /etc/rill -listen 0.0.0.0:443 -cover masque -acme-domain edge.example.com \
    -core-ingress 0.0.0.0:9443 -core-tcp-ingress 0.0.0.0:9444 -relay-psk "<shared-psk>"

  # 边缘无状态中继（不持有 TLS 与 Rill 主密钥）
  bin/rill relay -entry-id 1 -listen 0.0.0.0:443 -tcp-listen 0.0.0.0:443 \
    -core-udp core.internal:9443 -core-tcp core.internal:9444 -relay-psk "<shared-psk>"

  # 客户端多入口 + 多网卡并发
  bin/rill-client -identity ~/.config/rill -cover masque -handshake-split bwr \
    -entries "edge1.example.com:443@edge.example.com,edge2.example.com:443@edge.example.com" \
    -interfaces auto
  ```

## Mihomo 接入示例

```yaml
proxies:
  - name: Rill4
    type: socks5
    server: 127.0.0.1
    port: 18780
    udp: true
```

## 部署脚本

- **Linux systemd** — 将二进制放在 `/usr/local/lib/rill/rill`，身份文件放在 `/etc/rill`（目录权限 `0700`，文件权限 `0600`）。[服务单元](../../deploy/systemd/rill.service)默认监听 UDP 443。要匹配示例，可在 `/etc/rill/rate.conf` 中设置 `RILL_OPTS="-listen 0.0.0.0:8443 -no-racing"`。
- **macOS 启动脚本** — [Rill.command](../../deploy/macos/Rill.command) 读取 `~/.config/rill/endpoint`，以及可选的 `alternate`、`reality`、`sni`、`lanes`、`interface` 文件。需要禁用竞速时请直接使用上面的 CLI 命令。执行 `deploy/macos/Rill.command stop` 停止脚本启动的服务。

## 测试验证

两端启用 `-stats` 后可查看周期性会话统计。`unsent` 记录未成功提交给本机 UDP 套接字的报文，`retx` 包含乱序等原因导致的多余重传。两者都不能直接换算为网络丢包率。可在仓库根目录进行源码检查。

```sh
go vet ./...
go test -race -count=1 ./...
```
