# 快速开始

[English](../en/getting-started.md) · **简体中文**

## 环境要求

- **Go 1.25+**（使用标准库 `crypto/mlkem`）。
- Linux 服务端建议启用 `fq` 队列调度并适当增大 UDP 套接字缓冲区，以获得最佳高 BDP 表现。

## 从源码编译

```sh
go build -trimpath -o bin/rill ./cmd/rill
go build -trimpath -o bin/rill-client ./cmd/rill-client
go build -trimpath -o bin/rill-gui ./cmd/rill-gui

# 交叉编译 Linux 服务端示例
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/rill-server-linux-amd64 ./cmd/rill
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bin/rill-server-linux-arm64 ./cmd/rill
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

在 UDP 443 启动标准 RFC 9000/9001/9221 QUIC v1 + TLS 1.3（`X25519MLKEM768`），并在 TCP 443 启动标准内核 TLS 1.3 TCP 轨道：

```sh
bin/rill server -dual -identity /etc/rill -listen 0.0.0.0:443 \
  -cover quic -quic-cc rill -sni www.apple.com \
  -reality-listen 0.0.0.0:443 -reality-fallback www.apple.com:443 \
  -initial 80 -mbps 1000
```

常用服务端参数：

- `-dual`：同时在 IPv6 `[::]` 监听同端口。
- `-cover quic|auto|webrtc|raw`：外层传输协议栈（默认 `quic`；兼容旧配置别名 `mimic`）。
- `-quic-cc rill|cubic`：标准 QUIC v1 拥塞控制模式（`rill` 启用自适应 CC + 条带 RLNC + 零拷贝 RFC 9001 1-RTT 高速路径；`cubic` 使用 `quic-go` 默认 Cubic）。
- `-stealth off|standard|high`：流量整形强度（默认 `standard`）。
- `-port-range`：可选多端口或端口段（例如 `443,8443` 或 `20000-20031`）。
- `-mbps`：聚合发包速率保护上限（Mbps，默认 `400`；拥塞控制默认纯自适应，无需配置 `-target-mbps`）。
- `-workers`：每端口 `SO_REUSEPORT` UDP 读协程数量。

## 客户端启动

### 方式一：`rill client`（SOCKS5 TCP + UDP）

```sh
bin/rill client -identity ~/.config/rill \
  -server SERVER_IPV4:443 -alternate "[SERVER_IPV6]:443" \
  -reality SERVER_IPV4:443 -tcp-rail auto \
  -cover quic -sni www.apple.com -lanes 4 -elastic \
  -listen 127.0.0.1:18780
```

### 方式二：`rill-client`（混合 SOCKS5 + HTTP/HTTPS、URI 与多节点 JSON）

将身份目录与节点参数导出为单条 `rill://` 链接或独立 JSON 配置：

```sh
bin/rill-client export-url -identity ~/.config/rill \
  -server SERVER_IPV4:443 -alternate "[SERVER_IPV6]:443" \
  -reality SERVER_IPV4:443 -cover quic -sni www.apple.com

bin/rill-client export-config -identity ~/.config/rill \
  -server SERVER_IPV4:443 -cover quic > ~/.config/rill/rill3-nodes.json
```

通过 URI 或多节点 JSON 启动：

```sh
bin/rill-client 'rill://...'
bin/rill-client -c ~/.config/rill/rill3-nodes.json
bin/rill-client -c ~/.config/rill/rill3-nodes.json -node hk
bin/rill-client -c ~/.config/rill/rill3-nodes.json -all
```

无参数启动时，`rill-client` 会自动查找 `./rill-client.json`、`~/.config/rill/rill3-nodes.json` 或 `~/.config/rill/client.json`。

### 方式三：`rill-gui`（原生桌面 GUI、TTY 菜单与后台守护）

```sh
# 启动原生 GPU 桌面客户端
bin/rill-gui

# 交互式终端编号菜单（Unix）
bin/rill-gui -tty

# 无头后台守护模式并自动连接
bin/rill-gui -daemon -connect
```

## Mihomo 接入示例

```yaml
proxies:
  - name: Rill3
    type: socks5
    server: 127.0.0.1
    port: 18780
    udp: true
```

## 部署脚本

- **Linux systemd**：将二进制放置于 `/usr/local/lib/rill/rill`，身份文件置于 `/etc/rill`（`0700`/`0600`），可选在 `/etc/rill/rate.conf` 中配置 `RILL_OPTS`，参考 [deploy/systemd/rill.service](../../deploy/systemd/rill.service)。
- **macOS 启动脚本**：将服务器地址写入 `~/.config/rill/endpoint`（可选 `alternate`、`reality`、`sni`、`lanes`、`interface`），双击 [deploy/macos/Rill.command](../../deploy/macos/Rill.command) 启动，执行 `deploy/macos/Rill.command stop` 停止。

## 测试验证

```sh
go vet ./...
go test -race -count=1 ./...
```
