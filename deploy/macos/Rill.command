#!/bin/zsh
# 只在当前 macOS 登录会话运行，不修改系统代理或现有订阅。
set -eu
umask 077
root="${0:A:h:h:h}"
identity="$HOME/.config/rill"
state="$HOME/.local/state/rill"
label=io.chuyuuuu.rill
if [[ "${1:-}" == stop ]]; then
    launchctl remove "$label"
    exit 0
fi
if [[ ! -x "$root/bin/rill" || ! -r "$identity/endpoint" || ! -r "$identity/client.key" ]]; then
    print -u2 "缺少 bin/rill、endpoint 或本机身份文件"
    exit 1
fi
if launchctl print "gui/$UID/$label" >/dev/null 2>&1; then
    if ! lsof -nP -a -c rill -iTCP:18780 -sTCP:LISTEN >/dev/null 2>&1; then
        print -u2 "监听未就绪，请检查 $state/client.log"
        exit 1
    fi
    print "Rill SOCKS5 已监听 127.0.0.1:18780"
    exit 0
fi
mkdir -p "$state"
endpoint="$(<"$identity/endpoint")"
lanes=4
if [[ -s "$identity/lanes" ]]; then
    lanes="$(<"$identity/lanes")"
fi
if [[ "$lanes" != [1-8] ]]; then
    print -u2 "lanes 需要为 1 至 8 的整数"
    exit 1
fi
args=(client -identity "$identity" -server "$endpoint" -listen 127.0.0.1:18780 -lanes "$lanes" -cover mimic -elastic)
if [[ -s "$identity/interface" ]]; then
    args+=(-interface "$(<"$identity/interface")")
fi
if [[ -s "$identity/alternate" ]]; then
    args+=(-alternate "$(<"$identity/alternate")")
fi
if [[ -s "$identity/reality" ]]; then
    args+=(-reality "$(<"$identity/reality")")
fi
if [[ -s "$identity/sni" ]]; then
    args+=(-sni "$(<"$identity/sni")")
fi
launchctl submit -l "$label" -o /dev/null -e "$state/client.log" -- "$root/bin/rill" "${args[@]}"
for attempt in {1..40}; do
    if lsof -nP -a -c rill -iTCP:18780 -sTCP:LISTEN >/dev/null 2>&1; then
        print "Rill SOCKS5 已监听 127.0.0.1:18780"
        exit 0
    fi
    sleep 0.1
done
print -u2 "启动失败，日志位于 $state/client.log"
exit 1
