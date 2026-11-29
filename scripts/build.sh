#!/usr/bin/env bash
# 构建 SecuGuard 服务端与终端。
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${GO_BIN_DIR:-$HOME/.local/go1.27.4/bin}:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

mkdir -p dist
LDFLAGS="-s -w"

echo "==> 构建服务端（当前平台）"
CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o dist/secuguard-server ./cmd/server

echo "==> 构建 macOS 终端（当前平台）"
CGO_ENABLED=0 go build -trimpath -ldflags "$LDFLAGS" -o dist/secuguard-agent ./cmd/agent

echo "==> 交叉编译 Windows 终端（amd64）"
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o dist/secuguard-agent.exe ./cmd/agent

echo "==> 交叉编译 Windows 终端（arm64）"
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$LDFLAGS" -o dist/secuguard-agent-arm64.exe ./cmd/agent

ls -lh dist
