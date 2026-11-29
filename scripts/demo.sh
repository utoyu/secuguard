#!/usr/bin/env bash
# macOS 本机最小闭环演示：
# 启动服务端 -> 下发策略 -> 注册终端 -> 加密文档 -> 授权打开 -> 禁止解密 -> 查看审计。
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${GO_BIN_DIR:-$HOME/.local/go1.27.4/bin}:$PATH"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

PORT="${DEMO_PORT:-8090}"
BASE="http://127.0.0.1:${PORT}"
DATA=".demo/data"
DOCS=".demo/docs"
CONFIG=".demo/agent.json"

rm -rf .demo
mkdir -p "$DOCS" "$DATA" dist

echo "==> 编译服务端与 macOS 终端"
CGO_ENABLED=0 go build -trimpath -o dist/secuguard-server ./cmd/server
CGO_ENABLED=0 go build -trimpath -o dist/secuguard-agent ./cmd/agent

ADMIN_PASSWORD=admin123 ./dist/secuguard-server --port "$PORT" --data "$DATA" >.demo/server.log 2>&1 &
SERVER_PID=$!
cleanup() {
  if [[ "${KEEP_SERVER:-0}" == "1" ]]; then
    echo ""
    echo "服务端仍在运行：${BASE}（管理员 admin / admin123，PID ${SERVER_PID}）"
    echo "停止：kill ${SERVER_PID}"
  else
    kill "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

for _ in $(seq 1 80); do
  if curl -fs "${BASE}/healthz" >/dev/null 2>&1; then break; fi
  sleep 0.25
done

json() {
  python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"
}

echo "==> 管理员登录"
TOKEN=$(curl -sf -X POST "${BASE}/api/admin/login" \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"admin123"}' | json 'd["token"]')

echo "==> 下发策略：保护目录 ${DOCS}"
curl -sf -X PUT "${BASE}/api/admin/policy" \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d "{\"paths\":[\"${PWD}/${DOCS}\"],\"allowDecrypt\":true}" >/dev/null

echo "==> 创建接入令牌"
ENROLL_TOKEN=$(curl -sf -X POST "${BASE}/api/admin/enroll-tokens" \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"name":"macOS 演示批次"}' | json 'd["token"]["token"]')

cat > "${DOCS}/产品报价单.txt" <<'EOF'
SecuGuard 密控 · 产品报价单（演示）
--------------------------------
标准版         ¥ 128,000 / 100 终端 / 年
专业版         ¥ 198,000 / 100 终端 / 年
实施服务       ¥ 30,000 起

本文件将被自动加密为 .sgc 容器，打开需服务端授权。
EOF

cat > "${DOCS}/客户名单.csv" <<'EOF'
客户名称,联系人,金额
示例科技,张工,198000
演示集团,李经理,128000
EOF

echo "==> 注册 macOS 终端"
./dist/secuguard-agent enroll \
  --server "$BASE" --token "$ENROLL_TOKEN" --name "DEMO-MAC" --config "$CONFIG"

echo "==> 运行一个扫描周期"
./dist/secuguard-agent run --config "$CONFIG" --once

echo ""
echo "==> 保护目录现状"
ls -lh "$DOCS"

echo ""
echo "==> 发起一次授权打开（只读输出，不启动应用）"
set +e
./dist/secuguard-agent open --config "$CONFIG" --view "${DOCS}/产品报价单.txt.sgc"
OPEN_STATUS=$?
set -e
if [[ $OPEN_STATUS -ne 0 ]]; then
  echo "打开失败，退出码 ${OPEN_STATUS}" >&2
  exit 1
fi

echo ""
echo "==> 管理员关闭「允许授权解密」后再打开"
curl -sf -X PUT "${BASE}/api/admin/policy" \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"allowDecrypt":false}' >/dev/null

set +e
./dist/secuguard-agent open --config "$CONFIG" --view "${DOCS}/产品报价单.txt.sgc" >/dev/null 2>&1
DENY_STATUS=$?
set -e
if [[ $DENY_STATUS -eq 3 ]]; then
  echo "✓ 打开请求已被策略拒绝（退出码 3），审计已记录"
else
  echo "✗ 预期退出码 3，实际 ${DENY_STATUS}" >&2
  exit 1
fi

echo ""
echo "==> 审计日志（最近 12 条）"
curl -s "${BASE}/api/admin/audit?limit=20" -H "authorization: Bearer ${TOKEN}" | python3 -c '
import sys, json
data = json.load(sys.stdin)
print("共 %d 条审计" % data["total"])
for e in data["items"][:12]:
    print("  %s  %-18s %-8s %s" % (e["ts"][:19], e["action"], e["result"], e["path"]))
'

echo ""
echo "================================================================"
echo " 最小闭环演示完成"
echo " 管理台：${BASE}（admin / admin123）"
echo " 数据：${DATA}"
echo " 说明：macOS 端为「容器加密 + 授权打开」；Windows 端为 EFS 透明加密，"
echo "       需在 Windows 机器上验证（见 README 验证矩阵）。"
echo "================================================================"
