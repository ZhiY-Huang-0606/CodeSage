#!/usr/bin/env bash
# CodeSage 一键启动脚本 — 启动后端 + 前端，在终端直接显示访问地址
set -e

PROJ_DIR="$HOME/cxcy"

# 先停掉已有的
pkill -f "codesage serve" 2>/dev/null || true
pkill -f "vite" 2>/dev/null || true
sleep 1

# 启动后端
cd "$PROJ_DIR"
python -m codesage serve --host 0.0.0.0 --port 8001 &
BACKEND_PID=$!

# 等待后端就绪（检测 8001 端口）
echo -n "Starting CodeSage backend..."
for i in $(seq 1 30); do
    if ss -tlnp | grep -q ":8001 "; then
        echo " done"
        break
    fi
    sleep 1
    echo -n "."
done

echo ""

# 启动前端
cd "$PROJ_DIR/codesage/web"
npx vite --host 0.0.0.0 --port 3000 &
FRONTEND_PID=$!

# 等待前端就绪
echo -n "Starting Vite frontend..."
sleep 3
echo " done"
echo ""

# ── 打印访问地址 ──
# 探测外网 IP
NET_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[ -z "$NET_IP" ] && NET_IP=$(ip route get 8.8.8.8 2>/dev/null | awk '{print $7; exit}')

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  CodeSage is running!"
echo ""
echo "  Backend API:"
echo "    ➜  Local:   http://localhost:8001/"
echo "    ➜  Network: http://${NET_IP}:8001/"
echo ""
echo "  Frontend UI:"
echo "    ➜  Local:   http://localhost:3000/"
echo "    ➜  Network: http://${NET_IP}:3000/"
echo ""
echo "  本机访问（SSH 隧道）:"
echo "    ssh -L 3000:localhost:3000 -L 8001:localhost:8001 huangzhiyu@${NET_IP}"
echo "    → 浏览器打开 http://localhost:3000"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "  Backend  PID: $BACKEND_PID"
echo "  Frontend PID: $FRONTEND_PID"
echo ""
echo "  停止: pkill -f 'codesage serve' && pkill -f vite"
echo ""
