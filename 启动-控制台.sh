#!/bin/bash
# 七盘互搬 NAS 控制台版：前台跑容器，日志直接打在黑窗口里，Ctrl+C 停服务。
# 用法：SSH 进 NAS，cd 到这个文件夹，./启动-控制台.sh
set -e
cd "$(dirname "$0")"

if docker compose version >/dev/null 2>&1; then
  COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE="docker-compose"
else
  echo "没找到 docker compose，NAS 上先装好 Docker 和 Compose。"
  exit 1
fi

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -z "$IP" ]; then
  IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
fi

echo "=========================================="
echo " 七盘互搬 启动中（控制台模式）"
echo " 浏览器打开: http://${IP:-NAS的IP}:8028"
echo " 停服务: 按 Ctrl+C"
echo "=========================================="

$COMPOSE up --build
