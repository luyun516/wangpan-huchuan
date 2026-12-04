#!/bin/bash
# 七盘互搬 NAS 常驻服务一键部署（139cas 同款）
# 用法：把整个文件夹放到 NAS 上 /vol1/1000/容器（系统）/cloud-sync/，
# 在文件夹里跑 ./部署.sh，装好后一直跑着，NAS 重启自动恢复。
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

mkdir -p data
$COMPOSE up -d --build

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -z "$IP" ]; then
  IP=$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
fi

echo "=========================================="
echo " 七盘互搬已启动（常驻服务，NAS 重启自动恢复）"
echo " 浏览器打开: http://${IP:-NAS的IP}:8028"
echo " 看状态: docker ps | grep cloud-sync"
echo " 看日志: docker logs -f cloud-sync"
echo " 停服务: docker compose down"
echo "=========================================="
