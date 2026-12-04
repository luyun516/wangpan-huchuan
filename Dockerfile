# 底座用本机已有的 139cas:1.47（内含 Python 3.12）：NAS 的 Docker Hub 镜像站
# docker.fnnas.com 拉取官方 python 镜像报 401，外站又解析不到，只能用本地镜像。
# 139cas 只是底座，本容器不跑 139cas 的任何代码。
FROM 139cas:1.47

LABEL org.opencontainers.image.title="七盘互搬" \
      org.opencontainers.image.description="夸克/移动139/联通/天翼189/百度/阿里/光鸭 七盘互搬，只搬运不挂载"

WORKDIR /opt/quark2wopan-multicloud

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai \
    TRIM_PKGVAR=/data \
    TRIM_SERVICE_PORT=8028

RUN mkdir -p /data

COPY app/ ./app/

VOLUME ["/data"]
EXPOSE 8028

HEALTHCHECK --interval=60s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('TRIM_SERVICE_PORT','8028')+'/health')" || exit 1

CMD ["python", "-m", "app.main"]
