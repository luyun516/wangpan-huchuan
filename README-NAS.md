# 七盘互搬 —— NAS 容器版（exe 版）

来源：用户提供的 `多网盘互传.exe`（PyInstaller 打包版）里解出的 app 源码，
与之前 VM 上写的版本是同一套引擎（core/ 与 7 个云盘驱动逐字节相同），
只差 UI 层和传输接口。

## UI（保持 exe 原样，不改）
- 我的网盘 / 传输列表 / 历史记录 / 配置登录
- 登录是独立一栏「配置登录」

## 与 exe 原版相比只加的两处（不改 UI）
1. 并行数：后端已接多线机制，默认 3 路（可调 1–8，存 `wopan_parallel`），
   exe 原版是固定 2 路。UI 上没有加开关，默认就是 3。
2. `/health` 端点：供 Docker 健康检查用。

## 另外 exe 版自带、之前版本没有的
- 传输暂停/恢复：`/api/transfer/pause`、`/api/transfer/resume`，任务卡在分片边界等恢复。

## 部署
把整个文件夹放到 NAS：`/vol1/1000/容器（系统）/quark2wopan-multicloud/`，
`./部署.sh` 一键起（底座 139cas:1.47，离线构建）。控制台 http://NAS的IP:8028。
登录凭据与搬运记录在 `./data`（app.db），容器重建不丢。
