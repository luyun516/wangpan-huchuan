#!/bin/bash
# 在 Linux 上用 Wine + Windows Python + PyInstaller 打 Windows exe。
# 前置：已装 wine64；脚本会自动下载 Windows Python 3.12 embed 版。
# 用法：./build-windows-exe.sh
# 产物：dist-windows/多网盘互传.exe
set -e
cd "$(dirname "$0")"

WINE_PREFIX="$HOME/.wine-cloudsync"
export WINEPREFIX="$WINE_PREFIX"
export WINEARCH=win64
export WINEDLLOVERRIDES="mscoree,mshtml="

PY_DIR="$HOME/winpy312"
PY_EXE="$PY_DIR/python.exe"

if [ ! -x "$PY_EXE" ]; then
  echo "== 下载 Windows Python 3.12 embed 版 =="
  mkdir -p "$PY_DIR"
  cd "$PY_DIR"
  curl -L -o python.zip "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip"
  python3 -c "import zipfile; zipfile.ZipFile('python.zip').extractall('.')"
  # embed 版默认不带 pip：装 pip
  curl -L -o get-pip.py "https://bootstrap.pypa.io/get-pip.py"
  # 解开 python312._pth，让它能 import site-packages
  sed -i 's/^#import site/import site/' python312._pth
  echo "== Wine 里跑 get-pip =="
  wine "$PY_EXE" get-pip.py
  cd - >/dev/null
fi

echo "== 装 PyInstaller =="
wine "$PY_EXE" -m pip install --quiet pyinstaller

echo "== 打包 exe =="
wine "$PY_EXE" -m PyInstaller --noconfirm --clean cloud-sync.spec

echo "== 完成 =="
ls -la dist/ 2>/dev/null | grep -i "exe" || ls -la dist/
