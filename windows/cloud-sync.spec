# -*- mode: python ; coding: utf-8 -*-
"""多网盘互传 Windows exe 打包配置（PyInstaller）。

用法（Windows 上）：
  pip install pyinstaller
  pyinstaller cloud-sync.spec
产物：dist/多网盘互传.exe（单文件，双击运行，浏览器开 http://127.0.0.1:8028）
数据（凭据/任务）存在 exe 旁边的 data 文件夹。
"""
import os

SPEC_DIR = os.path.dirname(os.path.abspath(SPEC))
APP_DIR = os.path.join(SPEC_DIR, "app")
# 应用把依赖 vendored 在 app/vendor/（main.py 运行时才把它插进 sys.path），
# PyInstaller 分析 hidden imports 时不会套用那次 sys.path 改动，
# 所以必须把 vendor 也放进 pathex，否则 flask/jinja2/werkzeug 等打不进去，
# exe 启动即报 ModuleNotFoundError（2026-12-07 首跑实证）。
VENDOR_DIR = os.path.join(APP_DIR, "vendor")

a = Analysis(
    [os.path.join(SPEC_DIR, "run_exe.py")],
    pathex=[SPEC_DIR, VENDOR_DIR],
    binaries=[],
    datas=[
        (os.path.join(APP_DIR, "templates"), "app/templates"),
        (os.path.join(APP_DIR, "static"), "app/static"),
    ],
    hiddenimports=[
        "flask",
        "jinja2",
        "jinja2.ext",
        "markupsafe",
        "werkzeug",
        "waitress",
        "requests",
        "urllib3",
        "charset_normalizer",
        "idna",
        "certifi",
        "segno",
        "blinker",
        "click",
        "itsdangerous",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="多网盘互传",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
