# -*- mode: python ; coding: utf-8 -*-
"""多网盘互传 Windows exe 打包配置（PyInstaller）。

用法（Windows 上）：
  pip install pyinstaller pywebview
  pyinstaller cloud-sync.spec
产物：dist/多网盘互传.exe（单文件，双击运行，pywebview 独立窗口，
Edge WebView2；WebView2 不可用时退回浏览器。窗口关了进程就退出。）
数据（凭据/任务）存在 exe 旁边的 data 文件夹。
"""
import os

from PyInstaller.utils.hooks import collect_all

SPEC_DIR = os.path.dirname(os.path.abspath(SPEC))
APP_DIR = os.path.join(SPEC_DIR, "app")
# 应用把依赖 vendored 在 app/vendor/（main.py 运行时才把它插进 sys.path），
# PyInstaller 分析 hidden imports 时不会套用那次 sys.path 改动，
# 所以必须把 vendor 也放进 pathex，否则 flask/jinja2/werkzeug 等打不进去，
# exe 启动即报 ModuleNotFoundError（2026-12-07 首跑实证）。
VENDOR_DIR = os.path.join(APP_DIR, "vendor")

# pywebview：Windows 上走 Edge WebView2，底层是 pythonnet（clr）+
# webview/lib/ 里的 WebView2 互操作 DLL（Microsoft.Web.WebView2.*.dll、
# 各架构的 WebView2Loader.dll）。只靠 hiddenimports 带不进这些 DLL，
# 必须用 collect_all 把整个 webview 包的 datas/binaries/hiddenimports
# 都收进来，否则窗口打不开（实测教训：缺 DLL 时 import 不报错，
# 要到 create_window 才崩）。
_wv_datas, _wv_binaries, _wv_hiddenimports = collect_all("webview")

a = Analysis(
    [os.path.join(SPEC_DIR, "run_exe.py")],
    pathex=[SPEC_DIR, VENDOR_DIR],
    binaries=_wv_binaries,
    datas=[
        (os.path.join(APP_DIR, "templates"), "app/templates"),
        (os.path.join(APP_DIR, "static"), "app/static"),
    ] + _wv_datas,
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
        # pywebview（Edge WebView2 后端，走 pythonnet/clr）
        "webview",
        "webview.platforms.edgechromium",
        "webview.platforms.winforms",
        "clr",
        "Python.Runtime",
    ] + _wv_hiddenimports,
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
    # 独立窗口模式：不要黑控制台窗口；启动失败由 run_exe.py 弹提示框。
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
