# -*- coding: utf-8 -*-
"""多网盘互传 Windows exe 启动器（PyInstaller 入口）。

双击 exe 后：
  1. 在后台线程启动本地服务（waitress，http://127.0.0.1:8028）；
  2. 用 pywebview（Windows 上走 Edge WebView2）打开一个独立窗口，
     不再走浏览器标签页。
pywebview / WebView2 不可用时，退回默认浏览器打开（webbrowser.open），
不要直接崩。关窗口后进程随之退出，服务一并结束。
数据（app.db 凭据、传输任务）存在 exe 旁边的 data 文件夹，升级 exe 不丢。

CI 冒烟用：设环境变量 CLOUD_SYNC_NO_WINDOW=1 时只起服务、不开窗口
（runner 无界面，窗口本身在 runner 上测不了）。
"""
import os
import sys
import threading
import time
import urllib.request

if getattr(sys, "frozen", False):
    # PyInstaller 单文件模式：__file__ 指向临时解包目录，数据不能放那里
    # （进程退出就清掉）。数据目录改放 exe 旁边。
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    os.environ.setdefault("TRIM_PKGVAR", os.path.join(exe_dir, "data"))
    # 模板/静态文件由 PyInstaller 打进 _MEIPASS，Flask 按包路径找，
    # 由 spec 里的 datas 保证位置正确。

from app.main import main, PORT

URL = "http://127.0.0.1:%d/" % PORT
WINDOW_TITLE = "多网盘互传"
WINDOW_WIDTH = 1100
WINDOW_HEIGHT = 750


def _fatal(msg):
    """启动失败时弹系统提示框（无控制台模式下用户否则看不到任何东西）。"""
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, msg, WINDOW_TITLE, 0x10)
    except Exception:
        pass


def _server_up(timeout=30):
    """等本地服务就绪：返回 200 且首页含应用标记才算我们的服务。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(URL, timeout=3) as r:
                body = r.read().decode("utf-8", "ignore")
                if r.status == 200 and "多网盘互传" in body:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def _serve():
    try:
        main()
    except OSError:
        # 端口已被占（大概率是另一个实例在跑），本线程悄悄退出；
        # 主线程照样开窗口连已有的服务。
        pass


def _open_window():
    import webview

    webview.create_window(
        WINDOW_TITLE, URL, width=WINDOW_WIDTH, height=WINDOW_HEIGHT,
        text_select=True,
    )
    webview.start()


def _open_browser():
    import webbrowser

    webbrowser.open(URL)


if __name__ == "__main__":
    if os.environ.get("CLOUD_SYNC_NO_WINDOW"):
        # CI 冒烟：只起服务，不开窗口（runner 无界面）。
        main()
    else:
        threading.Thread(target=_serve, daemon=True).start()
        if not _server_up(timeout=30):
            _fatal("服务启动失败，请看 data\\launcher.log，把日志发给我。")
            sys.exit(1)
        try:
            _open_window()
        except Exception:
            # pywebview / WebView2 不可用：退回浏览器，不要直接崩。
            try:
                _open_browser()
            except Exception:
                pass
            # 浏览器方式下服务仍在后台跑，等用户从网页点「退出程序」；
            # 主线程阻塞等待，服务线程随进程走。
            threading.Event().wait()
        # 窗口关闭即返回，主线程结束，后台 daemon 服务线程随进程退出。
