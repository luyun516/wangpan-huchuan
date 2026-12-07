# -*- coding: utf-8 -*-
"""多网盘互传 Windows exe 启动器（PyInstaller 入口）。

打包成单文件 exe 后双击运行，浏览器打开 http://127.0.0.1:8028。
数据（app.db 凭据、传输任务）存在 exe 旁边的 data 文件夹，升级 exe 不丢。
"""
import os
import sys

if getattr(sys, "frozen", False):
    # PyInstaller 单文件模式：__file__ 指向临时解包目录，数据不能放那里
    # （进程退出就清掉）。数据目录改放 exe 旁边。
    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    os.environ.setdefault("TRIM_PKGVAR", os.path.join(exe_dir, "data"))
    # 模板/静态文件由 PyInstaller 打进 _MEIPASS，Flask 按包路径找，
    # 由 spec 里的 datas 保证位置正确。

from app.main import main

if __name__ == "__main__":
    main()
