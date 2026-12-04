"""二维码 SVG 渲染（服务端生成，浏览器直接展示，无需任何 JS 库）。

使用 vendored 的 segno 1.6.6（BSD 许可证，纯 Python、无依赖，
见 vendor/segno/，LICENSE 同目录）。segno.make + save(kind='svg')
一次生成约 2-3KB 的紧凑 SVG 字符串，直接嵌进页面即可扫码。
"""

import io


def qr_svg(content, scale=4):
    """把二维码内容（URL/文本）渲染成 SVG 字符串。

    参数 content 为扫码用的原始内容（夸克/Aliyun/139 都是 URL 文本）。
    scale 控制模块像素大小；返回的 SVG 自带静区，可直接 innerHTML 展示。
    """
    import segno
    q = segno.make(content, error="M")
    buf = io.BytesIO()
    q.save(buf, kind="svg", scale=scale)
    return buf.getvalue().decode("utf-8")
