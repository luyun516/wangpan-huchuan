"""Cookie 合并工具（供 Cookie 类云盘驱动共用）。

服务端会在响应里用 Set-Cookie 下发轮换后的 Cookie；自动刷新就是把
这些新值合并进已存 Cookie 字符串、再经 on_cookie 回调持久化。

合并规则：
  * 只按 Cookie 名覆盖，不丢原串里服务端没回传的字段；
  * 空值不覆盖（服务端偶尔会下发空值清字段，那不是新值）；
  * 保持原串顺序，新字段追加到末尾。
"""

__all__ = ["merge_cookie_string", "response_cookie_pairs"]


def merge_cookie_string(old, pairs):
    """把 (名, 值) 列表合并进已存 Cookie 字符串。

    返回 (new_cookie_string, changed_bool)。
    """
    items = []          # [(name, value)]，保持原顺序
    index = {}
    for part in (old or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if not k:
            continue
        if k in index:
            items[index[k]] = (k, v)
        else:
            index[k] = len(items)
            items.append((k, v))
    changed = False
    for name, value in pairs or []:
        name = (name or "").strip()
        value = (value or "").strip()
        if not name or not value:
            continue
        if name in index:
            if items[index[name]][1] != value:
                items[index[name]] = (name, value)
                changed = True
        else:
            index[name] = len(items)
            items.append((name, value))
            changed = True
    return "; ".join(f"{k}={v}" for k, v in items), changed


def response_cookie_pairs(resp):
    """从 requests 响应里取 Set-Cookie 的 [(名, 值)] 列表（空值已过滤）。"""
    out = []
    try:
        for c in resp.cookies:
            if c.name and c.value:
                out.append((c.name, c.value))
    except Exception:
        pass
    return out
