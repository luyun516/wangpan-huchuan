"""跨进程断点续传的公共契约。

问题：搬运是「源盘流式读 → 目标盘分片写」，全程不落硬盘，所以进程一重启，
内存里的分片会话、已传分片、算好的哈希全丢了。旧版只能把任务重新排队，
从第 1 个字节重传（一个 208MB 的任务都会归零，几十 G 的更是灾难）。

做法：每个云盘驱动在上传过程中把「续传所需的全部信息」交给
``checkpoint(state, sent)``，主服务把它挂在任务上并限流落盘到
data/transfer_jobs.json。重启后任务带着这份 state 再次调用
``upload_file(..., resume=state)``，驱动据此跳过已传分片、直接接着传。

状态字典（state）约定：
    v      协议版本（本文件 VERSION）
    kind   驱动类型，如 "quark-oss" / "139" / "123" / "115-oss" / "baidu"
           / "gy-oss" / "wopan"；跨驱动不可复用
    size   源文件字节数（与当前任务不符即作废，防止搬错文件）
    name   文件名（同上）
    sent   已完成字节数，用于恢复进度条起点
    at     写入时间戳（诊断用）
    其余字段     各驱动自定义：分片会话 id、已完成分片、哈希缓存等

驱动侧只用两个函数：
    load(resume, kind, size, name)   校验并取出可用的旧状态（不可用返回 {}）
    ck(checkpoint, state, sent)      把最新状态回传给主服务（永不抛错）
会话失效（upload_id 过期 / 404 / 403）时驱动抛 ResumeExpired，主服务
清空 resume 后整体重传一次，用户只会看到「续传会话已失效，改为从头搬运」。
"""

import time

VERSION = 1


class ResumeExpired(Exception):
    """上次的分片会话已失效，本次无法继续续传（主服务会改为从头搬运）。"""


def build(kind, size, name, sent=0, **fields):
    """构造一个合法的续传状态。"""
    st = {"v": VERSION, "kind": kind, "size": int(size or 0),
          "name": name or "", "sent": int(sent or 0),
          "at": int(time.time())}
    st.update(fields)
    return st


def load(resume, kind, size, name):
    """取出可用的旧状态；版本/类型/大小/文件名任一不符即视为不可用。"""
    if not isinstance(resume, dict) or not resume:
        return {}
    if int(resume.get("v") or 0) != VERSION:
        return {}
    if resume.get("kind") != kind:
        return {}
    try:
        if int(resume.get("size") or -1) != int(size):
            return {}
    except (TypeError, ValueError):
        return {}
    if (resume.get("name") or "") != (name or ""):
        return {}
    st = dict(resume)
    # 分片列表是可变对象：深拷一层，避免驱动改动直接污染已落盘的快照
    for k, v in list(st.items()):
        if isinstance(v, list):
            st[k] = list(v)
        elif isinstance(v, dict):
            st[k] = dict(v)
    return st


def ck(checkpoint, state, sent=None):
    """把最新状态回传给主服务；任何异常都吞掉，绝不能因为存盘拖垮传输。"""
    if checkpoint is None:
        return
    try:
        if sent is not None:
            state["sent"] = int(sent)
        state["at"] = int(time.time())
        checkpoint(state, state.get("sent") or 0)
    except Exception:
        pass
