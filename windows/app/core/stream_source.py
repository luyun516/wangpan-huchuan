"""通用流式数据源：把任意云盘里的文件变成「可随机读」的源（不落盘）。

核心目标：让源云盘里的一个文件，在目标云盘上传层看来跟本地文件一样
（有 size、能随机 read(offset, n)），但**全程不往硬盘写一个字节**。
数据只在内存与网络之间流动。

为什么是「两遍读」：某些目标云盘（如 139）的上传协议要求先提交整个文件
的 SHA256（秒传凭据 + 完整性校验），所以必须先流读一遍算哈希，再按分片
范围流读第二遍上传。源直链支持 HTTP Range，两遍都只拉取当前需要的字节，
内存占用恒定。

为什么是「多连接并发预取」：部分云盘对单条直链连接限速。单连接顺序读
几十 G 要很久。这里仿照 Alist 的做法——用 N 个连接并发拉不同 Range 块、
带宽叠加；哈希/上传仍严格按字节顺序消费，数据在内存里只保留一个滑动
窗口（约 N 个分片），内存恒定。

用法：
    src = UrlStreamSource(client, fid, size, name, concurrency=8)
    target_client.upload_file(name, size, parent_id, source=src, ...)

client 只需提供两个方法：
    download_url(fid) -> (url, headers)      # 取一条可 Range 的下载直链
    open_range(url, headers, offset, length) -> bytes   # 读满 length 字节或抛错
"""

import inspect
import time
import threading

import requests

# 多连接分块大小（对齐 Alist 默认 partSize 10MB，取 8MB 便于计算）
DEFAULT_BLOCK = 8 * 1024 * 1024
# 默认并发连接数：仿 Alist 的多连接下载，破解单连接限速
DEFAULT_CONCURRENCY = 12
# 直链失效/网络抖动的有限重试
MAX_RETRY = 3
# 长时间搬运（几十 G 往往要传数小时）时直链会过期：每隔这么久主动换新直链，
# 即使中途没有触发失败重试，也不会传到一半集体 403。
# 各家直链有效期不同（夸克约 10 分钟），这里保守取 5 分钟：
# 宁可多换几次直链，也不要拿着快过期的链接撞 CDN。
LINK_TTL = 5 * 60


class StreamReadError(Exception):
    """流式读取失败（已转成人话，带精确偏移）。

    fatal_read=True 让上传的分片重试逻辑直接上抛、不空转 3 次，
    又不需要上传端反向 import 本模块（避免循环依赖）。
    """

    def __init__(self, message):
        super().__init__(message)
        self.fatal_read = True


def http_range_get(session, url, headers, offset, length, timeout=120,
                   err_cls=None):
    """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。

    返回 bytes（保证读满 length 或抛错）。关键：stream=True 且最多只读
    length 字节 —— 若服务端忽略了 Range、返回整个文件，直接 r.content
    会撑爆内存。

    err_cls: 失败时抛出的异常类（缺省为通用 Exception；各云盘模块可传
    自家的 Error 类，让上层按云盘区分报错文案）。
    """
    err = err_cls or Exception
    h = dict(headers or {})
    h["Range"] = f"bytes={offset}-{offset + length - 1}"
    try:
        r = session.get(url, headers=h, timeout=timeout, stream=True)
    except requests.Timeout:
        raise err(f"读取文件超时（偏移 {offset}）")
    except requests.RequestException as e:
        raise err(f"读取文件失败（偏移 {offset}）：{e}")
    try:
        if r.status_code not in (200, 206):
            raise err(f"下载直链返回 HTTP {r.status_code}（偏移 {offset}）："
                      "直链可能已过期，请重试")
        if r.status_code == 200 and offset > 0:
            # 服务端忽略了 Range：不能当成分片数据用，否则内容错位
            raise err("下载直链不支持分段读取（Range），无法边下边传")
        try:
            total = int(r.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            total = 0
        if total and total > length + 1 and r.status_code == 200:
            raise err("下载直链忽略了 Range（返回整个文件），无法边下边传，"
                      "已中止以免占满内存")
        # 只读取请求的字节数，绝不把整个响应读进内存。
        # 停流超时：timeout 只管「拿到响应头」，读 body 时若对端限速到
        # 几字节几字节地给，iter_content 会一直吊着不报错。这里用 90s
        # 没有新字节就主动失败，让上层重试而不是干等几小时看着像卡死。
        buf = bytearray()
        last_t = time.monotonic()
        stall = 90
        for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
            now = time.monotonic()
            if now - last_t > stall:
                raise err(f"下载在偏移 {offset} 处停滞超过 {stall}s"
                          "（限速或连接中断），请重试")
            last_t = now
            if not chunk:
                continue
            need = length - len(buf)
            buf.extend(chunk[:need])
            if len(buf) >= length:
                break
        if len(buf) < length:
            raise err(f"下载在偏移 {offset} 处提前结束"
                      f"（仅收到 {len(buf)}/{length} 字节）：直链可能已过期，请重试")
        return bytes(buf)
    finally:
        r.close()


class UrlStreamSource:
    """可按 offset 随机读的云盘文件源（多连接并发预取版）。

    内部行为：
        - 后台线程池并发拉取「领先消费点 concurrency 个分片」的字节，
          缓存到内存池；消费端（哈希 / 上传）顺序取用。
        - 内存恒定 ≈ N 个分片（约 DEFAULT_CONCURRENCY * DEFAULT_BLOCK）。
        - 哈希必须顺序、但下载可并发：带宽被 N 个连接叠加利用。
        - 跳跃读（分片重试 / 断点续传回退）时，缓冲不命中，自动丢弃窗口
          并从新位置重新并发预取 / 同步兜底下载，字节始终精确。
    """

    def __init__(self, client, fid, size, name="", concurrency=DEFAULT_CONCURRENCY,
                 block=DEFAULT_BLOCK):
        self.client = client
        self.fid = fid
        self.size = int(size)
        self.name = name or fid
        self.concurrency = max(1, int(concurrency))
        self.block = max(1, int(block))
        self.nblocks = (self.size + self.block - 1) // self.block if self.size > 0 else 0

        self._url = None
        self._headers = None
        self._url_at = 0          # 直链取得时间，用于主动续期
        self._link_lock = threading.Lock()
        self._link_cond = threading.Condition(self._link_lock)
        self._link_refreshing = False   # 换链单飞标记：同一时刻只让一个线程换链
        # 部分云盘的 download_url 需要文件名/大小（如 123 网页 download_info
        # 要 fileName/size）：支持的客户端就传，不支持的保持只传 fid，
        # 老接口一律不受影响。
        try:
            self._download_url_kw = "name" in inspect.signature(
                client.download_url).parameters
        except (TypeError, ValueError):
            self._download_url_kw = False
        self.bytes_read = 0       # 累计从网络读取的字节，供进度/诊断展示
        self.range_requests = 0   # 实际发出的 Range 请求数（自检/测试可见）
        self.refresh_count = 0    # 直链刷新次数，自检时展示

        # ---- 多连接预取窗口 ----
        self._pool = {}                 # block_index -> bytes（有序滑动窗口）
        self._downloading = set()       # 已被预取线程认领、正在下载的块号
        self._pool_lock = threading.Condition()
        self._next = 0                  # 下一个待分配给线程池的块号（含进行中）
        self._consume_off = 0           # 当前消费字节偏移（窗口滑动基准）
        self._stop = False
        self._workers = []
        if self.concurrency > 1 and self.nblocks > 1:
            for _ in range(self.concurrency):
                t = threading.Thread(target=self._prefetch_loop, daemon=True)
                t.start()
                self._workers.append(t)

    # ---------------- 直链 ----------------

    def _get_link(self, force=False):
        """取当前直链；失效/超时则**锁外**刷新（避免持锁做网络 IO，

        也避免被 _fetch_range 持锁调用时重入同一把不可重入锁导致死锁）。
        """
        with self._link_lock:
            now = time.time()
            if not force and self._url and now - self._url_at <= LINK_TTL:
                return self._url, self._headers
            if force:
                # 已在别的线程换链 → 等它换完再取
                if self._link_refreshing:
                    while self._link_refreshing and not self._stop:
                        self._link_cond.wait(timeout=0.5)
                    if self._url:
                        return self._url, self._headers
                else:
                    self._link_refreshing = True
        try:
            # 锁外刷新：真正的网络请求放在锁外面
            if self._download_url_kw:
                url, headers = self.client.download_url(
                    self.fid, name=self.name, size=self.size)
            else:
                url, headers = self.client.download_url(self.fid)
        except Exception:
            with self._link_lock:
                self._link_refreshing = False
                self._link_cond.notify_all()
            raise
        with self._link_lock:
            self._url, self._headers = url, headers
            self._url_at = time.time()
            self.refresh_count += 1
            if force:
                self._link_refreshing = False
                self._link_cond.notify_all()
            return self._url, self._headers

    def _fetch_range(self, pos, need):
        """真正发一次 Range 请求（可内部多段），读满 need 字节或抛精确诊断。

        多连接预取线程与 read_at 同步兜底都走这里。直链刷新（网络 IO）
        与 open_range（网络 IO）都发生在锁外，保证多线程并发互不阻塞、
        且不会重入死锁。
        """
        out = bytearray()
        last_err = None
        while len(out) < need:
            remain = need - len(out)
            for attempt in range(MAX_RETRY):
                try:
                    url, headers = self._get_link(force=(attempt > 0))
                    chunk = self.client.open_range(
                        url, headers, pos + len(out), remain)
                    self.range_requests += 1
                    if not chunk:
                        raise StreamReadError("源云盘返回空数据块")
                    out.extend(chunk[:remain])
                    self.bytes_read += len(chunk[:remain])
                    break
                except StreamReadError:
                    raise
                except Exception as e:
                    last_err = e
                    if attempt < MAX_RETRY - 1:
                        time.sleep(0.5 * (attempt + 1))
                        continue
                    raise StreamReadError(
                        f"读取 {self.name} 从 {self._fmt(pos + len(out))} "
                        f"处失败：{e}")
            else:
                if last_err:
                    raise StreamReadError(
                        f"读取 {self.name} 从 {self._fmt(pos + len(out))} "
                        f"处失败：{last_err}")
        return bytes(out)

    # ---------------- 预取线程 ----------------

    def _alloc_block(self):
        """在锁内分配下一个应下载的块号；无活可干返回 None。"""
        with self._pool_lock:
            cb = self._consume_off // self.block
            hi = min(self.nblocks, cb + self.concurrency)
            if self._next < hi:
                idx = self._next
                self._next += 1
                return idx
            return None

    def _prefetch_loop(self):
        """后台并发预取：持续拉取领先消费点的分片，缓存到内存池。

        预取只是加速；任何失败都交给 read_at 的同步兜底下载处理，
        因此这里捕获异常后继续，不会让缺失块导致死锁。
        """
        while not self._stop:
            try:
                idx = self._alloc_block()
                if idx is None:
                    with self._pool_lock:
                        self._pool_lock.wait(timeout=0.2)
                    continue
                off = idx * self.block
                ln = min(self.block, self.size - off)
                with self._pool_lock:
                    self._downloading.add(idx)
                try:
                    data = self._fetch_range(off, ln)
                except Exception:
                    with self._pool_lock:
                        self._downloading.discard(idx)
                    raise
                with self._pool_lock:
                    self._pool[idx] = data
                    self._downloading.discard(idx)
                    self._pool_lock.notify_all()
            except StreamReadError:
                # 直链/登录失效：停止预取，交由 read_at 同步路径上抛终止
                break
            except Exception:
                # 其它瞬时错误：短暂退避后继续，read_at 兜底会真正报错
                time.sleep(0.5)

    # ---------------- 读取接口 ----------------

    def read_at(self, offset, length):
        """读取 [offset, offset+length) 的字节，**保证读满或抛错**。

        多连接预取 + 顺序消费：消费点推进后通知预取线程前移窗口；
        所需块若已在内存池直接取，缺失（跳跃读 / 窗口外）则由本方法
        同步兜底下载，保证字节精确、绝不返回错位旧数据。
        """
        if offset < 0 or length <= 0:
            return b""
        if offset >= self.size:
            return b""
        length = min(length, self.size - offset)
        end = offset + length

        # 推进消费点（滑动窗口基准），唤醒预取线程
        with self._pool_lock:
            if end > self._consume_off:
                self._consume_off = end
                self._pool_lock.notify_all()

        b0 = offset // self.block
        b1 = (end - 1) // self.block

        # 确保所需块全部就绪：预取可能还没下到，或跳跃读旧块已出窗口
        for idx in range(b0, b1 + 1):
            with self._pool_lock:
                if idx in self._pool:
                    continue
                if idx in self._downloading:
                    # 预取线程正在下这块：等它完成，避免两边都下载同一块
                    while idx not in self._pool and not self._stop:
                        self._pool_lock.wait(timeout=0.5)
                    if idx in self._pool:
                        continue
            # 缺失块：同步兜底下载（覆盖并发分片重试 / 断点回退/预取未覆盖）
            off = idx * self.block
            ln = min(self.block, self.size - off)
            data = self._fetch_range(off, ln)
            with self._pool_lock:
                self._pool[idx] = data
                self._pool_lock.notify_all()

        # 拼接所需区间
        out = bytearray()
        for idx in range(b0, b1 + 1):
            blk = self._pool[idx]
            a = max(0, offset - idx * self.block)
            b = min(len(blk), offset + length - idx * self.block)
            out += blk[a:b]

        # 释放落后窗口的块，内存恒定
        with self._pool_lock:
            keep_from = max(0, b0 - 2)
            for k in list(self._pool.keys()):
                if k < keep_from:
                    del self._pool[k]

        return bytes(out)

    def iter_blocks(self, block=DEFAULT_BLOCK):
        """顺序流式遍历整个文件（算 SHA256 用），不缓存整个文件。"""
        off = 0
        while off < self.size:
            n = min(block, self.size - off)
            yield self.read_at(off, n)
            off += n

    def close(self):
        """任务结束后必须调用：停掉全部预取线程、释放内存池。

        不调用的话每个任务泄漏 concurrency 个常驻线程和内存池
        （搬运几十个文件后就是几百个空转线程，把机器内存/CPU 拖死）。
        可重复调用，幂等。
        """
        self._stop = True
        with self._pool_lock:
            self._pool.clear()
            self._downloading.clear()
            self._pool_lock.notify_all()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    @staticmethod
    def _fmt(n):
        v = float(n)
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if v < 1024 or unit == "TB":
                return f"{v:.2f}{unit}"
            v /= 1024


# 旧名兼容：原先只支持夸克时叫 QuarkStreamSource。
QuarkStreamSource = UrlStreamSource
