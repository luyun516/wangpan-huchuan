"""数据层：订阅、文件指纹去重表、任务日志。

核心表 seen_files 记录每个订阅下已经转存过的文件指纹，
这是「只转存最新、绝不重复转存」的唯一依据。
"""

import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- 多账号：每个账号独立保存鉴权与根目录
CREATE TABLE IF NOT EXISTS accounts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,             -- 用户自定义别名，同时用作 WebDAV 路径段
    slug         TEXT NOT NULL UNIQUE,      -- URL 安全的路径标识
    authorization TEXT DEFAULT '',
    folder_id    TEXT DEFAULT '/',
    remark       TEXT DEFAULT '',
    enabled      INTEGER DEFAULT 1,
    last_check_at INTEGER DEFAULT 0,
    last_status  TEXT DEFAULT '',
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id     INTEGER DEFAULT 0,      -- 归属账号
    name           TEXT NOT NULL,
    share_url      TEXT NOT NULL,
    link_id        TEXT NOT NULL,
    password       TEXT DEFAULT '',
    target_dir     TEXT DEFAULT '',       -- 转存到个人云盘的目标目录（空=根）
    interval_min   INTEGER DEFAULT 60,    -- 轮询间隔（分钟）
    enabled        INTEGER DEFAULT 1,
    auto_refresh   INTEGER DEFAULT 1,     -- 转存后刷新媒体库
    baseline_done  INTEGER DEFAULT 0,     -- 是否已完成首次基线
    last_run_at    INTEGER DEFAULT 0,
    last_status    TEXT DEFAULT '',
    last_message   TEXT DEFAULT '',
    created_at     INTEGER NOT NULL
);

-- 已转存文件指纹：唯一索引保证同一订阅下同一文件永不重复转存
CREATE TABLE IF NOT EXISTS seen_files (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    sub_id     INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    rel_path   TEXT,
    size       INTEGER DEFAULT 0,
    mtime      INTEGER DEFAULT 0,
    saved_at   INTEGER NOT NULL,
    UNIQUE(sub_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_seen_sub ON seen_files(sub_id);

-- 定时上传任务：定时把 NAS 某目录同步到云盘指定目录
CREATE TABLE IF NOT EXISTS upload_schedules (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    account_id    INTEGER DEFAULT 0,
    local_dir     TEXT NOT NULL,            -- NAS 源目录（绝对路径）
    remote_folder TEXT DEFAULT '',          -- 云盘目标目录 ID（空=根）
    remote_name   TEXT DEFAULT '根目录',     -- 目标目录显示名
    mode          TEXT DEFAULT 'daily',     -- daily(每天) / interval(每隔N分钟)
    at_time       TEXT DEFAULT '03:00',     -- daily 模式：HH:MM
    interval_min  INTEGER DEFAULT 60,       -- interval 模式
    recursive     INTEGER DEFAULT 1,        -- 是否含子目录
    skip_existing INTEGER DEFAULT 1,        -- 跳过云盘已存在同名同大小的文件
    delete_missing INTEGER DEFAULT 0,       -- 源端删除后同步删除云端（谨慎）
    delete_after  INTEGER DEFAULT 0,        -- 上传成功后删除本地文件（监测模式用）
    enabled       INTEGER DEFAULT 1,
    last_run_at   INTEGER DEFAULT 0,
    last_status   TEXT DEFAULT '',
    last_message  TEXT DEFAULT '',
    last_count    INTEGER DEFAULT 0,
    created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    level      TEXT DEFAULT 'info',
    sub_id     INTEGER DEFAULT 0,
    message    TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts DESC);

-- 待清理的本地文件：上传已成功、但删除时云端核对没通过（云盘自动改名、
-- 列表延迟、短暂网络失败）。旧版本回调只跑一次，失败后文件就永久留在
-- NAS 上占空间；这里持久化下来，下一轮监测自动补删。
CREATE TABLE IF NOT EXISTS pending_deletes (
    path       TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    size       INTEGER NOT NULL,
    sched_id   INTEGER NOT NULL,
    reason     TEXT DEFAULT '',
    created_at INTEGER NOT NULL
);

-- 夸克 → 移动云盘 已搬运文件：按 (fid, 目标目录) 唯一，保证同一文件
-- 只搬一次、只在成功后删一次源。删源失败要能重试，故单独记 deleted 状态。
CREATE TABLE IF NOT EXISTS quark_moved (
    fid         TEXT NOT NULL,
    target      TEXT NOT NULL,
    name        TEXT NOT NULL,
    size        INTEGER DEFAULT 0,
    state       TEXT DEFAULT 'done',   -- done=已上传 / deleted=源已删
    moved_at    INTEGER NOT NULL,
    error       TEXT DEFAULT '',
    PRIMARY KEY (fid, target)
);

-- 夸克 → 联通云盘 搬运记录（独立于 quark_moved，目标域不同）
CREATE TABLE IF NOT EXISTS wopan_moved (
    fid         TEXT NOT NULL,
    target      TEXT NOT NULL,
    name        TEXT NOT NULL,
    size        INTEGER DEFAULT 0,
    state       TEXT DEFAULT 'done',   -- done=已上传 / failed=失败
    moved_at    INTEGER NOT NULL,
    error       TEXT DEFAULT '',
    PRIMARY KEY (fid, target)
);

-- 通用多网盘搬运记录：按 (源云, 源文件 id, 目标云, 目标目录) 唯一，
-- 保证同一文件在同一条路线上只搬一次、只在成功后删一次源。
-- 旧的 quark_moved / wopan_moved 表保留作兼容读取，不再写入。
CREATE TABLE IF NOT EXISTS cloud_moved (
    src_cloud   TEXT NOT NULL,
    fid         TEXT NOT NULL,
    tgt_cloud   TEXT NOT NULL,
    target      TEXT NOT NULL,
    name        TEXT NOT NULL,
    size        INTEGER DEFAULT 0,
    state       TEXT DEFAULT 'done',   -- done=已上传 / deleted=源已删 / failed=失败
    moved_at    INTEGER NOT NULL,
    error       TEXT DEFAULT '',
    PRIMARY KEY (src_cloud, fid, tgt_cloud, target)
);

-- 断点续传会话：一次分片上传中途失败后，下次重试接着传。
-- 只存上传会话标识与已传分片，不存任何凭据/token。
-- session_key = 目标云|目标目录|文件名|文件大小（同一文件同一目标唯一）。
CREATE TABLE IF NOT EXISTS resume_sessions (
    session_key TEXT PRIMARY KEY,
    tgt_cloud   TEXT NOT NULL,
    parent_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    size        INTEGER NOT NULL,
    data        TEXT NOT NULL,      -- JSON：各盘自己的会话数据
                                    -- {upload_id, file_id, part_size,
                                    --  done_parts:[n...], etags:{n:etag},
                                    --  extra:{...}}，结构由各盘客户端自定
    updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resume_updated ON resume_sessions(updated_at);

-- 夸克分享链接 → 夸克网盘 自动转存任务（一条分享链接 = 一个独立任务）
CREATE TABLE IF NOT EXISTS quark_share_tasks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT DEFAULT '',
    link          TEXT NOT NULL,
    pwd           TEXT DEFAULT '',
    target        TEXT DEFAULT '0',            -- 夸克网盘目标目录 fid（0=根）
    target_name   TEXT DEFAULT '夸克根目录',
    mode          TEXT DEFAULT 'missing',      -- missing / latest / all
    interval_min  INTEGER DEFAULT 30,
    enabled       INTEGER DEFAULT 1,
    done_json     TEXT DEFAULT '',             -- 该任务已转存的 pwd_id|文件名 列表
    content_signature TEXT DEFAULT '',         -- 上次监测到的分享内容指纹（变化才触发转存）
    last_run_at   INTEGER DEFAULT 0,
    last_status   TEXT DEFAULT '',
    last_message  TEXT DEFAULT '',
    last_saved    INTEGER DEFAULT 0,
    created_at    INTEGER NOT NULL
);
"""

# 旧库升级时需要补的列
MIGRATIONS = [
    ("subscriptions", "account_id", "ALTER TABLE subscriptions ADD COLUMN account_id INTEGER DEFAULT 0"),
    ("upload_schedules", "delete_after",
     "ALTER TABLE upload_schedules ADD COLUMN delete_after INTEGER DEFAULT 0"),
    ("quark_share_tasks", "content_signature",
     "ALTER TABLE quark_share_tasks ADD COLUMN content_signature TEXT DEFAULT ''"),
]


class Store:
    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._init()

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    def _init(self):
        with self._lock:
            conn = self._conn()
            conn.executescript(SCHEMA)
            self._migrate(conn)
            conn.commit()

    def _migrate(self, conn):
        """兼容旧版本数据库：补齐缺失列，并把旧的全局鉴权迁移成默认账号。"""
        for table, column, ddl in MIGRATIONS:
            cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            if column not in cols:
                conn.execute(ddl)

        # 旧版本的 settings 里存着单一 authorization，迁移为默认账号
        row = conn.execute(
            "SELECT value FROM settings WHERE key='authorization'"
        ).fetchone()
        has_account = conn.execute("SELECT COUNT(*) c FROM accounts").fetchone()["c"]
        if row and row["value"] and not has_account:
            folder = conn.execute(
                "SELECT value FROM settings WHERE key='folder_id'"
            ).fetchone()
            conn.execute(
                "INSERT INTO accounts(name,slug,authorization,folder_id,created_at,last_status) "
                "VALUES(?,?,?,?,?,?)",
                (
                    "默认账号",
                    "default",
                    row["value"],
                    (folder["value"] if folder and folder["value"] else "/"),
                    int(time.time()),
                    "",
                ),
            )
            # 旧订阅归到该账号
            acc = conn.execute("SELECT id FROM accounts ORDER BY id LIMIT 1").fetchone()
            if acc:
                conn.execute(
                    "UPDATE subscriptions SET account_id=? WHERE account_id IS NULL OR account_id=0",
                    (acc["id"],),
                )

        # 旧版「单条夸克分享转存」配置存在 settings 里，迁移成第一条任务。
        # 仅当任务表为空且旧链接存在时迁移，避免覆盖用户已经建好的多任务。
        old_link = conn.execute(
            "SELECT value FROM settings WHERE key='qshare_link'"
        ).fetchone()
        task_count = conn.execute(
            "SELECT COUNT(*) c FROM quark_share_tasks"
        ).fetchone()["c"]
        if old_link and old_link["value"] and not task_count:
            def _s(key, default=""):
                r = conn.execute(
                    "SELECT value FROM settings WHERE key=?", (key,)
                ).fetchone()
                return r["value"] if r and r["value"] else default
            conn.execute(
                "INSERT INTO quark_share_tasks"
                "(name,link,pwd,target,target_name,mode,interval_min,enabled,done_json,"
                "content_signature,last_run_at,last_status,last_message,last_saved,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "迁移的分享任务", old_link["value"], _s("qshare_pwd"),
                    _s("qshare_target", "0"), _s("qshare_target_name", "夸克根目录"),
                    _s("qshare_mode", "missing"),
                    int(_s("qshare_interval_min", "30") or 30),
                    int(_s("qshare_enabled", "0") == "1"),
                    _s("qshare_done_episodes"),
                    "",  # content_signature：迁移后首次监测会建立基线
                    int(_s("qshare_last_run_at", "0") or 0),
                    _s("qshare_last_status"), _s("qshare_last_message"),
                    int(_s("qshare_last_saved", "0") or 0), int(time.time()),
                ),
            )

        # 一次性修复（v2.6.19）：旧引擎有两个问题——
        #  1) 转存失败也把文件记进「已转存记录」，导致下次误判「已存在、无需转存」；
        #  2) 目标目录是移动云盘 ID，但夸克根本不认，应改成夸克网盘目录(fid)。
        # 这里对已存在的任务清空不可信记录、把目标重置为夸克根目录。
        # 用 settings 标记位保证只跑一次，不碰用户之后新建的任务。
        fix_flag = conn.execute(
            "SELECT value FROM settings WHERE key='qshare_target_fix_v2'"
        ).fetchone()
        if not fix_flag or not fix_flag["value"]:
            conn.execute(
                "UPDATE quark_share_tasks SET done_json='', target='0', "
                "target_name='夸克根目录'")
            conn.execute(
                "INSERT INTO settings(key,value) VALUES('qshare_target_fix_v2','1') "
                "ON CONFLICT(key) DO UPDATE SET value='1'")

        # 一次性迁移（v2.6.20）：改为「监测更新才转存」后，把旧任务的监测频率
        # 统一提到 1 分钟，并清空内容指纹让它们重新建立基线（首次监测即转存一次）。
        # 用独立标记位，只执行一次，不碰用户之后新建或手改的任务。
        mon_flag = conn.execute(
            "SELECT value FROM settings WHERE key='qshare_monitor_v1'"
        ).fetchone()
        if not mon_flag or not mon_flag["value"]:
            conn.execute(
                "UPDATE quark_share_tasks SET interval_min=1, content_signature=''")
            conn.execute(
                "INSERT INTO settings(key,value) VALUES('qshare_monitor_v1','1') "
                "ON CONFLICT(key) DO UPDATE SET value='1'")
        conn.commit()

    # ---------- accounts ----------

    @staticmethod
    def slugify(name: str) -> str:
        """生成 URL 安全 slug。

        中文名转成拼音风险大，这里统一退化为 ascii 序号，
        由调用方在冲突时追加序号，保证路径永远只含 [a-z0-9-_]。
        """
        import re

        s = (name or "").strip().lower()
        s = re.sub(r"[^a-z0-9_-]+", "-", s).strip("-")
        if not s or not re.search(r"[a-z0-9]", s):
            return "account"
        return s

    def add_account(self, name: str, authorization: str = "", folder_id: str = "/", remark: str = ""):
        slug = self.slugify(name)
        with self._lock:
            conn = self._conn()
            # slug 冲突时加序号
            base, n = slug, 2
            while conn.execute("SELECT 1 FROM accounts WHERE slug=?", (slug,)).fetchone():
                slug = f"{base}-{n}"
                n += 1
            cur = conn.execute(
                "INSERT INTO accounts(name,slug,authorization,folder_id,remark,created_at) "
                "VALUES(?,?,?,?,?,?)",
                (name.strip() or slug, slug, authorization, folder_id or "/", remark, int(time.time())),
            )
            conn.commit()
            return cur.lastrowid

    def list_accounts(self):
        rows = self._conn().execute("SELECT * FROM accounts ORDER BY id").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d.pop("authorization", None)  # 不向前端泄露
            out.append(d)
        return out

    def get_account(self, account_id: int):
        row = self._conn().execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
        return dict(row) if row else None

    def get_account_by_slug(self, slug: str):
        row = self._conn().execute("SELECT * FROM accounts WHERE slug=?", (slug,)).fetchone()
        return dict(row) if row else None

    def update_account(self, account_id: int, **fields):
        allowed = {"name", "authorization", "folder_id", "remark", "enabled", "last_status", "last_check_at"}
        keys = [k for k in fields if k in allowed]
        if not keys:
            return
        sets = ", ".join(f"{k}=?" for k in keys)
        vals = [fields[k] for k in keys] + [account_id]
        with self._lock:
            conn = self._conn()
            conn.execute(f"UPDATE accounts SET {sets} WHERE id=?", vals)
            conn.commit()

    def delete_account(self, account_id: int):
        """删除账号及其订阅与指纹记录。"""
        with self._lock:
            conn = self._conn()
            sub_ids = [
                r["id"]
                for r in conn.execute("SELECT id FROM subscriptions WHERE account_id=?", (account_id,))
            ]
            for sid in sub_ids:
                conn.execute("DELETE FROM seen_files WHERE sub_id=?", (sid,))
            conn.execute("DELETE FROM subscriptions WHERE account_id=?", (account_id,))
            conn.execute("DELETE FROM accounts WHERE id=?", (account_id,))
            conn.commit()
            return len(sub_ids)

    # ---------- settings ----------

    def get_setting(self, key: str, default: str = "") -> str:
        row = self._conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            conn.commit()

    # ---------- subscriptions ----------

    def add_subscription(self, name, share_url, link_id, password, target_dir, interval_min,
                         account_id: int):
        with self._lock:
            conn = self._conn()
            exists = conn.execute(
                "SELECT 1 FROM subscriptions WHERE account_id=? AND link_id=?",
                (account_id, link_id),
            ).fetchone()
            if exists:
                raise ValueError("该账号下已订阅此分享链接，请勿重复添加")
            cur = conn.execute(
                "INSERT INTO subscriptions(account_id,name,share_url,link_id,password,target_dir,"
                "interval_min,enabled,auto_refresh,created_at) VALUES(?,?,?,?,?,?,?,1,1,?)",
                (account_id, name, share_url, link_id, password, target_dir, interval_min,
                 int(time.time())),
            )
            conn.commit()
            return cur.lastrowid

    # ---------------- 定时上传任务 ----------------

    def add_schedule(self, **kw):
        with self._lock:
            conn = self._conn()
            cur = conn.execute(
                "INSERT INTO upload_schedules(name,account_id,local_dir,remote_folder,remote_name,"
                "mode,at_time,interval_min,recursive,skip_existing,delete_missing,delete_after,"
                "enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,?)",
                (kw["name"], int(kw.get("account_id") or 0), kw["local_dir"],
                 kw.get("remote_folder") or "", kw.get("remote_name") or "根目录",
                 kw.get("mode") or "daily", kw.get("at_time") or "03:00",
                 int(kw.get("interval_min") or 60), int(bool(kw.get("recursive", 1))),
                 int(bool(kw.get("skip_existing", 1))),
                 int(bool(kw.get("delete_missing", 0))),
                 int(bool(kw.get("delete_after", 0))), int(time.time())),
            )
            conn.commit()
            return cur.lastrowid

    def list_schedules(self):
        rows = self._conn().execute(
            "SELECT * FROM upload_schedules ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def get_schedule(self, sid: int):
        row = self._conn().execute(
            "SELECT * FROM upload_schedules WHERE id=?", (sid,)).fetchone()
        return dict(row) if row else None

    def update_schedule(self, sid: int, **fields):
        allowed = {"name", "account_id", "local_dir", "remote_folder", "remote_name",
                   "mode", "at_time", "interval_min", "recursive", "skip_existing",
                   "delete_missing", "delete_after", "enabled", "last_run_at",
                   "last_status", "last_message", "last_count"}
        keys = [k for k in fields if k in allowed]
        if not keys:
            return
        sets = ",".join(f"{k}=?" for k in keys)
        with self._lock:
            conn = self._conn()
            conn.execute(f"UPDATE upload_schedules SET {sets} WHERE id=?",
                         [fields[k] for k in keys] + [sid])
            conn.commit()

    def delete_schedule(self, sid: int):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM upload_schedules WHERE id=?", (sid,))
            conn.commit()

    def list_subscriptions(self, account_id: int = None):
        if account_id:
            rows = self._conn().execute(
                "SELECT * FROM subscriptions WHERE account_id=? ORDER BY id", (account_id,)
            ).fetchall()
        else:
            rows = self._conn().execute("SELECT * FROM subscriptions ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def get_subscription(self, sub_id: int):
        row = self._conn().execute("SELECT * FROM subscriptions WHERE id=?", (sub_id,)).fetchone()
        return dict(row) if row else None

    def update_subscription(self, sub_id: int, **fields):
        allowed = {
            "name", "target_dir", "interval_min", "enabled",
            "auto_refresh", "baseline_done", "last_run_at",
            "last_status", "last_message", "share_url", "link_id", "password",
        }
        keys = [k for k in fields if k in allowed]
        if not keys:
            return
        sets = ", ".join(f"{k}=?" for k in keys)
        vals = [fields[k] for k in keys] + [sub_id]
        with self._lock:
            conn = self._conn()
            conn.execute(f"UPDATE subscriptions SET {sets} WHERE id=?", vals)
            conn.commit()

    def delete_subscription(self, sub_id: int):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM seen_files WHERE sub_id=?", (sub_id,))
            conn.execute("DELETE FROM subscriptions WHERE id=?", (sub_id,))
            conn.commit()

    # ---------- seen files ----------

    def is_seen(self, sub_id: int, fingerprint: str) -> bool:
        row = self._conn().execute(
            "SELECT 1 FROM seen_files WHERE sub_id=? AND fingerprint=?", (sub_id, fingerprint)
        ).fetchone()
        return row is not None

    def seen_fingerprints(self, sub_id: int) -> set:
        rows = self._conn().execute(
            "SELECT fingerprint FROM seen_files WHERE sub_id=?", (sub_id,)
        ).fetchall()
        return {r["fingerprint"] for r in rows}

    def mark_seen(self, sub_id, fingerprint, rel_path, size, mtime, saved: bool = True):
        """记录指纹。saved=False 表示只做基线登记，未实际转存。

        关键：已存在一条「基线登记(saved_at=0)」的记录时，后来真正转存成功
        （saved=True）必须把 saved_at 升级成非 0，否则「已转存数」永远不涨、
        且下次仍被当成没搬过。用 ON CONFLICT DO UPDATE 只在 0→非0 时升级，
        已完成(save_at>0)的记录不会被后来的基线登记覆盖回 0。
        """
        with self._lock:
            conn = self._conn()
            val = int(time.time()) if saved else 0
            conn.execute(
                "INSERT INTO seen_files(sub_id,fingerprint,rel_path,size,mtime,saved_at) "
                "VALUES(?,?,?,?,?,?) "
                "ON CONFLICT(sub_id,fingerprint) DO UPDATE SET "
                "  rel_path=excluded.rel_path, size=excluded.size, mtime=excluded.mtime, "
                "  saved_at=CASE WHEN seen_files.saved_at=0 AND excluded.saved_at>0 "
                "               THEN excluded.saved_at ELSE seen_files.saved_at END",
                (sub_id, fingerprint, rel_path, size, mtime, val),
            )
            conn.commit()

    def seen_count(self, sub_id: int) -> int:
        row = self._conn().execute(
            "SELECT COUNT(*) c FROM seen_files WHERE sub_id=?", (sub_id,)
        ).fetchone()
        return row["c"] if row else 0

    def saved_count(self, sub_id: int) -> int:
        row = self._conn().execute(
            "SELECT COUNT(*) c FROM seen_files WHERE sub_id=? AND saved_at>0", (sub_id,)
        ).fetchone()
        return row["c"] if row else 0

    def clear_seen(self, sub_id: int):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM seen_files WHERE sub_id=?", (sub_id,))
            conn.execute("UPDATE subscriptions SET baseline_done=0 WHERE id=?", (sub_id,))
            conn.commit()

    # ---------- logs ----------

    def log(self, message: str, level: str = "info", sub_id: int = 0):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO logs(ts,level,sub_id,message) VALUES(?,?,?,?)",
                (int(time.time()), level, sub_id, message),
            )
            conn.commit()
            # 只保留最近 2000 条
            conn.execute(
                "DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT 2000)"
            )
            conn.commit()

    def list_logs(self, limit: int = 200, sub_id: int = 0):
        if sub_id:
            rows = self._conn().execute(
                "SELECT * FROM logs WHERE sub_id=? ORDER BY id DESC LIMIT ?", (sub_id, limit)
            ).fetchall()
        else:
            rows = self._conn().execute(
                "SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_logs(self):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM logs")
            conn.commit()

    # ---------- 待清理的本地文件（上传成功后删除失败，留待下轮补删） ----------

    def add_pending_delete(self, path: str, name: str, size: int,
                           sched_id: int, reason: str = ""):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT OR REPLACE INTO pending_deletes"
                "(path,name,size,sched_id,reason,created_at) VALUES(?,?,?,?,?,?)",
                (os.path.realpath(path), name, int(size), int(sched_id),
                 str(reason)[:200], int(time.time())),
            )
            conn.commit()

    def list_pending_deletes(self, sched_id: int = None):
        conn = self._conn()
        if sched_id is None:
            rows = conn.execute(
                "SELECT * FROM pending_deletes ORDER BY created_at"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM pending_deletes WHERE sched_id=? ORDER BY created_at",
                (int(sched_id),),
            ).fetchall()
        return [dict(r) for r in rows]

    def del_pending_delete(self, path: str):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM pending_deletes WHERE path=?",
                         (os.path.realpath(path),))
            conn.commit()

    # ---------- 夸克 → 移动云盘 已搬运记录 ----------

    def quark_moved(self, fid: str, target: str):
        row = self._conn().execute(
            "SELECT * FROM quark_moved WHERE fid=? AND target=?",
            (str(fid), str(target or "")),
        ).fetchone()
        return dict(row) if row else None

    def quark_mark_moved(self, fid: str, target: str, name: str, size: int,
                         state: str = "done"):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO quark_moved(fid,target,name,size,state,moved_at,error) "
                "VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(fid,target) DO UPDATE SET "
                "state=excluded.state, name=excluded.name, size=excluded.size, "
                "error=excluded.error, moved_at=excluded.moved_at",
                (str(fid), str(target or ""), name, int(size), state,
                 int(time.time()), ""),
            )
            conn.commit()

    def quark_mark_error(self, fid: str, target: str, error: str,
                         name: str = "", size: int = 0, state: str = "failed"):
        """登记失败（持久化）。

        state='failed'：搬运本身失败，重启后据此恢复冷却；
        state='done'  ：仅「删夸克源」失败（上传其实成功了），保留 done
                        让 _reap_deletes 下轮继续补删，不进入失败冷却。
        """
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO quark_moved(fid,target,name,size,state,moved_at,error) "
                "VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(fid,target) DO UPDATE SET "
                "state=excluded.state, error=excluded.error, moved_at=excluded.moved_at, "
                "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE quark_moved.name END, "
                "size=CASE WHEN excluded.size>0 THEN excluded.size ELSE quark_moved.size END",
                (str(fid), str(target or ""), name, int(size), state,
                 int(time.time()), str(error)[:300]),
            )
            conn.commit()

    def quark_recent_failures(self, since_ts: int):
        """取出冷却期内失败过的记录，供调度器重启时恢复冷却表。"""
        rows = self._conn().execute(
            "SELECT fid, error, moved_at FROM quark_moved "
            "WHERE state='failed' AND moved_at>=? ORDER BY moved_at",
            (int(since_ts),),
        ).fetchall()
        return [dict(r) for r in rows]

    def quark_pending_deletes(self, target: str):
        """上传成功、但夸克源还没删掉的，供下轮补删。"""
        rows = self._conn().execute(
            "SELECT * FROM quark_moved WHERE target=? AND state='done' "
            "ORDER BY moved_at", (str(target or ""),),
        ).fetchall()
        return [dict(r) for r in rows]

    def quark_list_moved(self, limit: int = 50):
        rows = self._conn().execute(
            "SELECT * FROM quark_moved ORDER BY moved_at DESC LIMIT ?", (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]

    def quark_delete_moved(self, keys):
        """按 [(fid,target)] 删除指定搬运记录（只清记录，不动网盘文件）。"""
        if not keys:
            return 0
        deleted = 0
        with self._lock:
            conn = self._conn()
            for k in keys:
                try:
                    fid = str(k.get("fid", ""))
                    target = str(k.get("target", "") or "")
                except Exception:
                    continue
                cur = conn.execute(
                    "DELETE FROM quark_moved WHERE fid=? AND target=?",
                    (fid, target),
                )
                deleted += cur.rowcount
            conn.commit()
        return deleted

    def quark_clear_moved(self):
        """清空全部搬运记录（只清记录，不动网盘文件）。"""
        with self._lock:
            conn = self._conn()
            n = conn.execute("SELECT COUNT(*) FROM quark_moved").fetchone()[0]
            conn.execute("DELETE FROM quark_moved")
            conn.commit()
        return int(n)

    # ---------- 夸克 → 联通云盘 搬运记录 ----------

    def wopan_moved(self, fid: str, target: str):
        with self._lock:
            row = self._conn().execute(
                "SELECT * FROM wopan_moved WHERE fid=? AND target=?",
                (str(fid), str(target or "")),
            ).fetchone()
        return dict(row) if row else None

    def wopan_mark_moved(self, fid: str, target: str, name: str, size: int,
                         state: str = "done", error: str = ""):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO wopan_moved(fid,target,name,size,state,moved_at,error) "
                "VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(fid,target) DO UPDATE SET "
                "state=excluded.state, error=excluded.error, moved_at=excluded.moved_at, "
                "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE wopan_moved.name END, "
                "size=CASE WHEN excluded.size>0 THEN excluded.size ELSE wopan_moved.size END",
                (str(fid), str(target or ""), name, int(size), state,
                 int(time.time()), str(error)[:300]),
            )
            conn.commit()

    def wopan_recent_failures(self, since_ts: int):
        rows = self._conn().execute(
            "SELECT fid, error, moved_at FROM wopan_moved "
            "WHERE state='failed' AND moved_at>=? ORDER BY moved_at",
            (int(since_ts),),
        ).fetchall()
        return [dict(r) for r in rows]

    def wopan_list_moved(self, limit: int = 50):
        rows = self._conn().execute(
            "SELECT * FROM wopan_moved ORDER BY moved_at DESC LIMIT ?", (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]

    def wopan_delete_moved(self, keys):
        if not keys:
            return 0
        deleted = 0
        with self._lock:
            conn = self._conn()
            for k in keys:
                try:
                    fid = str(k.get("fid", ""))
                    target = str(k.get("target", "") or "")
                except Exception:
                    continue
                cur = conn.execute(
                    "DELETE FROM wopan_moved WHERE fid=? AND target=?", (fid, target))
                deleted += cur.rowcount
            conn.commit()
        return deleted

    def wopan_clear_moved(self):
        with self._lock:
            conn = self._conn()
            n = conn.execute("SELECT COUNT(*) FROM wopan_moved").fetchone()[0]
            conn.execute("DELETE FROM wopan_moved")
            conn.commit()
        return int(n)

    # ---------- 通用多网盘搬运记录 ----------

    def cloud_moved(self, src_cloud: str, fid: str, tgt_cloud: str, target: str):
        row = self._conn().execute(
            "SELECT * FROM cloud_moved WHERE src_cloud=? AND fid=? "
            "AND tgt_cloud=? AND target=?",
            (str(src_cloud), str(fid), str(tgt_cloud), str(target or "")),
        ).fetchone()
        return dict(row) if row else None

    def cloud_mark_moved(self, src_cloud: str, fid: str, tgt_cloud: str,
                         target: str, name: str, size: int,
                         state: str = "done", error: str = ""):
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO cloud_moved(src_cloud,fid,tgt_cloud,target,name,size,"
                "state,moved_at,error) VALUES(?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(src_cloud,fid,tgt_cloud,target) DO UPDATE SET "
                "state=excluded.state, error=excluded.error, moved_at=excluded.moved_at, "
                "name=CASE WHEN excluded.name!='' THEN excluded.name ELSE cloud_moved.name END, "
                "size=CASE WHEN excluded.size>0 THEN excluded.size ELSE cloud_moved.size END",
                (str(src_cloud), str(fid), str(tgt_cloud), str(target or ""),
                 name, int(size), state, int(time.time()), str(error)[:300]),
            )
            conn.commit()

    def cloud_recent_failures(self, since_ts: int):
        rows = self._conn().execute(
            "SELECT src_cloud, fid, tgt_cloud, target, error, moved_at FROM cloud_moved "
            "WHERE state='failed' AND moved_at>=? ORDER BY moved_at",
            (int(since_ts),),
        ).fetchall()
        return [dict(r) for r in rows]

    def cloud_list_moved(self, limit: int = 50):
        rows = self._conn().execute(
            "SELECT * FROM cloud_moved ORDER BY moved_at DESC LIMIT ?", (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]

    def cloud_delete_moved(self, keys):
        """按 [(src_cloud, fid, tgt_cloud, target)] 删除指定搬运记录。"""
        if not keys:
            return 0
        deleted = 0
        with self._lock:
            conn = self._conn()
            for k in keys:
                try:
                    sc = str(k.get("src_cloud", ""))
                    fid = str(k.get("fid", ""))
                    tc = str(k.get("tgt_cloud", ""))
                    target = str(k.get("target", "") or "")
                except Exception:
                    continue
                cur = conn.execute(
                    "DELETE FROM cloud_moved WHERE src_cloud=? AND fid=? "
                    "AND tgt_cloud=? AND target=?", (sc, fid, tc, target))
                deleted += cur.rowcount
            conn.commit()
        return deleted

    def cloud_clear_moved(self):
        with self._lock:
            conn = self._conn()
            n = conn.execute("SELECT COUNT(*) FROM cloud_moved").fetchone()[0]
            conn.execute("DELETE FROM cloud_moved")
            conn.commit()
        return int(n)

    # ---------- 断点续传会话 ----------

    def get_resume_session(self, session_key: str):
        """取一条续传会话，返回 data 字典；没有返回 None。"""
        import json
        row = self._conn().execute(
            "SELECT data FROM resume_sessions WHERE session_key=?",
            (str(session_key),),
        ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["data"])
        except Exception:
            return None

    def save_resume_session(self, session_key: str, tgt_cloud: str,
                            parent_id: str, name: str, size: int,
                            data: dict):
        """保存/更新一条续传会话。data 只含会话标识与分片进度，不含凭据。"""
        import json
        with self._lock:
            conn = self._conn()
            conn.execute(
                "INSERT INTO resume_sessions"
                "(session_key,tgt_cloud,parent_id,name,size,data,updated_at) "
                "VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(session_key) DO UPDATE SET "
                "data=excluded.data, updated_at=excluded.updated_at",
                (str(session_key), str(tgt_cloud), str(parent_id or ""),
                 str(name), int(size), json.dumps(data or {}, ensure_ascii=False),
                 int(time.time())),
            )
            conn.commit()

    def clear_resume_session(self, session_key: str):
        """上传完成/取消后清除续传会话。"""
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM resume_sessions WHERE session_key=?",
                         (str(session_key),))
            conn.commit()

    def prune_resume_sessions(self, older_than_seconds: int = 7 * 24 * 3600):
        """清掉超过 N 秒没更新的陈旧续传会话（上传会话服务端也会过期）。"""
        with self._lock:
            conn = self._conn()
            cur = conn.execute(
                "DELETE FROM resume_sessions WHERE updated_at<?",
                (int(time.time()) - int(older_than_seconds),))
            conn.commit()
            return cur.rowcount

    # ---------- 夸克分享自动转存任务（一条链接 = 一个任务） ----------

    def add_quark_share_task(self, **kw):
        with self._lock:
            conn = self._conn()
            cur = conn.execute(
                "INSERT INTO quark_share_tasks"
                "(name,link,pwd,target,target_name,mode,interval_min,enabled,done_json,"
                "content_signature,created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    str(kw.get("name") or ""), str(kw.get("link") or ""),
                    str(kw.get("pwd") or ""), str(kw.get("target") or "0") or "0",
                    str(kw.get("target_name") or "夸克根目录"),
                    str(kw.get("mode") or "missing"),
                    int(kw.get("interval_min") or 30), int(bool(kw.get("enabled", 1))),
                    str(kw.get("done_json") or ""),
                    str(kw.get("content_signature") or ""),
                    int(time.time()),
                ),
            )
            conn.commit()
            return cur.lastrowid

    def list_quark_share_tasks(self):
        rows = self._conn().execute(
            "SELECT * FROM quark_share_tasks ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def get_quark_share_task(self, tid):
        row = self._conn().execute(
            "SELECT * FROM quark_share_tasks WHERE id=?", (int(tid),)).fetchone()
        return dict(row) if row else None

    def update_quark_share_task(self, tid, **fields):
        allowed = {"name", "link", "pwd", "target", "target_name", "mode",
                   "interval_min", "enabled", "done_json", "content_signature",
                   "last_run_at", "last_status", "last_message", "last_saved"}
        keys = [k for k in fields if k in allowed]
        if not keys:
            return
        sets = ",".join(f"{k}=?" for k in keys)
        with self._lock:
            conn = self._conn()
            conn.execute(f"UPDATE quark_share_tasks SET {sets} WHERE id=?",
                         [fields[k] for k in keys] + [int(tid)])
            conn.commit()

    def delete_quark_share_task(self, tid):
        with self._lock:
            conn = self._conn()
            conn.execute("DELETE FROM quark_share_tasks WHERE id=?", (int(tid),))
            conn.commit()
