"""通用自动搬运引擎：一条路线（任意源云盘 → 任意目标云盘）。

流程：监测源云盘某文件夹 → 发现新文件 → 从源云盘边下边传（不落硬盘）
→ 目标云盘分片上传成功 → 删除源文件（若开启）。

默认路线是夸克 → 联通云盘（与旧版 wopan_sync 的配置键完全兼容，
老用户升级后不用重新设置）；路线本身存在 route_* 设置键里。

令牌刷新后会把新令牌回写 settings，下次启动继续用。
"""

import time
import threading

from .clouds import (CLOUDS, cloud_name, list_files_recursive, make_client)

CFG = {
    "src_cloud": "route_src_cloud",       # 源云盘注册键，默认 quark
    "tgt_cloud": "route_tgt_cloud",       # 目标云盘注册键，默认 wopan
    "src_fid": "wopan_src_fid",           # 源文件夹（沿用旧键，兼容老配置）
    "src_name": "wopan_src_name",
    "target": "wopan_target",             # 目标目录 id
    "target_name": "wopan_target_name",
    "interval": "wopan_interval_min",
    "parallel": "wopan_parallel",
    "enabled": "wopan_enabled",
    "delete_after": "wopan_delete_after",
    "last_run": "wopan_last_run_at",
    "last_status": "wopan_last_status",
    "last_message": "wopan_last_message",
}

DEFAULT_INTERVAL = 30
DEFAULT_PARALLEL = 3
COOLDOWN_SEC = 6 * 3600


def _safe_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


class RouteSync:
    def __init__(self, store, owner=None):
        self.store = store
        self._owner = owner
        self._lock = threading.Lock()
        self._running = False
        self._stop = threading.Event()
        self._thread = None
        self._failed = {}
        self._fail_lock = threading.Lock()
        try:
            for r in store.cloud_recent_failures(int(time.time()) - COOLDOWN_SEC):
                key = (r["src_cloud"], r["fid"], r["tgt_cloud"], r["target"])
                self._failed[key] = (int(r["moved_at"]), r["error"] or "上次失败")
        except Exception:
            pass

    # ---------- 配置 ----------
    def config(self) -> dict:
        s = self.store
        src_cloud = s.get_setting(CFG["src_cloud"], "quark") or "quark"
        tgt_cloud = s.get_setting(CFG["tgt_cloud"], "wopan") or "wopan"
        if src_cloud not in CLOUDS:
            src_cloud = "quark"
        if tgt_cloud not in CLOUDS:
            tgt_cloud = "wopan"
        return {
            "src_cloud": src_cloud,
            "src_name_cloud": cloud_name(src_cloud),
            "tgt_cloud": tgt_cloud,
            "tgt_name_cloud": cloud_name(tgt_cloud),
            "src_fid": s.get_setting(CFG["src_fid"], "0") or "0",
            "src_name": s.get_setting(CFG["src_name"], ""),
            "target": s.get_setting(CFG["target"], ""),
            "target_name": s.get_setting(CFG["target_name"], ""),
            "interval_min": _safe_int(s.get_setting(CFG["interval"], ""), DEFAULT_INTERVAL)
                            or DEFAULT_INTERVAL,
            "parallel": min(8, max(1, _safe_int(s.get_setting(CFG["parallel"], ""),
                                                DEFAULT_PARALLEL) or DEFAULT_PARALLEL)),
            "enabled": s.get_setting(CFG["enabled"], "0") == "1",
            "delete_after": s.get_setting(CFG["delete_after"], "1") != "0",
            "last_run_at": _safe_int(s.get_setting(CFG["last_run"], "")),
            "last_status": s.get_setting(CFG["last_status"], ""),
            "last_message": s.get_setting(CFG["last_message"], ""),
        }

    def save_config(self, data: dict) -> dict:
        s = self.store
        for key, field in (("src_cloud", "src_cloud"), ("tgt_cloud", "tgt_cloud"),
                           ("src_fid", "src_fid"), ("src_name", "src_name"),
                           ("target", "target"), ("target_name", "target_name"),
                           ("interval_min", "interval"), ("parallel", "parallel")):
            if key in data:
                s.set_setting(CFG[field], str(data[key] or ""))
        for key, field in (("enabled", "enabled"), ("delete_after", "delete_after")):
            if key in data:
                s.set_setting(CFG[field], "1" if data[key] else "0")
        return self.config()

    # ---------- 客户端 ----------
    def src_client(self):
        return make_client(self.config()["src_cloud"], self.store)

    def tgt_client(self):
        return make_client(self.config()["tgt_cloud"], self.store)

    def _owner_module(self):
        import sys
        if self._owner is not None:
            return self._owner
        mod = sys.modules.get("app.main") or sys.modules.get("__main__")
        if mod is not None and hasattr(mod, "submit_transfer_job"):
            return mod
        for m in list(sys.modules.values()):
            if m is not None and hasattr(m, "submit_transfer_job"):
                return m
        return None

    def _set_last(self, status, message):
        s = self.store
        s.set_setting(CFG["last_status"], status)
        s.set_setting(CFG["last_message"], str(message)[:300])
        s.set_setting(CFG["last_run"], str(int(time.time())))

    # ---------- 自检 ----------
    def self_check(self) -> dict:
        out = {"ok": True, "items": [], "config": self.config()}
        add = out["items"].append
        cfg = self.config()

        try:
            sc = self.src_client()
            r = sc.check_login()
            add({"name": f"{cfg['src_name_cloud']}登录（源）", "ok": r["ok"],
                 "detail": r["message"]})
            if not r["ok"]:
                out["ok"] = False
            else:
                try:
                    files = sc.list_all(cfg["src_fid"] or "0")
                    add({"name": f"{cfg['src_name_cloud']}源目录",
                         "ok": True, "detail": f"成功，当前层 {len(files)} 项"})
                except Exception as e:
                    add({"name": f"{cfg['src_name_cloud']}源目录",
                         "ok": False, "detail": str(e)})
                    out["ok"] = False
        except Exception as e:
            add({"name": f"{cfg['src_name_cloud']}登录（源）", "ok": False,
                 "detail": str(e)})
            out["ok"] = False

        try:
            tc = self.tgt_client()
            r = tc.check_login()
            add({"name": f"{cfg['tgt_name_cloud']}登录（目标）", "ok": r["ok"],
                 "detail": r["message"]})
            if not r["ok"]:
                out["ok"] = False
            else:
                try:
                    items = tc.list_all(cfg["target"] or "0")
                    add({"name": f"{cfg['tgt_name_cloud']}目标目录",
                         "ok": True, "detail": f"成功，当前层 {len(items)} 项"})
                except Exception as e:
                    add({"name": f"{cfg['tgt_name_cloud']}目标目录",
                         "ok": False, "detail": str(e)})
                    out["ok"] = False
        except Exception as e:
            add({"name": f"{cfg['tgt_name_cloud']}登录（目标）", "ok": False,
                 "detail": str(e)})
            out["ok"] = False
        return out

    # ---------- 搬过判定（含旧版记录兼容） ----------
    def _already_moved(self, src_cloud, fid, tgt_cloud, target):
        m = self.store.cloud_moved(src_cloud, fid, tgt_cloud, target)
        if m and m["state"] in ("done", "deleted"):
            return True
        # 旧版记录：夸克→联通记在 wopan_moved，夸克→139 记在 quark_moved
        try:
            if src_cloud == "quark" and tgt_cloud == "wopan":
                m2 = self.store.wopan_moved(fid, target)
                if m2 and m2["state"] in ("done", "deleted"):
                    return True
            if src_cloud == "quark" and tgt_cloud == "mobile139":
                m3 = self.store.quark_moved(fid, target)
                if m3 and m3["state"] in ("done", "deleted"):
                    return True
        except Exception:
            pass
        return False

    # ---------- 运行一轮 ----------
    def run_once(self, manual=False, force=False) -> dict:
        cfg = self.config()
        src_cloud, tgt_cloud = cfg["src_cloud"], cfg["tgt_cloud"]
        if not manual and not force and not cfg["enabled"]:
            return {"ok": True, "message": "自动搬运未开启", "submitted": 0}
        with self._lock:
            if self._running:
                return {"ok": True, "message": "上一轮还没结束，跳过本轮", "submitted": 0}
            self._running = True
        try:
            sc = self.src_client()
            login = sc.check_login()
            if not login["ok"]:
                hint = login["message"] + "；请在对应云盘配置里重新粘贴凭据后点「自检」"
                self._set_last("failed", hint)
                return {"ok": False, "message": hint}
            tc = self.tgt_client()
            login = tc.check_login()
            if not login["ok"]:
                hint = login["message"]
                self._set_last("failed", hint)
                return {"ok": False, "message": hint}

            files = list_files_recursive(sc, cfg["src_fid"])

            mod = self._owner_module()
            active = set()
            if mod is not None and hasattr(mod, "transfer_active_keys"):
                active = set(mod.transfer_active_keys())

            submitted = skipped_done = skipped_active = cooled = submit_fail = 0
            target = cfg["target"]
            for f in files:
                fid, name, size = f["id"], f["name"], f["size"]
                key = (src_cloud, fid, tgt_cloud, target)
                if key in active:
                    skipped_active += 1
                    continue
                if not force and self._already_moved(src_cloud, fid, tgt_cloud, target):
                    skipped_done += 1
                    continue
                if not manual and not force and self._is_cooled(key):
                    cooled += 1
                    continue
                if manual or force:
                    self.clear_cooled(key)
                try:
                    if mod is not None and hasattr(mod, "submit_transfer_job"):
                        mod.submit_transfer_job(
                            src_cloud=src_cloud, fid=fid, name=name, size=size,
                            tgt_cloud=tgt_cloud, target=target,
                            delete_after=cfg["delete_after"],
                            rel_dir=f.get("rel_dir", ""))
                        submitted += 1
                except Exception as e:
                    submit_fail += 1
                    self.store.log(
                        f"{cloud_name(src_cloud)}→{cloud_name(tgt_cloud)}提交失败 {name}：{e}",
                        "error")

            parts = [f"提交 {submitted} 个文件搬运到{cloud_name(tgt_cloud)}"]
            if skipped_done:
                parts.append(f"已搬运跳过 {skipped_done} 个")
            if skipped_active:
                parts.append(f"进行中 {skipped_active} 个")
            if cooled:
                parts.append(f"冷却 {cooled} 个")
            if submit_fail:
                parts.append(f"提交失败 {submit_fail} 个（看日志）")
            if submitted == 0 and not files:
                parts.append("源文件夹里没有文件，请确认选对了监测目录")
            elif submitted == 0 and skipped_done and not force:
                parts.append("全部都搬过了；如需重搬点「强制全量重搬」")
            msg = parts[0] + ("（" + "，".join(parts[1:]) + "）" if len(parts) > 1 else "")
            self._set_last("ok", msg)
            self.store.log(
                f"{cloud_name(src_cloud)}→{cloud_name(tgt_cloud)}：{msg}", "info")
            return {"ok": True, "submitted": submitted, "skipped": skipped_done,
                    "message": msg}
        except Exception as e:
            msg = f"扫描/提交失败：{e}"
            self._set_last("failed", msg)
            self.store.log(f"自动搬运失败：{e}", "error")
            return {"ok": False, "message": msg}
        finally:
            with self._lock:
                self._running = False

    def _is_cooled(self, key):
        v = self._failed.get(key)
        return bool(v and time.time() - v[0] < COOLDOWN_SEC)

    def clear_cooled(self, key):
        self._failed.pop(key, None)

    def mark_failed(self, src_cloud, fid, tgt_cloud, message, target=""):
        key = (src_cloud, fid, tgt_cloud, target)
        with self._fail_lock:
            self._failed[key] = (int(time.time()), message)
        try:
            self.store.cloud_mark_moved(src_cloud, fid, tgt_cloud, target,
                                        "", 0, "failed", message)
        except Exception:
            pass

    def delete_source(self, src_cloud, fid, name, tgt_cloud, target,
                      delete_after=True):
        """上传成功后删源文件。失败返回 (False, 原因)，下轮不自动补删源
        （删除是不可逆操作，失败让用户看日志决定）。"""
        if not delete_after:
            return True, "未开启删源"
        try:
            sc = make_client(src_cloud, self.store)
            ok = sc.delete_file(fid)
            if ok:
                self.store.cloud_mark_moved(src_cloud, fid, tgt_cloud, target,
                                            name, 0, "deleted")
                return True, f"已删除{cloud_name(src_cloud)}源文件"
            return False, "删除任务未完成，源文件保留"
        except Exception as e:
            return False, str(e)

    # ---------- 后台调度 ----------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                cfg = self.config()
                if cfg["enabled"]:
                    interval = max(1, cfg["interval_min"]) * 60
                    # 首次立即跑一次
                    self.run_once(manual=False)
                    if self._stop.wait(interval):
                        break
                else:
                    self._stop.wait(30)
            except Exception:
                self._stop.wait(30)


# 旧名兼容
WoPanSync = RouteSync
