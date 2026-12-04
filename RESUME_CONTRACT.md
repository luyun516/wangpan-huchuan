# 断点续传 — 各盘客户端接口约定（2026-12-05）

## 已落地的共享基础设施（不要重复做）

- `app/core/store.py`：新增 `resume_sessions` 表 + 四个方法：
  - `store.get_resume_session(session_key)` → dict 或 None
  - `store.save_resume_session(session_key, tgt_cloud, parent_id, name, size, data_dict)`
  - `store.clear_resume_session(session_key)`
  - `store.prune_resume_sessions(older_than_seconds)`（7 天）
  - 只存会话标识与分片进度，**不存任何凭据/token**。
- `app/main.py`：`_run_transfer_job()` 已接好：
  - 按 `resume_session_key(tgt_cloud, parent_id, name, size)` 取上次会话，
    以 `resume=` 传给 `upload_file()`，以 `on_resume_save=` 回传进度；
  - 上传成功后清掉会话；失败时保留会话供重试；
  - 客户端没实现 `resume` 参数时自动降级为从头传（TypeError 兜底）；
  - 重试接口 `/api/transfer/retry` 不用改——它重新提交任务，`_run_transfer_job`
    会自动取到已存的会话。

## 每个盘的客户端要做的事

在自己的 `upload_file()` 上加两个**可选关键字参数**（默认值 None，绝不能破坏
旧调用）：

```python
def upload_file(self, name, size, parent_id, source, progress=None,
                cancel=None, on_stage=None, resume=None, on_resume_save=None):
```

- `resume`：dict 或 None，上次失败留下的会话数据（本盘自己定的结构，必须能
  JSON 序列化）。建议结构：
  `{"upload_id": ..., "file_id": ..., "part_size": ..., "done_parts": [1,2,...],
    "etags": {"1": "...", ...}, "extra": {...}}`
  各盘按自己 API 的实际需要增减字段。
- `on_resume_save`：callable 或 None；**每成功传完一片就调一次**
  `on_resume_save(更新后的 resume 字典)`，把进度写进数据库。
  为 None 时不调用。

## 行为要求

1. `resume` 为 None → 走现有逻辑，从头传（保持现状）。
2. `resume` 有值 → 先验证会话还能不能用（比如问服务端该 upload_id
   还在不在、或用已传分片的状态确认）。能用就只传缺的分片；**不能用
   （会话过期/服务端不认/结构对不上）就静默丢弃，从头新建会话重传**，
   绝不能因为 resume 数据陈旧而报错。
3. 上传成功后返回的 `{"fid": ..., "fast": ...}` 契约不变；秒传命中
   （fast=True）时不需要保存任何 resume 数据。
4. 取消（cancel 返回 True）时按现有方式抛错即可，resume 会话保留在库里，
   下次重试接着传。
5. 绝不能把 access_token / refresh_token / cookie / 签名密钥等凭据放进
   resume 数据。
6. 如果某盘的 API 确实没法续传（比如没有查询已传分片的接口、且重新建
   会话会丢掉旧进度），就接受并忽略 `resume`/`on_resume_save` 参数，
   原样从头传，并在最终汇报里写明原因。**不要硬造一个假续传**。

## 各盘已知的分片机制（先读自己文件的现有实现再动手）

- aliyun.py：10 MiB 分片，create 返回 file_id + upload_id + part_info_list
  （每片带 upload_url），最后 complete。研究 create 时传相同参数是否返
  回同一 upload_id、以及有无查询已传分片的接口。
- baidu.py：precreate + 分片上传，precreate 返回 block_list（已传分片
  列表）——这是百度原生支持续传的信号，优先利用它。
- quark.py / mobile139.py / wopan.py / tianyi189.py / guangya.py /
  pan123.py（两个客户端：开放平台 + 网页 token，都要改）/ pan115.py：
  各读各的 `upload_file()`，按该盘的分片/会话机制实现。

## 验收

- 改完跑 `python3 -m py_compile <文件>`，必须通过。
- 不要动 UI、不要动 API 路由、不要动 `store.py` / `main.py`（已改好）。
- 不要动 `source`（UrlStreamSource）的读取逻辑，它已支持任意偏移读。
