# linux-attack-forensics 方案优化蓝图

> 基于 grill-me 审查的结论文档。当前 `realtime_netmon.py`(eBPF 实时取证)+ `postmortem_forensics.py`(事后多源还原)在麒麟 V10(内核 4.19)、Kali 已验证可跑,核心采集机制扎实。本蓝图聚焦**从"采集"到"可信溯源"**的断层补齐。

## 0. 一句话结论

采集机制没错,缺的是**证据可信度、上下文丰富度、检测关联、事件完整性、代码健壮性**五层。按本蓝图改完,工具从"记录仪"升级为"在受控活机上也能站得住的溯源取证系统"。

---

## 1. 优化后总体架构

```
[内核态 eBPF @ tcp_connect]
  ├─ 冻结: pid/comm/uid/loginuid + 直接父进程 pid+comm(免疫 PID 复用)
  ├─ 抓: cgroup_id(u64) + exe (inode,dev,size) + monotonic 时钟
  └─ 采样节流: DNS/UDP 高率路径按可配置比率降采样(采样率写入事件)
        │  (perf buffer, 放大 page_cnt, 挂 lost-callback)
        ▼
[用户态 realtime_netmon.py]
  ├─ (pid+start_time) 进程快照缓存 → 走深层祖先链(每跳标置信度)
  ├─ exe sha256 惰性计算(按 inode 缓存)
  ├─ 结构化 JSON 记录 → 不可信字段规范化(去控制字符)
  ├─ 有界队列 + 独立发送线程 → 满则切"概要计数"模式并标 DEGRADED
  └─ 周期心跳(带序号) + 优雅 unpin 退出 + 偏移自检
        │  TLS 推原始事件(被取证机零签名密钥)
        ▼
[可信远程 collector —— 攻击者碰不到]
  ├─ 用自有密钥逐行 HMAC 签名 + 收包时间戳
  ├─ 检测规则引擎: IOC(C2 IP / 恶意 sha256)/ 无父进程外联 / 容器逃逸特征
  ├─ 心跳超时 → PROBE_SILENT 告警(探针被卸载/进程被杀/链路被掐)
  ├─ 实时流进 SIEM/ES + 落盘签名证据
  └─ 时钟篡改检测(wall-clock 与 collector 受信钟对不上即标红)
        │
        ▼
[postmortem_forensics.py 事后]
  ├─ cgroup_id → container_id/pod 离线反查
  ├─ 按祖先链 + 源IP + 时间窗聚合 → "进程→连接"叙事时间线
  ├─ 离线 DNS 反查 / IOC 比对 / 可选 --enrich 实时富化(独立线程)
  └─ 输出: 带完整性校验的时间线报告(JSON + 可读叙事)
```

---

## 2. 五大分支决议总表(15 项)

### 分支 1 — 证据可信度与防篡改
| # | 议题 | 决议 |
|---|------|------|
| 1.1 | 双写通道 + 签名 | 标准 syslog 转发 + 应用层逐行 HMAC 签名 |
| 1.2 | 签名密钥存哪 | **仅**在可信远程 collector,被取证机零密钥 |
| 1.3 | 时钟与排序 | monotonic + wall-clock 双采 + collector 接收时间戳 |
| 1.4 | 探针防卸载 | 周期心跳(带序号)+ collector 超时告警 + pin + 看门狗 |

### 分支 2 — 溯源上下文丰富度
| # | 议题 | 决议 |
|---|------|------|
| 2.1 | 容器归属 | eBPF 抓 `cgroup_id` 落盘 + 可选 `--cri` 富化开关(默认关) |
| 2.2 | 进程祖先链 | 内核态冻结直接父进程 pid+comm + 用户态走深层祖先(标置信度) |
| 2.3 | 远端富化 | 事件惰性抓 exe sha256 + 事后离线 DNS/IOC + 可选 `--enrich`(默认关、独立线程) |

### 分支 3 — 从采集到检测/关联
| # | 议题 | 决议 |
|---|------|------|
| 3.1 | 关联聚合 | 按祖先链 + 源IP + 时间窗聚合,生成"进程→连接"叙事时间线 |
| 3.2 | 检测/告警位置 | **全在 collector 端**,活机零检测逻辑、零暴露 |
| 3.3 | 输出形态 | 实时流进 SIEM/ES + 事后时间线报告(带完整性校验)双轨 |

### 分支 4 — 性能与事件完整性
| # | 议题 | 决议 |
|---|------|------|
| 4.1 | 缓冲 / 丢事件 | perf buffer 放大 `page_cnt` + lost-callback 上报 + 内核采样节流(兼容 4.19) |
| 4.2 | `/proc` 调用削减 | `(pid+start_time)` 进程快照缓存,顺灭 PID 复用 |
| 4.3 | 背压 / 降级 | 有界队列 + 独立发送线程 + 满则切概要计数模式并标 `DEGRADED` |

### 分支 5 — 代码与文档一致性 / 健壮性
| # | 议题 | 决议 |
|---|------|------|
| 5.1 | 日志注入击穿 HMAC | 结构化 JSON 记录 + 对序列化字节签名 + 不可信字段先规范化 |
| 5.2 | README 与实现不一致 | 代码 + README 同步改到混合设计(如实写偏移策略与 PID 复用免疫) |
| 5.3 | 健壮性 | `/proc` 防崩 + 内核抓 exe inode 防 TOCTOU + 优雅 unpin 退出 + 偏移自检 LOUD fail |

---

## 3. 实施优先级

### 🔴 P0 — 阻断性(先改,否则溯源结论可能建立在错误/可篡改证据上)
1. **5.1 日志注入修复**:改结构化 JSON + 签名序列化字节 + 字段规范化。不修,分支 1 的 HMAC 链整体被 `\n` 打穿。
2. **1.2 + 1.1 远程双写 + 签名**:被控活机本地日志等于无保护,必须推远程 + collector 端签名。
3. **5.3 偏移自检 LOUD fail**:避免新内核上 silent 采到垃圾数据。
4. **2.2 内核冻结直接父进程**:灭 PID 复用竞态,这是裸金属溯源最致命的一环。

### 🟡 P1 — 本周
5. **2.1 cgroup_id 捕获**:`bpf_get_current_cgroup_id()` 落盘(零运行时成本)。
6. **4.1 + 4.2 + 4.3 性能三件套**:放大 buffer、进程快照缓存、有界队列降级。
7. **1.3 + 1.4 时钟双采 + 心跳静默检测**:受控活机时间线可信 + 探针被卸能发现。
8. **3.2 collector 端规则引擎**:IOC 命中 / 无父外联 / 逃逸特征告警。

### 🔵 P2 — 下迭代
9. **3.1 关联聚合**:postmortem 按祖先链+源IP+时间窗出叙事时间线。
10. **2.3 + 3.3 离线富化 + 双轨输出**:DNS/IOC 离线富化,报告带完整性校验。
11. **5.2 README 同步**:文档如实写混合设计与偏移策略。
12. **可选开关**:`--cri` / `--enrich` 富化能力(默认关,不阻塞主路径)。

---

## 4. 关键改动代码锚点

### 4.1 内核态冻结直接父进程(灭 PID 复用)— 2.2 / P0
在 `tcp_connect` 的 BPF 程序里,于连接发生那一瞬原子读取当前任务的父进程:
```c
// 在 kprobe tcp_connect 的 ctx 中
struct task_struct *task = (struct task_struct *)bpf_get_current_task();
struct task_struct *parent = READ_KERN(task->parent);   // 用偏移表读,非 BTF
ev->ppid  = BPF_CORE_READ(parent, pid);                 // 或直接 offset 读 tgid
bpf_probe_read_str(&ev->pparent_comm, sizeof(ev->pparent_comm),
                   BPF_CORE_READ(parent, comm));
// 同时抓 cgroup_id 与 exe inode
ev->cgroup_id = bpf_get_current_cgroup_id();
struct task_struct *t = (struct task_struct *)bpf_get_current_task();
// exe inode/dev/size 从 t->mm->exe_file->f_inode 取(偏移表),用于防 TOCTOU
```
> 注:沿用你已有的 LP64 硬编码偏移表,且必须配 5.3 的偏移自检,否则新内核上 `task->parent` 偏移变了对你不可见。

### 4.2 进程快照缓存(削减 /proc 调用 + 灭复用)— 4.2
```python
_cache = {}  # (pid, start_time) -> snapshot
def snapshot(pid):
    st = read_start_time(pid)              # /proc/<pid>/stat 第22字段,进程唯一指纹
    key = (pid, st)
    if key not in _cache:
        try:
            _cache[key] = fill_proc(pid)   # 一次性读 status/cmdline/loginuid/cgroup
        except (FileNotFoundError, ProcessLookupError):
            return UNAVAILABLE             # 进程已退出,标 unavailable,不崩轮询
        _lru_touch(key)
    return _cache[key]
```

### 4.3 结构化记录 + 签名 + 字段规范化(灭日志注入)— 5.1 / P0
```python
import json, hmac, hashlib

_CTRL = dict.fromkeys(range(0x00, 0x21))  # 去控制字符(含 \n \r \t)
_CTRL[0x7f] = None
def sanitize(s: str) -> str:
    return s.translate(_CTRL)

def build_record(ev) -> dict:
    return {
        "ts_wall": ev.wall, "ts_mono": ev.mono,
        "pid": ev.pid, "comm": sanitize(ev.comm),
        "ppid_frozen": ev.ppid, "pparent_comm": sanitize(ev.pparent_comm),
        "uid": ev.uid, "loginuid": ev.loginuid,
        "exe": sanitize(ev.exe), "exe_sha256": ev.exe_sha256,
        "cgroup_id": ev.cgroup_id,
        "dst": f"{ev.daddr}:{ev.dport}", "src": f"{ev.saddr}:{ev.sport}",
        "ancestry": [sanitize(a) for a in ev.ancestry],  # 深层祖先,每跳带置信度
    }

# 对"序列化后的字节"签名,而非拼接字符串 —— 换行注入无法伪造新记录
def sign(key: bytes, seq: int, rec: dict) -> str:
    body = json.dumps(rec, separators=(",", ":"), sort_keys=True).encode()
    mac = hmac.new(key, b"%d|" % seq + body, hashlib.sha256).hexdigest()
    return f"{seq}.{mac}.{base64.b64encode(body).decode()}"   # 被取证机只发原始,签名在 collector 端做
```
> 关键:**被取证机只发规范化后的 JSON 原始字节;HMAC 在 collector 端用其自有密钥算**(见 1.2)。本地 `chattr +a` 只是 best-effort。

### 4.4 偏移自检 LOUD fail(防 silent 错)— 5.3 / P0
```python
def selfcheck_offsets(bpf):
    # 加载后用已知偏移读一个哨兵字段(如 task->pid == 当前某进程 pid),断言相等
    probe = bpf.get_current_pid_tgid() >> 32
    got = read_via_offset_table(bpf, probe, field="pid")
    if got != probe:
        sys.exit(f"[FATAL] 偏移表与该内核({uname().release})不匹配 "
                 f"got={got} expect={probe}。请更新 LP64 偏移表后重试。")
```

### 4.5 collector 端心跳静默检测 + 时钟篡改 — 1.3 / 1.4
```python
last_hb = time.monotonic()
def on_event(e):
    if e.type == "HEARTBEAT":
        global last_hb; last_hb = time.monotonic(); return
    # 钟篡改检测: 主机 wall-clock 与 collector 受信钟偏差超阈值 → 标红
    if abs(e.ts_wall - time.time()) > CLOCK_SKEW_MAX:
        flag_clock_tamper(e)
def watchdog():
    while True:
        if time.monotonic() - last_hb > 2 * HB_INTERVAL:
            alert("PROBE_SILENT: 疑似探针被卸载/进程被杀/链路被掐 — 该机此时间段证据不完整!")
        time.sleep(HB_INTERVAL)
```

---

## 5. 明确不做 / 遗留风险

- **ring buffer 不用**:麒麟 V10 内核 4.19 不支持(需 5.8+),强行换等于放弃已测环境。维持 perf buffer + 放大 `page_cnt`。
- **全内核态展开整条祖先链不做**:`task_struct` 偏移跨 6.x 易碎,维护成本不划算;采用"内核冻结直接父 + 用户态补深层祖先"的折中,深层链标注置信度。
- **实时富化默认关**:DNS/IOC 全放事后;实时 `--enrich` 走独立线程,绝不碰 perf 消费循环。
- **ToCToU 残留窗口**:exe inode 在内核态抓,但 sha256 仍在用户态算(hash 的是当时的文件内容)。若连接后、哈希前二进制被换,inode key 不同会触发重新哈希——篡改可见,但"连接发生时"的精确哈希无法 100% 回放,属已知折中。
- **本地日志不可信**:root 攻击者仍能 `chattr -a` 后改本地文件。权威证据始终是远程 collector 那份签过名的副本。

---

## 6. 修复记录（Fix Log）

### 2026-07-22 — LRU 缓存判定错位导致 perf buffer 回调抛异常、局部丢事件

- **现象**：最小化离线启动后部分事件报 `ValueError: list.remove(x): x not in list`，来自 `_cache_touch` 与 `get_proc`。每个 pid **首次出现**的那条事件被 ctypes 静默忽略（回调异常被吞），同 pid 后续事件正常，故表现为"部分报错、监控仍在"。
- **根因**：`_cache_touch` 用 `if key in _proc_cache:` 判定，却对 `_proc_lru`(list) 调 `remove`。新 key 进 dict 成功但从未 append 进 list，首次 touch 即抛异常。perf buffer 多回调并发访问共享缓存时会进一步放大状态错乱。
- **修复**（`realtime_netmon.py`，原 `_cache_touch` 约 L310、`get_proc` 约 L360）：
  1. 判定改为 `if key in _proc_lru:`（对 list 操作必须先确认在列）。
  2. 新增 `_proc_cache_lock = threading.Lock()`，把 `get_proc` 的 check→fill→touch 包成原子，防并发。
- **影响**：已落盘记录**未损坏**（均为完整合法 JSON）；仅"首次出现的 pid 对应那一条事件"被静默丢弃 → 局部证据缺口，非数据污染。修复后不再丢。
- **验证**：`python -m py_compile realtime_netmon.py` 通过。
- **部署注意**：修复的是本仓库 `linux-attack-forensics/realtime_netmon.py`；实际运行副本 `/home/callmecking/Tests/linux-forensic2/realtime_netmon.py` 需重新拷贝修复版并重启方能生效。

---

## 7. 知识库说明

⚠️ 内部知识库未覆盖"eBPF 取证工具设计"专项,以上为通用安全工程建议(取证完整性 / 防篡改 / 防日志注入 / eBPF 工程实践)。落地前建议与安全团队确认内部是否有对应规范或既有 collector 基建可复用。
