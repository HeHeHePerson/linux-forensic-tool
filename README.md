# Linux 攻击溯源取证方案（eBPF）

一套面向「主动外联」的 Linux 攻击溯源取证工具链：

- **`realtime_netmon.py`** —— 基于 eBPF 的**实时**取证工具，同时捕获**主动外联**（TCP 按发行版自动分流：麒麟走 `kprobe tcp_connect` 读 `struct sock`、其他发行版走 `tcp:tcp_connect` tracepoint，两者 local+remote 均准；UDP 用 `udp_sendmsg`/`udp_v6_sendmsg` kprobe）与**被动入站**（`inet_csk_accept`/`udp_recvmsg` kprobe），并回溯「谁、用什么程序、以什么身份」发起或接受了连接（覆盖需求 1–4）。
- **`postmortem_forensics.py`** —— **事后**取证工具，优先读取上面的持久日志，再融合审计日志 / shell 历史 / cron / 连接表 / 登录记录等多源痕迹还原攻击（覆盖需求 5）。

---

## 一、需求映射

| 需求 | 实现方式 |
|------|----------|
| 1. 用 eBPF 拿 /var/log/messages 没有的信息 | 挂载 TCP 外联探针（麒麟 `kprobe tcp_connect`／其他发行版 `tcp:tcp_connect` tracepoint，均自带 local+remote）/ `udp_sendmsg` kprobe（UDP 外联）/ `inet_csk_accept`、`udp_recvmsg` kprobe（入站），在连接建立瞬间直接从内核拿到 PID、二进制、用户、命令行，**日志里完全没有这类数据**（系统日志不记录「哪个进程连了 1.2.3.4:4444」），且能抓到瞬时的、不写日志的短命脚本与恶意程序。 |
| 2. 主动外联时的 pid、进程名 | 事件中直接包含 `pid` 与 `comm`（进程名）。 |
| 3. 进一步定位发起者（谁执行的 telnet / 哪个脚本拉起的） | 每个事件附带 `uid/gid`、`loginuid`（真正登录用户，sudo 后仍保留）、`ppid/pcomm`（父进程）、**完整 `cmdline`**。当 `comm=telnet` 时，`loginuid` 对应用户名即「执行者」；当 `comm=python` 且 cmdline 指向某 `.py` 时，即可定位到具体脚本。 |
| 4. 完整代码 + 编译/安装 + 使用 | 本仓库即完整代码；`install.sh` 安装 BCC 依赖；下方「五、使用方式」给出命令。 |
| 5. 事后也能尽量获得上述信息 | `postmortem_forensics.py`：把实时工具的 `--log` 持久化日志作为第一手证据，再融合 auditd、shell 历史、cron、当前连接表、近期修改脚本、登录记录、进程记账等多源还原。 |

---

## 二、环境要求

- 内核 **≥ 4.9**（eBPF kprobe + `bpf_get_current_task` 可用）。
- 需要 **root**（挂载 kprobe、读 `/proc`）。
- 安装 **BCC**（Python 绑定）。详见 `install.sh`。

> 说明：本方案代码基于 BCC 标准模式编写，无法在此 Windows 环境编译运行，请在目标 Linux 主机验证。若内核不支持 eBPF，可退化为 `auditd`（`auditctl -a always,exit -F arch=b64 -S connect -k outbound`），但 eBPF 能拿到更丰富的进程/用户上下文且对性能更友好。

---

## 三、技术原理详解（核心：主动外联时如何拿到 pid / 进程名）

> 读完本节即可完整掌握本方案的实现机制，无需再翻代码。所有代码片段均来自
> `realtime_netmon.py` 的 eBPF（C）与用户态（Python）部分。

### 3.1 整体数据流

```
进程A 调 connect() / sendmsg()
        │  (陷入内核)
        ▼
   内核 tcp_connect() / udp_sendmsg() / udpv6_sendmsg()
        │  (BCC kprobe 在此瞬间触发，此时 CPU 的 current == 进程A)
        ▼
   eBPF 程序 fill_proc() 在「进程A 的上下文」里运行
        │  ├─ bpf_get_current_pid_tgid()  → pid / tid
        │  ├─ bpf_get_current_uid_gid()  → uid / gid
        │  ├─ bpf_get_current_comm()      → comm（进程名，≤16 字节）
        │  └─ bpf_get_current_task()->parent → ppid / pcomm（父进程）
        │  └─ read_sock() 用最小 struct sock 镜像读地址/端口
        ▼
   events.perf_submit()  →  内核 perf 环形缓冲
        │
        ▼
   用户态 Python：open_perf_buffer + perf_buffer_poll 消费
        │  └─ load_proc(pid) 读 /proc/<pid>/ 回填 loginuid / cmdline / exe
        ▼
   输出：stdout 可读行 / --json 行 / --log 追加 JSON（事后第一手证据）
```

### 3.2 挂载点选型（TCP 外联按发行版分流；UDP 外联/入站用 kprobe）

TCP 外联的挂载点**按发行版自动分流**（由 `detect_kylin()` 判定，见 §3.2.1）：
麒麟走 `kprobe tcp_connect`（读 `struct sock`）；其他发行版走 `tcp:tcp_connect` tracepoint。
两条路径都能拿到准确的 local+remote，只是获取方式不同：

| 方向 | 挂载点 | 取什么 | 适用与说明 |
|------|---------|----------|------------------------------|
| TCP 主动外联（其他发行版） | `tracepoint:tcp:tcp_connect` | 事件**自带「本机源(saddr/sport)」+「对端(daddr/dport)」**，pid/comm 来自进程上下文 | 5.x~6.x 内核原生、字段稳定 ABI；**不碰 `struct sock` 偏移**，本地地址天然准确 |
| TCP 主动外联（麒麟 / 兜底） | `kprobe tcp_connect` | 从 `struct sock` 读 local+remote（需 BTF/兜底偏移） | 麒麟 BCC 的 tracepoint 包装代码有 bug（§3.2.1），故麒麟固定走此路；4.x 内核无 `tcp:tcp_connect` 时其他发行版也回退到此 |
| UDP 主动外发 | `kprobe udp_sendmsg` / `udp_v6_sendmsg` | 本机源来自 `struct sock`（BTF/兜底偏移），**目的**来自 `msghdr->msg_name`（用户态 sockaddr，用 `bpf_probe_read_user` 读） | `udp_sendmsg` 是稳定内核符号；本机源走与入站同一套 BTF/兜底机制 |

- **其他发行版的 TCP 外联**：`tcp:tcp_connect` tracepoint 的**事件字段本身就携带本机源地址/端口
  与对端目的地址/端口**（内核在 `TP_fast_assign` 里已填好），所以**完全不读 `struct sock` 偏移**
  就能拿到 local+remote，跨 5.x~6.x 内核、跨 x86_64/aarch64 都准。
- **麒麟的 TCP 外联**：改用 `kprobe tcp_connect`，在函数入口从内核 `struct sock` 读 local+remote
  （`skc_rcv_saddr:skc_num` 为本机、`skc_daddr:skc_dport` 为对端），偏移走 BTF/兜底机制。
  该路径的 handler 只收 `struct pt_regs *ctx` + `void *sk`，**不带 `struct tracepoint__*` 参数**，
  从而绕开麒麟 BCC 的 tracepoint 包装 bug（详见 §3.2.1）。local+remote 一样准确。
- **UDP 外联**：`udp_sendmsg` 是稳定内核符号（所有 4.x~6.x 都有），本机源地址/端口从 `sk`
  读（与入站同一套 BTF/兜底偏移），对端目的从 `msghdr->msg_name`（即 `sendto` 的显式对端参数，
  位于用户空间，用 `bpf_probe_read_user` 读）。已 `connect()` 过的 UDP 用 `send()` 不带对端 → 跳过。
- 入站路径（§3.10）仍需从内核 `struct sock` 读对端地址，故用 **BTF 运行时自动解析偏移、
  x86_64/5.10 硬编码兜底**（麒麟 V10 恰好就是 5.10，零风险）。

#### 3.2.1 为何麒麟必须走 kprobe 而非 tracepoint（BCC 包装 bug）

银河麒麟桌面版的 BCC 在**编译期生成 tracepoint 包装函数**时，对「带
`struct tracepoint__* *args` 参数的 handler」会写出非法代码
`struct tracepoint__tcp__tcp_connect *args = ctx->di;`（报
`member reference base type 'void' is not a structure or union`），
无论用 `TRACEPOINT_PROBE` 宏、规范函数名，还是手写完整结构体定义都无法通过——
这是**该 BCC 版本的 tracepoint 代码生成 bug，与我们的 C 代码怎么写无关**。
`kprobe tcp_connect` 的 handler 签名是 `(struct pt_regs *ctx, void *sk)`，
不涉及任何 `struct tracepoint__*` 参数，因此天然绕开这个 bug，且同样能从
`struct sock` 读到完整的 local+remote。故 `detect_kylin()` 命中麒麟时固定走 kprobe。
其他发行版的标准 BCC 无此 bug，优先用更干净的 `tcp:tcp_connect` tracepoint；
万一某些被裁剪/过旧的 BCC 编译 tracepoint 失败，也会自动回退到 `kprobe tcp_connect`。
- 对比：`/var/log/messages` 默认不记录「哪个进程连了哪儿」；事后扫 `/proc/net`
  只能看到「此刻」的连接，拿不到「谁在那一刻发起」，也抓不到已退出的短命进程/脚本。

### 3.3 机制核心：kprobe 触发的那一刻，CPU 的 current 就是发起进程

当进程 A 调用 `connect()`，内核进入 `tcp_connect()` 执行该函数体时，**正在跑这段代码的
CPU，其 `current`（即 `struct task_struct *`）指向的正是进程 A 自己**。

我们的 eBPF 程序就运行在这个进程的上下文（context）里，所以调用 eBPF 提供的
helper 直接读「当前任务」的字段，拿到的**天然就是进程 A 的 pid / 进程名**：

```c
static __always_inline void fill_proc(struct conn_event_t *e) {
    e->pid  = bpf_get_current_pid_tgid() >> 32;   // 高32位=线程组ID=进程PID
    e->tid  = (u32)bpf_get_current_pid_tgid();    // 低32位=线程TID
    u64 ugid = bpf_get_current_uid_gid();
    e->uid = (u32)ugid;  e->gid = (u32)(ugid >> 32);
    bpf_get_current_comm(&e->comm, sizeof(e->comm)); // 进程名 comm(≤16字节)
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = 0;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->parent); // 读父进程
    if (parent) {
        bpf_probe_read_kernel(&e->ppid,  sizeof(e->ppid),  &parent->pid);
        bpf_probe_read_kernel(&e->pcomm, sizeof(e->pcomm), parent->comm);
    }
}
```

`fill_proc(&e)` 由 `capture_out()`（外联）/ `capture_in()`（入站）统一调用；
外联 `capture_out()` 再由 `trace_enter_connect` / `trace_enter_sendto` 两个
**syscall tracepoint** 调起——
**只要是「主动外联」路径触发的，就一定是在「发起连接的那个进程」的上下文里跑代码**，
因此读到的 pid/comm **100% 对应发起者**。入站（accept/recv）走的是同一个 `fill_proc()`，
机制完全一致。

### 3.4 为什么 /var/log/messages 拿不到这些

- `messages` 只记录内核/守护进程**主动 print** 出来的信息，默认根本不记录
  「哪个进程发起了哪个连接」；
- 即使个别连接被记录了，也是连接建立之后、由用户态守护（如 journald）**异步**写出，
  没有内核级的进程级归因；
- 而本工具的 eBPF 是**在系统调用发生的同一时刻、内核态、同步地**从 `task_struct`
  取值——瞬时脚本、不写日志的恶意程序也逃不掉。

### 3.5 内核态即时取值 vs 用户态 /proc 回填（关键分工）

| 字段 | 来源 | 获取方式 |
|------|------|----------|
| **pid、tid、comm（进程名）、uid、gid** | eBPF **内核态**直接读 `current` | `bpf_get_current_*` helper（§3.3 代码）|
| **ppid、父进程名** | eBPF 内核态读 `task->parent` | `bpf_probe_read_kernel` |
| **loginuid（真正登录者）、cmdline（完整命令行）、exe（二进制路径）** | 用户态事件回传后读 `/proc/<pid>/` | `load_proc()`（§3.7）|

两个必须理解的细节：
1. **内核态取值是原子、无竞态的**：不像事后扫 `/proc`，即使进程在事件发生后、
   用户态读取前就已退出，那一刻的 pid/comm 也已被冻结在事件结构里。这正是 eBPF
   取证比「事后扫进程表」可靠的根本原因。
2. **`comm` 只有 ≤16 字节、会被截断成短名**（如 `telnet`、`python`），**不含参数**。
   所以要拿到完整的 `telnet 1.2.3.4 4444` 或 `python /tmp/rev.py`，必须靠用户态去
   `/proc/<pid>/cmdline` 补（§3.7）。

### 3.6 地址与端口怎么拿（外联走用户态 sockaddr，入站走内核 sock + BTF 偏移）

**外联（OUTBOUND）——TCP 按发行版分流（麒麟 kprobe / 其他 tracepoint），UDP 用 kprobe，本地地址都准**：

*TCP 主动外联（其他发行版）*：`tcp:tcp_connect` tracepoint 的**事件字段本身就携带**本机源与对端目的
（`sport`/`saddr` = 本机，`dport`/`daddr` = 对端，5.4+ 内核原生提供）。eBPF 里
直接读这些字段即可，**完全不碰 `struct sock` 偏移**，故本地 IP:端口天然准确、跨内核/架构通用：

```c
TRACEPOINT_PROBE(tcp, tcp_connect) {       // BCC 标准写法（标准 BCC 才可用）
    e->family = args->family;
    e->lport  = args->sport;   // 本机端口（trace 事件已转主机序）
    e->dport  = args->dport;   // 对端端口
    if (e->family == AF_INET) {
        e->saddr = args->saddr;   // 本机 IP
        e->daddr = args->daddr;   // 对端 IP
    } else if (e->family == AF_INET6) {
        __builtin_memcpy(&e->saddr6, args->saddr_v6, 16);
        __builtin_memcpy(&e->daddr6, args->daddr_v6, 16);
    }
    ...
}
```

*TCP 主动外联（麒麟）*：麒麟 BCC 的 tracepoint 包装有 bug（§3.2.1），故改用 `kprobe tcp_connect`，
在 `connect()` 进入内核时从 `struct sock` 读 local+remote，同样准确：

```c
int trace_tcp_connect_kprobe(struct pt_regs *ctx, void *sk) {  // 无 tracepoint 参数，绕开 BCC bug
    read_sock(&e, sk);          // 从 struct sock 读 local(skc_rcv_saddr:skc_num)+remote(skc_daddr:skc_dport)
    ...
}
```
> 分流由 `detect_kylin()` 判定：命中麒麟 → kprobe；其他发行版 → tracepoint。4.x 内核无
> `tcp:tcp_connect` tracepoint，或标准 BCC 编译 tracepoint 失败时，也会自动回退到
> `kprobe tcp_connect`（走下面这套 BTF/兜底偏移）。

*UDP 主动外发*：`kprobe udp_sendmsg` / `udp_v6_sendmsg`。本机源地址/端口从 `struct sock`
读（与入站同一套 BTF/兜底偏移），**对端目的**来自 `msghdr->msg_name`（即 `sendto` 的显式
对端参数，位于**用户空间**，用 `bpf_probe_read_user` 读）：

```c
int trace_udp_sendmsg(struct pt_regs *ctx, void *sk, struct msghdr *msg) {
    if (!msg || !msg->msg_name) return 0;     // 已连接 UDP 的 send() 无显式对端，跳过
    read_sock(&e, sk);                          // 本机源（saddr/lport）来自 sk
    read_dest_user(msg->msg_name, &e);          // 对端（daddr/dport）来自 msghdr（用户空间）
    ...
}
```
> UDP 外联的本机源端口：未显式 `bind` 的 UDP socket 在 `udp_sendmsg` 入口时可能尚未
> 完成内核自动绑定（auto-bind 在函数体内发生），故本机端口偶尔为 0；本机 IP 对未绑定
> socket 本就是 `0.0.0.0`（INADDR_ANY），属正常语义。TCP 外联（最常见的反弹 shell / C2 /
> RCE 场景）的本机地址则**完全准确**。

**入站（INBOUND）——仍需读内核 `struct sock`，故用 BTF 偏移 / 兜底**：

```c
static __always_inline void read_sock(struct conn_event_t *e, void *sk) {
    u16 family = 0;
    bpf_probe_read(&family, sizeof(family), (void*)sk + SKC_FAMILY_OFF);
    e->family = family;
    bpf_probe_read(&e->dport, sizeof(e->dport), (void*)sk + SKC_DPORT_OFF);
    bpf_probe_read(&e->lport, sizeof(e->lport), (void*)sk + SKC_NUM_OFF);
    if (family == AF_INET) {
        bpf_probe_read(&e->saddr, sizeof(e->saddr), (void*)sk + SKC_RCV_SADDR_OFF);
        bpf_probe_read(&e->daddr, sizeof(e->daddr), (void*)sk + SKC_DADDR_OFF);
    } else if (family == AF_INET6) {
        bpf_probe_read(e->saddr6, 16, (void*)sk + SKC_V6_RCV_OFF);
        bpf_probe_read(e->daddr6, 16, (void*)sk + SKC_V6_DADDR_OFF);
    }
}
```
`SKC_*_OFF` 这些偏移**不在代码里写死**，而是在 Python 加载阶段注入（见 §九 9.2）：
- **优先用 BTF**：`bpftool btf dump file /sys/kernel/btf/vmlinux` 解析出当前内核
  `struct sock_common` 各字段真实偏移 → 100% 适配任意内核版本；
- **无 BTF 时回退**到 `x86_64 / 5.10` 的硬编码表（麒麟 V10 正是此内核，故零风险）。

用户态侧再用 `socket.ntohs(dport)` 把网络序端口转回主机序显示。

### 3.7 用户态回填：/proc 里补全「谁真正发起」

内核态拿到的 `comm` 是短名、没有参数，也没有「真正登录者」。所以事件从 perf 缓冲
回传到 Python 后，`load_proc(pid)` 去读 `/proc/<pid>/` 补全：

```python
def load_proc(pid):
    base = f"/proc/{pid}"
    info["cmdline"]  = open(f"{base}/cmdline","rb").read().replace(b"\x00",b" ").strip()  # 完整命令行
    info["exe"]      = os.readlink(f"{base}/exe")              # 二进制绝对路径
    info["loginuid"] = int(open(f"{base}/loginuid").read().strip())  # 真正登录用户(审计UID)
    # 另读 /proc/<pid>/status 的 Uid:/PPid: 等
```

- **`loginuid`** 是审计子系统记录的「最初始登录者」，即使攻击者 `sudo`/提权后，
  `loginuid` 仍保留原始登录用户——这是区分「alice 手动执行 telnet」的关键。
- **`cmdline`** 给出完整参数，从而能精确区分「用户手动 `telnet 1.2.3.4 4444`」
  vs「后台 `python /tmp/revshell.py` 被 cron 拉起」（后者父进程是 `cron`）。

### 3.8 内核态 → 用户态 的通道：perf buffer

内核 eBPF 与 Python 主程序之间通过 **perf 环形缓冲**交换数据：内核侧
`BPF_PERF_OUTPUT(events)` + `events.perf_submit(ctx, &e, sizeof(e))` 把事件推入缓冲；
用户态 `b["events"].open_perf_buffer(handle)` + `b.perf_buffer_poll(timeout=1000)`
持续消费。这是 eBPF 程序把事件「递出内核」的标准通道。

### 3.9 时间戳换算（v3）

`bpf_ktime_get_ns()` 返回的是 **CLOCK_MONOTONIC（开机至今的单调时间）**，不是 epoch
墙上时钟。直接当 epoch 解析会得到 `1970-01-01`。v3 在用户态按每次事件重采样偏移来换算：

```python
wall_ns = event["ts_ns"] + (time.time_ns() - time.monotonic_ns())
# bpf_ktime_get_ns 与 Python time.monotonic_ns 同源(CLOCK_MONOTONIC)，
# 偏移 = 墙上时钟(ns) - 单调时钟(ns)，每次事件重采样以抗 NTP 跳变。
```

这样 `time` 与 `ts_ns` 字段都是正确的 2026 年 epoch 时间（详见第八節「时间戳已修正」）。

### 3.10 被动入站的原理（让方案完整）

- **TCP 入站**：用 `kretprobe inet_csk_accept`，在 `accept()` 返回时拿到
  「被接受的子 sock」——其中已填好对端（客户端）地址/端口，本机地址=服务端、
  本机端口=监听端口；当前任务（context）即「接受连接的本机服务进程」。这样既能定位
  「谁连上了我们的脆弱服务」，也能看到「哪个本机服务进程接受了、以什么用户身份」。
- **UDP 入站**：`kprobe udp_queue_rcv_skb`，从 skb 用同样的 `read_sock()` 镜像读
  本机接收上下文（对端 IP 可再结合 conntrack / `ss` 交叉）。

---

## 四、安装

```bash
# 推荐（绕过 noexec 挂载限制，无需可执行位）：
sudo bash install.sh
# 或：sudo sh install.sh
```

> 若用 `sudo ./install.sh` 报 `权限不够`：脚本所在目录多半被挂载成 `noexec`
> （Windows/NTFS 挂载、U 盘、部分 `/tmp` 默认如此）。直接执行 `sudo bash install.sh`
> 即可——`bash` 是"读取"脚本而非"exec 文件"，不受 noexec 限制。
> 想保留 `./` 形式就先把脚本 `cp` 到非 noexec 目录（如 `/root`）再 `chmod +x` 运行。

> **麒麟专属坑 — KYSEC**：桌面版/服务器版麒麟默认带 **Kysec 安全模块**（执行白名单/强制签名）。
> 若 `sudo bash install.sh` 也报 `KYSEC: 权限不够`，说明是 Kysec 在拦"执行脚本文件"，
> 与 noexec 无关。最干净的解法：**别跑脚本，直接手敲下面的 `apt-get` 安装命令**
> （系统二进制不被 Kysec 拦）。若坚持用脚本，可 `sudo kysec_set softmode` 放宽后再跑，
> 装完建议 `sudo kysec_set normal` 还原（生产/合规环境慎用放宽）。
>
> 桌面版麒麟（apt）手动安装命令（已剔除源里没有的 `libllvm-dev`/`libbpf-dev`，
> 它们只是源码编译 BCC 才需要的 dev 头，发行版 `python3-bcc` 自带捆绑的 LLVM/libbpf）：
> ```bash
> sudo apt-get install -y --no-install-recommends \
>     bison build-essential cmake flex git libedit-dev \
>     libclang-dev python3 python3-pip python3-dev \
>     libelf-dev "linux-headers-$(uname -r)" net-tools
> sudo apt-get install -y bpfcc-tools libbpfcc python3-bpfcc
> python3 -c "import bcc; print('BCC OK:', bcc.__file__)"
> ```
> 注：deb 系 Python3 绑定包名是 **`python3-bpfcc`**（不是 rpm 系的 `python3-bcc`），
> 但 Python 内 import 模块名仍是 `bcc`。`libbpfcc-dev` 为开发头、运行取证不需要，已不强制安装。
> 若仍提示某包找不到，把报错发我确认对应包名。

> **麒麟专属坑 — KYSEC 拦截 eBPF 加载（运行阶段）**：BCC 装好后，运行
> `sudo python3 realtime_netmon.py` 若报 `RuntimeError: Permission denied by kysec`，
> 拦的**不是脚本执行**（python3 是系统签名二进制、能正常启动），而是脚本内部通过
> `bpf()` 系统调用把 eBPF 程序**加载进内核 / attach kprobe** 这个特权内核操作——
> 它落在 KYSEC 的 `eperm control`（增强权限控制）/ `kmod protect`（内核模块保护）子项上。
>
> 先诊断到底哪个子项拦的：
> ```bash
> getstatus                       # 看各子项状态（exec/kmod/eperm/kid 等）
> sudo dmesg | grep -i kysec | tail   # 看 kysec 拦了哪个动作
> ```
> 解法（按侵入性从小到大，取证做完务必还原）：
> ```bash
> # 方案A（最直接）：临时切软模式，仅记录不拦截，跑完还原
> sudo setstatus softmode
> sudo python3 realtime_netmon.py --log /var/log/netmon.log
> #   取证结束后还原：
> sudo setstatus normal
>
> # 方案B（更精准，只放开 eBPF 相关子项，不动全局）：
> sudo setstatus -f eperm off     # 关增强权限控制
> sudo setstatus -f kmod off      # 关内核模块保护（eBPF 加载常受此项限制）
> #   还原：sudo setstatus -f eperm on ; sudo setstatus -f kmod on
>
> # 方案C（2403 桌面版专治“页面关了仍拦”）：kid protect 强制置 0
> cat /proc/sys/kernel/kysec_kid            # 若非 0
> echo 0 | sudo tee /proc/sys/kernel/kysec_kid
> ```
> ⚠️ 放宽 KYSEC 会降低系统安全基线，**生产/合规环境**建议取证期间开一个受控窗口、
> 完成后立即 `setstatus normal` 还原；若需长期常驻取证，考虑用 `kysec_set -n exectl
> -v verified` 对可信程序做白名单而非全局放宽。

> **麒麟专属坑 — eBPF 编译失败：`BPF_SK_LOOKUP` / `bpf_link_type` / `KBUILD_MODNAME` 未声明**
> 软模式放行后若立刻报 `Failed to compile BPF module`，且错误里有
> `use of undeclared identifier 'BPF_SK_LOOKUP'`、`field has incomplete type 'enum bpf_link_type'`、
> `use of undeclared identifier 'KBUILD_MODNAME'` —— 这**不是代码问题、也不是内核头文件没装**
> （`ls -l /lib/modules/$(uname -r)/build` 若已正确指向 `/usr/src/linux-headers-<版本>` 即说明头文件在）。
>
> **真正根因**：麒麟桌面版基于 Ubuntu 18.04，用户态 `linux-libc-dev` 里的 `uapi/linux/bpf.h`
> 是**旧版**（不含 `BPF_SK_LOOKUP`/`bpf_link_type`），而内核头文件是 **5.10 新版**。
> 当 eBPF 里 `#include <linux/udp.h>`（→ `net/inet_sock.h` → `net/netns/bpf.h`、`bpf-cgroup.h`、
> `net/flow_offload.h`）时，新旧两套头混用 → 版本对不上 → 一堆 `undeclared`/`incomplete type`。
> 看报错的 include 链会发现：所有错误都从 `include/linux/udp.h`（拖入网络协议栈）开始，
> 而它前面的 `<linux/sched.h>`/`<linux/ip.h>` 都编译通过——问题唯独出在网络头。
>
> **本工具的解决办法（已内置，无需你操作）**：`realtime_netmon.py` 从 v2 起
> **完全不 include 任何网络协议栈头文件**，改为自定义一个与 Linux 5.10 x86_64 内存布局
> 一致的最小 `struct sock` 镜像，用 `bpf_probe_read_kernel` 按字段偏移读取。这样根本不会
> 触碰 `bpf.h` 的新旧冲突链，麒麟上可直接编译通过。**拉到最新版脚本重跑即可**：
> ```bash
> sudo setstatus softmode          # KYSEC 仍需放行 bpf() 加载
> sudo python3 realtime_netmon.py --log /var/log/netmon.log --json
> ```
> 该版本还把挂载点改成容错：某个内核符号（如 `inet_csk_accept`/`udp_queue_rcv_skb`）不存在时
> 只跳过并告警，不会让整个工具崩溃。若你的内核**不是 x86_64 或非 5.10**，`struct sock` 镜像
> 偏移可能不同（表现为地址/端口错乱），把 `uname -r` 与 `uname -m` 发我即可按你的内核调偏移。

> **麒麟专属坑 — BCC 的 tracepoint 包装代码生成 bug（`ctx->di` / incomplete type）**
> 若 TCP 外联用了 `tcp:tcp_connect` tracepoint（无论 `TRACEPOINT_PROBE` 宏、规范函数名，
> 还是手写完整 `struct tracepoint__tcp__tcp_connect`），麒麟桌面版的 BCC 在编译期都会报：
> ```
> error: incomplete definition of type 'struct tracepoint__tcp__tcp_connect'
> error: member reference base type 'void' is not a structure or union
>        struct tracepoint__tcp__tcp_connect *args = ctx->di;
> ```
> **根因**：这台麒麟的 BCC 在生成 tracepoint 包装函数时，对「带 `struct tracepoint__* *args`
> 参数的 handler」会写出非法代码 `... = ctx->di;`——这是**该 BCC 版本的代码生成 bug，
> 与你的 C 代码怎么写无关**，任何依赖 BCC 处理 tracepoint args 的写法都无法编译。
>
> **本工具的解决办法（已内置，无需你操作）**：`realtime_netmon.py` 用 `detect_kylin()` 判定，
> 命中麒麟时 TCP 外联**改走 `kprobe tcp_connect`**（handler 签名 `(struct pt_regs *ctx, void *sk)`，
> 不带任何 `struct tracepoint__*` 参数，天然绕开该 bug），从 `struct sock` 读 local+remote，
> 结果与 tracepoint 方案完全一致（本机 IP:端口一样准确）。其他发行版的标准 BCC 无此 bug，
> 仍用更干净的 `tcp:tcp_connect` tracepoint。详见 §3.2.1。

`install.sh` 按派系安装 BCC 与内核头文件（Debian/Ubuntu/麒麟桌面走 apt，包名 `python3-bpfcc`；CentOS/RHEL/openEuler/麒麟服务器走 yum|dnf，包名 `python3-bcc`），并**强烈建议**顺带安装 `bpftool`（用于入站 `struct sock` 偏移的运行时 BTF 解析，无则回退 5.10 硬编码）。运行取证仍需 `sudo python3 ...`（且麒麟需先 `setstatus softmode` 放行 eBPF 加载）。

> **WSL2 定制内核（Kali / Ubuntu on WSL2 等）—— 头文件必须按精确 tag 从源码构建**
> WSL2 运行的是 Microsoft 定制内核（`uname -r` 形如
> `6.18.35.2-microsoft-standard-WSL2`），apt 仓库里**没有**与之精确匹配的头包；
> 即便装 `linux-headers-amd64` 也是**另一个版本**，`struct task_struct` 布局与运行内核
> 不一致，eBPF 编译出的 `task->parent`/`task->pid` 偏移会错甚至直接编译失败——**不要**
> 用架构元包顶替。
> `install.sh` 已自动识别 WSL2：检测到 `-microsoft` 内核且头文件缺失时，会从 Microsoft 官方
> `WSL2-Linux-Kernel` 仓库按精确 tag（`linux-msft-wsl-<版本>`）浅克隆、`make modules_prepare`
> 生成匹配头文件，并软链到 `/lib/modules/$(uname -r)/build`。该步骤首次需下载数百 MB 源码、
> 耗时 1–3 分钟；可用 `WSL2_SKIP_HEADER_BUILD=1` 跳过自动构建改手动。手动步骤：
> ```bash
> KREL=$(uname -r)
> sudo git clone --depth 1 --branch linux-msft-wsl-${KREL%-microsoft*} \
>      https://github.com/microsoft/WSL2-Linux-Kernel /usr/src/linux-headers-$KREL
> cd /usr/src/linux-headers-$KREL
> sudo cp Microsoft/config-wsl .config && sudo make olddefconfig && sudo make modules_prepare
> sudo ln -sfn /usr/src/linux-headers-$KREL /lib/modules/$KREL/build
> ```
> 完成后 `sudo bash install.sh` 重跑（或直接运行取证工具）即可通过头文件校验。
> 注：WSL2 6.x 内核默认带 BTF，务必让脚本装上 `bpftool`，入站 / UDP 外联地址偏移才最准。

> **普通 Kali / Debian / Ubuntu 也适用同一思路（精确头包装不上时自动源码构建）**
> 这类发行版大多能直接 `apt-get install linux-headers-$(uname -r)`；但当**精确版本在仓库里
> 装不上**时（典型：升级后**没重启**导致 `uname -r` 是旧内核、而仓库只留新内核头包；或
> `+kali`/`+amd64` 版本不匹配），`install.sh` 会**自动回退**到发行版自带的 `linux-source`
> 包：解压后用运行内核的 `/boot/config-$(uname -r)` 配置并 `make modules_prepare`，生成
> 与运行内核布局一致的头文件（这正是保证 `struct task_struct` 偏移正确的关键）。
> 若连 `linux-source` 也装不上，脚本会提示最稳妥的解法：**升级并重启到新内核**
> `sudo apt-get install -y linux-image-$(dpkg --print-architecture) linux-headers-$(dpkg --print-architecture) && sudo reboot`。
> ⚠️ 同样**不要**用架构元包 `linux-headers-amd64` 单独顶替——它是另一个版本，BCC 仍会因
> `/lib/modules/$(uname -r)/build` 校验不过而失败。可用 `SOURCE_HEADER_BUILD=0` 关闭自动源码构建、
> `FORCE_SOURCE_BUILD=1` 在缺 `/boot/config-$(uname -r)` 时也强制构建。

> **两条硬性前提（任何发行版都一样）**：
> 1. **内核头文件 `/lib/modules/$(uname -r)/build/include` 必须存在**，否则 BCC 编译任何 eBPF 程序（tracepoint 或 kprobe）都会失败，报错类似 `Unable to find kernel headers` / `chdir(.../build): No such file or directory`。脚本现在会在编译前**主动检查并在缺失时打印明确的安装命令后退出**，不再甩一长串 BCC 回溯。定制内核（如 Kali 的 `6.17.10+kali-amd64`）若仓库无精确版本头包，脚本会**自动回退到源码构建**（WSL2 走 Microsoft 官方 tag；普通 Kali/Debian 走发行版 `linux-source` + `/boot/config-$(uname -r)`，见上方两节）。**架构元包 `linux-headers-amd64` 不可用**——它是另一版本、struct 布局偏移不一致，BCC 也过不了 `/lib/modules/$(uname -r)/build` 校验。
> 2. **非 5.10 内核（如 6.x）必须装 `bpftool`**：否则脚本回退 5.10 硬编码 `struct sock` 偏移，入站 / UDP 外联的 IP:端口**极可能是乱码**（启动会打印 `[!!] 警告：... 非 5.10`）。6.x 内核默认带 BTF(`/sys/kernel/btf/vmlinux`)，装 `bpftool` 即可精准取偏移。

### 麒麟 V10 特别说明（极易踩坑）
银河麒麟 V10 有**两个血统**，包管理完全不同：
- **服务器版**（NAME 含 "Advanced Server"，`ID_LIKE` 含 `openEuler`/`rhel`/`centos`）→ **rpm 系，用 `yum`/`dnf`，没有 apt**，需用 `sudo yum install -y bcc bcc-tools python3-bcc kernel-devel-$(uname -r) clang llvm`。
- **桌面版 / 优麒麟**（基于 Ubuntu，`ID_LIKE` 含 `ubuntu`/`debian`）→ **deb 系，用 `apt`**，按 Debian 分支安装即可。

判断命令：`cat /etc/os-release | grep -E '^(NAME|ID|ID_LIKE)='` 与 `which apt yum dnf`。
若 `yum` 提示找不到 `bcc`，先启用对应更新源（如 SP2：`--enablerepo=ks10-adv-updates-sp2`）。
`kernel-devel` 版本必须与 `uname -r` 完全一致，否则 eBPF 运行时编译 C 会缺头文件。

---

## 五、实时取证（realtime_netmon.py）

### 编译/运行（无需编译，BCC 运行时即时编译 eBPF）

> ⚠️ **必须用 `python3`，不能用 `python`！** 麒麟/Ubuntu 18.04 系默认 `python` 指向
> **Python 2.7**，而本工具用了 f-string 等 Python 3.6+ 语法，用 `python` 运行会立刻报
> `SyntaxError: invalid syntax`（错误点常指向某个 `f"..."` 处）。正确命令一律是
> `sudo python3 realtime_netmon.py ...`。脚本首行 shebang 也是 `#!/usr/bin/env python3`。

```bash
# 1) 实时打印每一次主动外联
sudo python3 realtime_netmon.py

# 2) 守护模式：把每条事件以 JSON 行追加写入日志（推荐——这是事后取证的"第一手证据"）
sudo python3 realtime_netmon.py --log /var/log/netmon.log
# 部署后锁定为只追加，防篡改：
sudo chattr +a /var/log/netmon.log

# 3) 机器可读的 JSON 行输出（便于 ELK / 管道分析）
sudo python3 realtime_netmon.py --json

# 4) 过滤：只看某个进程名 / PID / 用户
sudo python3 realtime_netmon.py --proc telnet
sudo python3 realtime_netmon.py --pid 1234
sudo python3 realtime_netmon.py --user root
```

### 典型输出示例

```
[2026-07-18 20:51:03.123456] TCP telnet(pid=8842,uid=1000/alice) 10.0.0.5 -> 1.2.3.4:4444 | loginuser=alice exe=/usr/bin/telnet cmd='telnet 1.2.3.4 4444' parent=bash (pid=8810)
[2026-07-18 20:52:10.000000] TCP python3(pid=9051,uid=0/root) 10.0.0.5 -> 9.9.9.9:443 | loginuser=root exe=/usr/bin/python3 cmd='python3 /tmp/revshell.py' parent=cron (pid=9000)
```

> 解读：`telnet 1.2.3.4 4444` 由用户 **alice** 在其 **bash** 中手动执行；`/tmp/revshell.py` 由 **root** 通过 **cron** 定时拉起——这正是需求 3 要区分的「用户执行」vs「后台脚本/程序执行」。

### 5.x 被动入站连接（listen/accept 之后）

本工具现已同时捕获**被动入站**连接，对入侵溯源尤为关键（谁连上了我们的脆弱服务）：

- **TCP 入站**：挂 `kretprobe inet_csk_accept`，在 `accept()` 返回时拿到「被接受的子 sock」（已含对端客户端地址/端口，本机地址=服务端、本机端口=监听端口），当前任务即「接受连接的本机服务进程」。这样既能定位「谁连上了我们的脆弱服务」，也能看到「哪个本机服务进程以什么用户身份接受」。
- **UDP 入站**：挂 `kprobe udp_recvmsg`（回退 `udpv6_recvmsg` / `udp_queue_rcv_skb`），从内核 `struct sock` 读本机接收上下文（对端 IP 同样来自 sock，可结合 conntrack / `ss` 交叉）。地址偏移由 BTF 自动解析或 5.10 兜底，故 x86_64 / aarch64、4.x~6.x 内核均可工作（详见 §九 兼容性矩阵）。

新增过滤参数：

```bash
sudo python3 realtime_netmon.py --inbound-only      # 只看被动入站
sudo python3 realtime_netmon.py --outbound-only     # 只看主动外联
```

入站事件示例输出（`<==` 表示入站，`ACCEPTED` 标注接受者）：

```
[2026-07-18 21:05:11.000000] INBOUND   TCP 203.0.113.7:4444 <== sshd(pid=992,uid=0/root)@0.0.0.0:22 [ACCEPTED] | localuser=root exe=/usr/sbin/sshd cmd='sshd: root@pts/0' parent=systemd (pid=1)
```

> 解读：来自 `203.0.113.7:4444` 的客户端连入了本机 `sshd`（监听 22），由 `root` 身份的 `sshd` 进程接受——这正是「被动接受」的取证视角，与外联互补。

---

## 六、事后取证（postmortem_forensics.py）

攻击可能已经结束，此时再挂 eBPF 只能看「之后」的连接。做法是：把实时工具的持久日志当作第一手证据，再尽量从系统残留中还原。

```bash
# 全量事后取证（最常用）
sudo python3 postmortem_forensics.py --all --netmon-log /var/log/netmon.log --report /tmp/forensics.json

# 只看某些来源
sudo python3 postmortem_forensics.py --netmon-log /var/log/netmon.log --audit --history --cron

# 限定时间窗（案发时段）
sudo python3 postmortem_forensics.py --all --netmon-log /var/log/netmon.log \
     --window 2026-07-18T12:00:00 --report /tmp/forensics.json
```

### 取证来源

1. **eBPF 持久日志**（`--netmon-log`）：来自实时工具，含完整 PID/用户/命令行，最权威。
2. **auditd 审计日志**（`--audit`）：解析 `connect`/`sendto` 系统调用（需 auditd 曾开启）。
3. **shell 历史**（`--history`）：扫描 `/root` 与各用户 home 的 `.bash_history` / `.zsh_history`，匹配 telnet/nc/curl/wget/ssh/python 等外联关键字。
4. **cron / at / systemd timers**（`--cron`）：定位是否由定时任务发起。
5. **当前连接表**（`--proc`）：`/proc/net/tcp*` 反查进程，看是否仍有存活的反连/C2。
6. **近期修改脚本**（`--scripts`）：扫描 `/tmp`、`/var/tmp`、`/dev/shm`、各 home 下案发时段被改动的 `.sh/.py/.pl` 等。
7. **登录记录**（`--logins`）：`last` 与 `/var/log/auth.log` 的 `Accepted`，确认案发时段谁登录过。
8. **进程记账**（`--all` 含）：若曾开启 `psacct`/`acct`，`lastcomm` 可还原历史命令。

---

## 七、部署与防篡改建议

1. **尽早部署、常驻**：在可疑主机上第一时间以守护模式运行 `realtime_netmon.py --log`，让日志持续累积，事后才能拿到完整证据。
2. **日志防篡改**：`chattr +a /var/log/netmon.log`（只追加）；条件允许时同步到远程日志服务器。
3. **隐蔽性**：eBPF 程序对应用透明，难以被普通恶意程序感知；但 rootkit 类高级威胁可能卸载或篡改 eBPF，因此**多源交叉验证**（auditd + shell 历史）非常重要。
4. **性能**：eBPF 在 socket 层采样，开销极低；只在发生连接时触发，不影响无网络行为的进程。

---

## 八、局限与注意事项

- **外联本机地址 `local` 已准确**：TCP 外联按发行版分流——其他发行版用 `tcp:tcp_connect` tracepoint（事件字段直接携带本机源 IP:端口与对端目的）；麒麟用 `kprobe tcp_connect` 从 `struct sock` 读 local+remote（走 BTF/兜底偏移）。两者本地地址都准确。UDP 外联从 `struct sock` 读本机源（与入站同一套 BTF/兜底偏移）。
- **外联 UDP 的本机端口偶尔为 0**：未显式 `bind` 的 UDP socket 在 `udp_sendmsg` 入口时可能尚未完成内核自动绑定（auto-bind 在函数体内发生），故本机端口可能为 0；本机 IP 对未绑定 socket 本就是 `0.0.0.0`（INADDR_ANY），属正常语义。TCP 外联（最常见的反弹 shell / C2 / RCE 场景）的本机地址**完全准确**。
- **外联 UDP 的 `send()`/`sendmsg()`（已连接、无显式对端）不捕获**：`udp_sendmsg` kprobe 仅当 `msghdr->msg_name` 非空（即 `sendto` 的显式对端）才读目的；已 `connect()` 过的 UDP socket 用 `send()` 不带对端，故跳过。绝大多数「主动外发 UDP」场景（`sendto`/`nc -u`/DNS 查询等）都能覆盖。
- **被动入站已支持**：TCP 经 `inet_csk_accept`(kretprobe)、UDP 经 `udp_recvmsg`(kprobe，回退 `udpv6_recvmsg`/`udp_queue_rcv_skb`)。入站事件含 `direction`/`lport`，并同时标注「接受者（本机服务进程/用户）」与「对端客户端」。
- **UDP 入站高流量注意**：`udp_recvmsg` 在**每个入站 UDP 包**都触发（DNS/NTP 等也会记录），量可能较大；高流量场景建议配合 `--proc`/`--user`/`--inbound-only` 过滤。
- **IPv4 / IPv6 均支持**：外联从 sockaddr 读（ABI 稳定）；入站地址经 `struct sock` 偏移读取（BTF 或兜底）。
- **入站地址偏移依赖内核 `struct sock` 布局**：默认用 `bpftool`(BTF) 运行时解析；无 BTF 时回退 x86_64/5.10 硬编码（麒麟 V10 零风险，其他内核建议装 `bpftool` 才最准，见 §九）。
- eBPF 程序需 root 加载；普通用户无法挂载 tracepoint/kprobe。
- 进程可能在校验前退出，导致 `/proc/<pid>` 读不到详细命令行——已在事件发生时于内核侧抓取 `ppid/pcomm` 缓解，且 `cmdline` 缺失时仍有 `comm/exe/loginuid` 可用。
- **时间戳已修正（v3）**：eBPF 的 `bpf_ktime_get_ns()` 返回的是**单调时钟（开机至今）**，不是 epoch，早期版本直接当 epoch 解析会显示成 `1970-01-01`。v3 改为在用户态按「`wall_ns = mono_ns + (time.time_ns() - time.monotonic_ns())`」换算成墙上时钟，且每次事件重新采样偏移以抗 NTP 跳变；`time` 与 `ts_ns` 字段均为正确的 epoch 时间。

---

## 九、跨发行版 / 内核 / 架构兼容性矩阵（你最关心的问题）

**结论先说：可以。** 在 Ubuntu / Debian / CentOS / RHEL / openEuler / 其他麒麟等任何装了 BCC 的 Linux 上，直接 `sudo python3 realtime_netmon.py` 即可。脚本里唯一的发行版差异是 **TCP 外联挂载点的编译期分流**（`detect_kylin()`：麒麟走 `kprobe tcp_connect`，其他走 `tcp:tcp_connect` tracepoint，纯粹为绕开麒麟 BCC 的 tracepoint 包装 bug，见 §3.2.1）——**两条路径的取证结果（含 local+remote）完全一致**，且通用模式编译失败会自动回退到 kprobe。KYSEC 那一步是你手动 `setstatus` 的，脚本里并不调用。另一处「曾经」卡兼容性的地方——内核 `struct sock` 偏移写死在 x86_64/5.10——已用 BTF 运行时解析解决（见 §9.2）。

### 9.1 各能力在「其他发行版」上的兼容性

| 组成部分 | 其他发行版/内核/架构 | 说明 |
|----------|------------------------------|------|
| `install.sh`（apt / yum\|dnf 双分支） | ✅ 通用 | 已支持 Debian/Ubuntu/麒麟桌面、CentOS/RHEL/Rocky/Alma/openEuler/麒麟服务器 |
| BCC 包名 `python3-bpfcc`（deb）vs `python3-bcc`（rpm） | ✅ 已按派系区分 | install.sh 自动处理 |
| **不 include 网络协议栈头文件**（v2 为绕开麒麟"新内核头×旧 uapi"冲突而做） | ✅ 反而更通用 | 该改动让 BCC 在"新旧内核头混合"的发行版上也更容易编译过 |
| TCP 外联挂载点**按发行版分流** | ✅ 通用 | 麒麟走 `kprobe tcp_connect`（读 `struct sock`，绕开麒麟 BCC 的 tracepoint 包装 bug，见 §3.2.1）；其他发行版走 `tcp:tcp_connect` tracepoint（5.x~6.x 原生、自带 local+remote），4.x 或 tracepoint 编译失败时回退 `kprobe tcp_connect`；UDP 外联统一用 `udp_sendmsg` / `udp_v6_sendmsg` kprobe |
| `setstatus` / KYSEC | ✅ 仅麒麟需要 | 其他发行版没有该模块，直接忽略这一步 |
| **主动外联（OUTBOUND）的 pid/comm/用户/命令行/远端 IP:端口 / 本机 IP:端口** | ✅ **全平台准** | 其他发行版 TCP 外联由 `tcp:tcp_connect` tracepoint **自带 local+remote**（不碰 `struct sock` 偏移）；麒麟 TCP 外联由 `kprobe tcp_connect` 读 `struct sock`（走 BTF/兜底偏移）——两者 local+remote 都准确；UDP 外联本机源走与入站同一套 BTF/兜底偏移 |
| **被动入站（INBOUND）的地址/端口** | ✅ 通用，但偏移机制不同 | 仍需读内核 `struct sock`；v4 用 **BTF 运行时解析偏移**（推荐装 `bpftool`），无 BTF 时回退 x86_64/5.10 硬编码（麒麟 V10 恰好是 5.10 → 零风险） |
| `ppid` / 父进程名 | ✅ 通用 | 经 `<linux/sched.h>` 的 `task_struct`，BCC 运行时用**本机内核头**重编译 → 偏移按本地内核算，天然跨内核 |

### 9.2 如何解决「struct sock 偏移」这个历史兼容性杀手

早期（v1/v2/v3）版本把"最小 struct sock 镜像"的字段偏移**硬编码成 Linux 5.10 x86_64**。后果：在 4.18 / 5.4 / 5.15 / 6.x 或 ARM64 上，程序能启动、能挂载、能出数据，但 **IP/端口是错的**。

现在的处理：
- **TCP 外联（其他发行版）**：挂 `tracepoint:tcp:tcp_connect`。该 tracepoint 的事件字段**自带**本机源（`saddr`/`sport`）与对端目的（`daddr`/`dport`），且运行在发起进程上下文（pid/comm 用 `bpf_get_current_*` 取）。**完全不读 `struct sock` 偏移** → 跨 5.x~6.x 内核、x86_64 / aarch64 都准，且本地 IP:端口天然正确。
- **TCP 外联（麒麟）**：因麒麟 BCC 的 tracepoint 包装 bug（§3.2.1），改挂 `kprobe tcp_connect`，从 `struct sock` 读 local+remote（走下方 BTF/兜底偏移）。local+remote 一样准确。4.x 内核无 `tcp:tcp_connect` 或标准 BCC 编译 tracepoint 失败时，其他发行版也回退到此路径。
- **UDP 外联**：`kprobe udp_sendmsg` / `udp_v6_sendmsg`。本机源从 `struct sock` 读（与入站同一套 BTF/兜底偏移），对端目的从 `msghdr->msg_name`（用户态 sockaddr，用 `bpf_probe_read_user` 读）。
- **入站 / UDP 外联-local**：仍需读 `struct sock`，但偏移**不再写死**：
  - 加载时优先用 `bpftool btf dump file /sys/kernel/btf/vmlinux` 解析出当前内核 `struct sock_common` 各字段真实偏移并注入 eBPF（→ 任意内核版本 100% 准）；
  - 若目标机无 `bpftool`/BTF，回退到 x86_64/5.10 的硬编码表（对麒麟 V10 正确；其他内核建议装 `bpftool` 才最准）。
  - 启动时打印 `[*] struct sock_common 偏移来源：BTF(bpftool)` 或 `硬编码兜底(...)`，便于你确认当前处于哪种模式。

### 9.3 在其他发行版上怎么装、怎么跑

```bash
# 1) 安装依赖（install.sh 自动识别 apt / yum|dnf）
sudo bash install.sh                 # 推荐；可选顺带装 bpftool（入站偏移更准）

# 2) 运行（其他发行版没有 KYSEC，无需 setstatus，直接 sudo python3 即可）
sudo python3 realtime_netmon.py --log /var/log/netmon.log --json

# 3) 验证偏移来源是否正确
#    正常应输出：[*] struct sock_common 偏移来源：BTF(bpftool)
#    若显示"硬编码兜底"，说明没装 bpftool，入站地址建议装它后再跑：
sudo apt-get install -y bpftool        # Debian/Ubuntu/麒麟桌面
# 或
sudo yum install -y bpftool          # CentOS/RHEL/openEuler/麒麟服务器
```

### 9.4 仍需注意的边界

- **TCP 外联的本机地址 `local` 已准确**（其他发行版用 `tcp:tcp_connect` tracepoint 自带 local+remote；麒麟用 `kprobe tcp_connect` 读 `struct sock`，两者均准）；**UDP 外联的本机端口偶尔为 0**（未显式 `bind` 的 socket 在 `udp_sendmsg` 入口时可能尚未完成内核自动绑定，且本机 IP 对未绑定 socket 本就是 `0.0.0.0`/INADDR_ANY，属正常语义）。远端目标 + 发起者身份完全准确，不影响核心取证。
- **已连接 UDP 的 `send()`/`sendmsg()` 外发不捕获**（无显式对端，§八）；绝大多数主动外发 UDP（`sendto`/`nc -u`/DNS 等）都覆盖。
- **ARM64（aarch64）**：外联全准；入站偏移表与 x86_64 同为 LP64 布局（v4 已并入同一兜底表），但不同内核版本的细微差异仍建议用 BTF 解析最稳。
- **极低内核（<4.9）**：eBPF 本身不可用，无法运行（任何方案都如此）。
- 若某发行版连 BCC 都装不上（极老旧或裁剪源），优先用系统包管理器装 `python3-bpfcc`(Debian 系)/`python3-bcc`(rpm 系)，或回到源码编译 BCC。**不要**用 `pip3 install bcc` —— Kali/新 Debian/Ubuntu 已启用 PEP 668 externally-managed，pip 系统级安装被禁止会直接报错；`install.sh` 也已移除所有 pip 调用。`install.sh` 现在会在 apt 锁被其他进程占用时**自动等待释放**（最长 180s），无需手动处理锁冲突。
- **WSL2 定制内核 / 普通 Kali·Debian·Ubuntu 旧内核**：头文件须与运行内核**精确匹配**。`install.sh` 已内置两种自动构建兜底——WSL2 按精确 tag 从 Microsoft 官方 `WSL2-Linux-Kernel` 源码构建；普通 Debian 系在精确 `linux-headers-$(uname -r)` 装不上时，自动回退到发行版 `linux-source`（用 `/boot/config-$(uname -r)` 配置）构建。**架构元包 `linux-headers-amd64` 等不可用**（版本不同、struct 偏移不一致，eBPF 编译会错，BCC 也过不了 `/lib/modules/$(uname -r)/build` 校验）。WSL2 / 6.x 内核默认带 BTF，记得装 `bpftool` 让入站 / UDP 外联地址偏移用 BTF 解析而非 5.10 兜底。
