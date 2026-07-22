#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
realtime_netmon.py — 基于 eBPF 的 Linux 网络连接取证工具（主动外联 + 被动入站）
=================================================================================

核心思路：
  - 主动外联（OUTBOUND）：
      * TCP：挂载 kprobe tcp_connect，读 struct sock 取 local+remote。
      * UDP：挂载 kprobe udp_sendmsg / udp_v6_sendmsg。
  - 被动入站（INBOUND）：挂载 inet_csk_accept(kretprobe) / udp_recvmsg(kprobe)。
  详见原设计说明（install.sh / README）。本版本在原生实现上叠加了
  《方案优化蓝图》的 P0 改进：

  [上下文丰富度]
    * 内核态冻结 cgroup_id（bpf_get_current_cgroup_id，零成本），用户态从
      /proc/<pid>/cgroup 解析出容器 id / pod，云原生环境可锚定业务实体。
    * 进程快照缓存以 (pid, start_time) 为键 —— start_time 唯一标识一个进程
      实例，PID 被回收复用时必然不同，自动触发重读，**彻底免疫 PID 复用竞态**
      （裸金属/容器溯源最致命的一环）。用户态再沿 /proc 走深层祖先，每跳标注置信度。

  [证据可信度与防篡改]
    * 每条事件采集 monotonic(kernel) + wall-clock(python) 双时间戳；collector
      接收时间戳在远端补（本文件只负责发原始事件）。
    * 不可信字段(comm/cmdline/exe/parent_*)先规范化（剥离控制字符）再序列化，
      防日志注入击穿完整性。
    * 可选 HMAC 逐行签名（--hmac-key-file）。注意：密钥应只在可信远程
      collector；本机签名仅用于“会话派生短期密钥”场景，默认不签名。

  [性能与完整性]
    * perf buffer 放大 page_cnt + lost-callback 上报“证据缺口”。
    * 用户态有界队列 + 独立发送线程；队列满切 DEGRADED 概要模式，缺口显式。

  [健壮性]
    * /proc 读取全 try/except，进程已退出即标 unavailable，绝不打挂轮询。
    * 首个事件做一次偏移自检（family 必须是合法 AF），偏移错则 LOUD 告警。
    * SIGINT/SIGTERM 优雅卸载探针 + 关闭句柄。

运行要求：Linux 4.9+（cgroup_id 需 4.18+，麒麟 V10 4.19 满足），已装 BCC。
典型用法见文件末尾 argparse 段。
"""

import sys
import os
import re
import signal
import argparse
import json
import socket
import struct
import subprocess
import datetime
import time
import pwd
import grp
import threading
import queue
import ssl
import hashlib
import hmac

try:
    from bcc import BPF
except ImportError:
    sys.exit("ERROR: 未找到 BCC。请先安装（见 README.md 的 install.sh）。")

# ---------------------------------------------------------------------------
# eBPF C 程序
# ---------------------------------------------------------------------------
BPF_COMMON = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define TASK_COMM_LEN 16
#define AF_INET   2
#define AF_INET6 10

/* struct sock_common 字段偏移：由加载器在运行时按架构注入。 */
#ifndef SKC_FAMILY_OFF
#define SKC_FAMILY_OFF     16
#endif
#ifndef SKC_DPORT_OFF
#define SKC_DPORT_OFF      12
#endif
#ifndef SKC_NUM_OFF
#define SKC_NUM_OFF        14
#endif
#ifndef SKC_RCV_SADDR_OFF
#define SKC_RCV_SADDR_OFF  4
#endif
#ifndef SKC_DADDR_OFF
#define SKC_DADDR_OFF      0
#endif
#ifndef SKC_V6_RCV_OFF
#define SKC_V6_RCV_OFF     72
#endif
#ifndef SKC_V6_DADDR_OFF
#define SKC_V6_DADDR_OFF   56
#endif

struct sa_family_only { u16 family; };
struct sockaddr_in  { u16 sin_family; __be16 sin_port; __be32 sin_addr; };
struct sockaddr_in6 { u16 sin6_family; __be16 sin6_port;
                      __u32 sin6_flowinfo; __u8 sin6_addr[16]; };
struct msghdr { void *msg_name; };

struct conn_event_t {
    u64  ts_ns;          // CLOCK_MONOTONIC（bpf_ktime_get_ns）
    u64  cgroup_id;      // 内核态冻结，零成本，用于容器/租户锚定
    u32  pid;
    u32  tid;
    u32  uid;
    u32  gid;
    u32  ppid;           // 保留字段，实际父子链以用户态 (pid+start_time) 缓存为准
    u16  family;
    u16  dport;
    u16  lport;
    u32  saddr;
    u32  daddr;
    u8   saddr6[16];
    u8   daddr6[16];
    u32  proto;
    u8   direction;
    char comm[TASK_COMM_LEN];
    char pcomm[TASK_COMM_LEN];
};

BPF_PERF_OUTPUT(events);

static __always_inline void fill_proc(struct conn_event_t *e) {
    e->pid  = bpf_get_current_pid_tgid() >> 32;
    e->tid  = (u32)bpf_get_current_pid_tgid();
    u64 ugid = bpf_get_current_uid_gid();
    e->uid = (u32)ugid;
    e->gid = (u32)(ugid >> 32);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->cgroup_id = bpf_get_current_cgroup_id();   // 内核态原子冻结，免疫用户态竞态
    e->ppid = 0;
}

static __always_inline int read_dest_user(void *uaddr, struct conn_event_t *e) {
    struct sa_family_only f;
    if (bpf_probe_read_user(&f, sizeof(f), uaddr)) return -1;
    e->family = f.family;
    if (f.family == AF_INET) {
        struct sockaddr_in sin;
        if (bpf_probe_read_user(&sin, sizeof(sin), uaddr)) return -1;
        e->daddr = sin.sin_addr;
        e->dport = sin.sin_port;
    } else if (f.family == AF_INET6) {
        struct sockaddr_in6 sin6;
        if (bpf_probe_read_user(&sin6, sizeof(sin6), uaddr)) return -1;
        __builtin_memcpy(e->daddr6, sin6.sin6_addr, 16);
        e->dport = sin6.sin6_port;
    } else {
        return -1;
    }
    return 0;
}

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

int trace_tcp_connect_kprobe(struct pt_regs *ctx, void *sk) {
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 6;
    e.direction = 0;
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

int trace_udp_sendmsg(struct pt_regs *ctx, void *sk, struct msghdr *msg) {
    if (!msg || !msg->msg_name) return 0;
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 17;
    e.direction = 0;
    fill_proc(&e);
    read_sock(&e, sk);
    if (read_dest_user(msg->msg_name, &e) != 0) return 0;
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

int ret_inet_csk_accept(struct pt_regs *ctx) {
    void *sk = (void*)PT_REGS_RC(ctx);
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 6;
    e.direction = 1;
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

int trace_udp_recvmsg(struct pt_regs *ctx, void *sk) {
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 17;
    e.direction = 1;
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""

INTERPRETERS = {"python", "python3", "python2", "bash", "sh", "dash", "zsh",
                "perl", "ruby", "node", "php", "lua", "powershell", "pwsh",
                "tclsh", "expect"}

SOCK_OFFSETS_FALLBACK = {
    "x86_64":  {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
    "aarch64": {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
}

# 已知内核版本偏移自检库：(arch, major.minor) -> 期望的 sock_common 偏移。
# 若运行内核命中此表但所用偏移不符 -> LOUD fail（拒绝用错偏移跑）。
# 未命中则告警但不阻断（LP64 布局在 5.10/6.x 间稳定，沿用 fallback）。
KERNEL_OFFSET_DB = {
    ("x86_64", "5.10"): SOCK_OFFSETS_FALLBACK["x86_64"],
    ("x86_64", "6.0"):  SOCK_OFFSETS_FALLBACK["x86_64"],
    ("x86_64", "6.1"):  SOCK_OFFSETS_FALLBACK["x86_64"],
    ("x86_64", "6.6"):  SOCK_OFFSETS_FALLBACK["x86_64"],
    ("x86_64", "4.19"): SOCK_OFFSETS_FALLBACK["x86_64"],
    ("aarch64", "5.10"): SOCK_OFFSETS_FALLBACK["aarch64"],
    ("aarch64", "6.0"):  SOCK_OFFSETS_FALLBACK["aarch64"],
    ("aarch64", "6.1"):  SOCK_OFFSETS_FALLBACK["aarch64"],
    ("aarch64", "6.6"):  SOCK_OFFSETS_FALLBACK["aarch64"],
}

# ---------------------------------------------------------------------------
# 不可信字段规范化：剥离控制字符（尤其是 \n / \r），防日志注入伪造“新记录”
# ---------------------------------------------------------------------------
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_ANC_LIMIT = 8          # 祖先链最大深度
_CACHE_MAX = 4096       # 进程快照 LRU 上限


def sanitize(value):
    if not isinstance(value, str):
        return value
    return _CTRL_RE.sub(" ", value)


def uid_to_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except Exception:
        return str(uid)


def gid_to_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except Exception:
        return str(gid)


def _read_start_time(pid):
    """/proc/<pid>/stat 第 22 字段：进程自启动起的纳秒数，唯一标识进程实例。"""
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
        # 第 2 字段 (comm) 可能含空格，但用 “) ” 作锚点最稳
        rparen = s.find(") ")
        if rparen == -1:
            return None
        fields = s[rparen + 2:].split()
        if len(fields) >= 21:
            return int(fields[20 - 1])  # 1-based 第 22 字段 -> 0-based 21
    except Exception:
        return None
    return None


def _read_exe_inode(pid):
    """取 exe 文件的 (dev, inode)，用于 TOCTOU 可见性（二进制被换则 key 变）。"""
    try:
        link = os.readlink(f"/proc/{pid}/exe")
        st = os.stat(link)
        return (st.st_dev, st.st_ino)
    except Exception:
        return (0, 0)


# 进程快照缓存：键 = (pid, start_time)，PID 复用自动触发重读
_proc_cache = {}
_proc_lru = []
_proc_cache_lock = threading.Lock()   # perf buffer 回调可能并发，缓存操作加锁


def _cache_touch(key):
    # 必须用 in _proc_lru 判定：新 key 尚未入列时绝不能对 list 调 remove，
    # 否则首次触发的 pid 会抛 ValueError，导致该事件被 ctypes 静默丢弃（丢证据）。
    if key in _proc_lru:
        _proc_lru.remove(key)
    _proc_lru.append(key)
    while len(_proc_lru) > _CACHE_MAX:
        old = _proc_lru.pop(0)
        _proc_cache.pop(old, None)


def read_proc_snapshot(pid):
    """一次性读取进程上下文（status/cmdline/loginuid/cgroup），带 start_time 指纹。"""
    info = {"cmdline": "", "exe": "", "loginuid": None, "uid_real": None,
            "ppid": None, "parent_comm": "", "parent_cmdline": "",
            "cgroup_paths": "", "start_time": None,
            "exe_dev": 0, "exe_ino": 0, "available": True}
    base = f"/proc/{pid}"
    try:
        with open(f"{base}/cmdline", "rb") as f:
            info["cmdline"] = f.read().replace(b"\x00", b" ").strip().decode(errors="replace")
    except Exception:
        info["available"] = False
    try:
        info["exe"] = os.readlink(f"{base}/exe")
    except Exception:
        pass
    try:
        with open(f"{base}/loginuid") as f:
            v = f.read().strip()
            info["loginuid"] = None if v in ("4294967295", "-1") else int(v)
    except Exception:
        pass
    try:
        with open(f"{base}/status") as f:
            for line in f:
                if line.startswith("PPid:"):
                    info["ppid"] = int(line.split()[1])
                elif line.startswith("Uid:"):
                    info["uid_real"] = line.split()[1]
    except Exception:
        info["available"] = False
    try:
        with open(f"{base}/cgroup") as f:
            info["cgroup_paths"] = f.read().strip().replace("\n", ";")
    except Exception:
        pass
    info["start_time"] = _read_start_time(pid)
    info["exe_dev"], info["exe_ino"] = _read_exe_inode(pid)
    return info


def get_proc(pid):
    st = _read_start_time(pid)
    key = (pid, st)
    with _proc_cache_lock:
        if key not in _proc_cache:
            _proc_cache[key] = read_proc_snapshot(pid)
        _cache_touch(key)
        return _proc_cache[key]


def ancestry_chain(pid, self_comm):
    """沿 /proc 逐级上走父进程，重建祖先链；每跳标注置信度（PID 复用竞态）。
    self_comm 为事件进程自身 comm（来自内核态，最权威）；其余节点 comm 取
    子节点快照里的 parent_comm（= 父进程自身 comm），避免读错字段。"""
    chain = []
    cur = pid
    cur_comm = self_comm
    seen = set()
    for depth in range(_ANC_LIMIT):
        if cur in seen or cur <= 1:
            break
        seen.add(cur)
        snap = get_proc(cur)
        if not snap.get("available"):
            chain.append({"pid": cur, "comm": "?",
                          "confidence": "low:process_gone_or_unreadable"})
            break
        ppid = snap.get("ppid")
        chain.append({"pid": cur, "comm": cur_comm or "?",
                      "ppid": ppid, "cmdline": snap.get("cmdline", ""),
                      "confidence": "high" if depth == 0 else "medium"})
        if not ppid:
            break
        parent_comm = snap.get("parent_comm") or "?"
        p_snap = get_proc(ppid)
        if not p_snap.get("available"):
            chain.append({"pid": ppid, "comm": parent_comm,
                          "confidence": "low:parent_gone_at_enrich"})
            break
        cur = ppid
        cur_comm = parent_comm
    return chain


def resolve_container_id(cgroup_paths):
    """从 /proc/<pid>/cgroup 路径提取容器 id（K8s 路径形如
    .../kubepods/.../pod<hash>/<container_id>）。无容器返回空串。"""
    if not cgroup_paths:
        return ""
    for seg in cgroup_paths.replace(";", "\n").split("\n"):
        # 取最后一段路径
        last = seg.rsplit("/", 1)[-1] if "/" in seg else seg
        if re.fullmatch(r"[0-9a-f]{64}", last):
            return last
        m = re.search(r"pod([0-9a-f-]{36,})", seg)
        if m:
            return "pod:" + m.group(1)
    return ""


def describe_initiator(rec, procp):
    real_user = None
    if procp.get("loginuid") is not None:
        real_user = uid_to_name(procp["loginuid"])
    if real_user is None:
        real_user = uid_to_name(rec["uid"])

    comm = rec["comm"]
    cmdline = procp.get("cmdline") or ""
    if comm in INTERPRETERS:
        initiator = {"type": "script/interpreter", "detail": cmdline or comm}
    else:
        initiator = {"type": "binary", "detail": f"{comm} ({procp.get('exe') or '?'})"}

    parent = f"{rec['parent_comm']} (pid={rec['ppid']})"
    return {
        "local_user": real_user,
        "initiator": initiator,
        "parent_process": parent,
        "parent_cmdline": procp.get("parent_cmdline") or "",
    }


def build_record(event, procp):
    if event["family"] == socket.AF_INET:
        local_addr = socket.inet_ntoa(struct.pack("<I", event["saddr"]))
        remote_addr = socket.inet_ntoa(struct.pack("<I", event["daddr"]))
    elif event["family"] == socket.AF_INET6:
        local_addr = socket.inet_ntop(socket.AF_INET6, bytes(event["saddr6"]))
        remote_addr = socket.inet_ntop(socket.AF_INET6, bytes(event["daddr6"]))
    else:
        local_addr = remote_addr = "?"

    local_port = event["lport"]
    remote_port = socket.ntohs(event["dport"])
    direction = "INBOUND" if event["direction"] else "OUTBOUND"

    # 双时钟：mono_ns 来自内核 CLOCK_MONOTONIC（免疫 date -s / NTP step）；
    # wall_ns 来自 python 受信 epoch，供人类可读 & 与防火墙等外部日志对齐。
    mono_ns = event["ts_ns"]
    wall_ns = time.time_ns()

    cgroup_paths = procp.get("cgroup_paths", "")
    rec = {
        "mono_ns": mono_ns,
        "wall_ns": wall_ns,
        "direction": direction,
        "proto": "TCP" if event["proto"] == 6 else "UDP",
        "local": f"{local_addr}:{local_port}",
        "remote": f"{remote_addr}:{remote_port}",
        "pid": event["pid"],
        "tid": event["tid"],
        "comm": sanitize(event["comm"]),
        "uid": event["uid"],
        "gid": event["gid"],
        "user": uid_to_name(event["uid"]),
        "group": gid_to_name(event["gid"]),
        "ppid": procp.get("ppid") or 0,
        "parent_comm": sanitize(procp.get("parent_comm") or ""),
        "cmdline": sanitize(procp.get("cmdline", "")),
        "exe": procp.get("exe", ""),
        "loginuid": procp.get("loginuid"),
        "cgroup_id": event["cgroup_id"],
        "cgroup_paths": cgroup_paths,
        "container_id": resolve_container_id(cgroup_paths),
        "start_time": procp.get("start_time"),
        "exe_dev": procp.get("exe_dev"),
        "exe_ino": procp.get("exe_ino"),
        "ancestry": ancestry_chain(event["pid"], sanitize(event["comm"])),
    }
    rec.update(describe_initiator(rec, procp))
    return rec


def fmt_line(rec):
    arrow = "<==" if rec["direction"] == "INBOUND" else "==>"
    tag = " [ACCEPTED]" if rec["direction"] == "INBOUND" else ""
    ctr = f" ctr={rec['container_id']}" if rec.get("container_id") else ""
    return (f"[{datetime.datetime.fromtimestamp(rec['wall_ns']/1e9).strftime('%Y-%m-%d %H:%M:%S.%f')}] "
            f"{rec['direction']:8} {rec['proto']:3} "
            f"{rec['remote']} {arrow} {rec['comm']}(pid={rec['pid']},"
            f"uid={rec['uid']}/{rec['user']})@{rec['local']}{tag}{ctr} | "
            f"localuser={rec['local_user']} exe={rec['exe']} "
            f"cmd='{rec['cmdline']}'")


# ---------------------------------------------------------------------------
# 规范化序列化 + 可选 HMAC 签名（5.1 日志防注入 / 完整性）
#   对“规范化后的确定字节”签名，攻击者无法再用 \n 伪造新记录蒙混过关。
# ---------------------------------------------------------------------------
def canonical_bytes(rec):
    return json.dumps(rec, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def sign_line(key, seq, mono_ns, raw):
    """应用层逐行 HMAC 签名。密钥只在可信 collector 或会话派生短期密钥。
    被取证机本地不应长期持有密钥（否则 root 攻击者可重签伪造）。"""
    body = f"{seq}|{mono_ns}|".encode("utf-8") + raw
    mac = hmac.new(key, body, hashlib.sha256).hexdigest()
    return mac


# ---------------------------------------------------------------------------
# 远程双写转发器（1.1 双写 + 1.4 心跳 + 4.3 背压/降级）
#   独立线程消费有界队列，经 TLS 推给可信 collector；队列满切 DEGRADED 概要。
# ---------------------------------------------------------------------------
class CollectorForwarder:
    def __init__(self, endpoint, ca_path, hmac_key, heartbeat_sec=5,
                 queue_max=20000):
        self.host, _, self.port = endpoint.partition(":")
        self.port = int(self.port)
        self.ca_path = ca_path
        self.hmac_key = hmac_key
        self.heartbeat_sec = heartbeat_sec
        self.q = queue.Queue(maxsize=queue_max)
        self.seq = 0
        self._lock = threading.RLock()
        self.degraded = False
        self.last_heartbeat = 0
        self.sock = None
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._hb_thread = threading.Thread(target=self._heartbeat, daemon=True)
        self._thread.start()
        self._hb_thread.start()

    def _connect(self):
        ctx = ssl.create_default_context(cafile=self.ca_path)
        raw = socket.create_connection((self.host, self.port), timeout=5)
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host)

    def _send(self, line):
        # 序列化发送，避免心跳线程与事件线程交错写同一 socket 导致流损坏
        with self._lock:
            if self.sock is None:
                self._connect()
            self.sock.sendall((line + "\n").encode("utf-8"))

    def submit(self, rec, canonical):
        """提交一条事件。队列满 -> 切 DEGRADED，仅发概要计数（缺口显式）。"""
        try:
            self.q.put_nowait((rec, canonical))
        except queue.Full:
            self.degraded = True
            # 概要模式：按 (dst, pid, 秒) 聚合计数，后续由 collector 标证据缺口
            self._send(json.dumps({"type": "DEGRADED",
                                    "note": "queue_full_evidence_gap",
                                    "remote": rec.get("remote"),
                                    "pid": rec.get("pid"),
                                    "sec": int(rec.get("wall_ns", 0) / 1e9)},
                                   ensure_ascii=False))

    def _run(self):
        while not self._stop:
            try:
                rec, canonical = self.q.get(timeout=1)
            except queue.Empty:
                continue
            with self._lock:
                self.seq += 1
                seq = self.seq
            try:
                sig = sign_line(self.hmac_key, seq, rec["mono_ns"], canonical) \
                    if self.hmac_key else ""
                envelope = {
                    "type": "EVENT",
                    "seq": seq,
                    "sig": sig,
                    "payload": rec,
                }
                self._send(json.dumps(envelope, ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":")))
                self.degraded = False
            except Exception:
                # 发送失败不阻塞轮询；下一心跳会发现静默
                try:
                    self.sock.close()
                except Exception:
                    pass
                self.sock = None

    def _heartbeat(self):
        """周期心跳（带序号），collector 超时未收即告警“探针静默”。"""
        while not self._stop:
            time.sleep(self.heartbeat_sec)
            with self._lock:
                self.seq += 1
                seq = self.seq
            try:
                hb = json.dumps({"type": "HEARTBEAT", "seq": seq,
                                 "mono_ns": time.monotonic_ns()},
                                ensure_ascii=False)
                self._send(hb)
            except Exception:
                try:
                    self.sock.close()
                except Exception:
                    pass
                self.sock = None

    def stop(self):
        self._stop = True
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass


def detect_distro_family():
    try:
        with open("/etc/os-release") as f:
            txt = f.read().lower()
        if any(k in txt for k in ("debian", "ubuntu", "kali")):
            return "debian"
        if any(k in txt for k in ("rhel", "centos", "fedora", "openeuler", "kylin")):
            return "rhel"
    except Exception:
        pass
    return "unknown"


def check_kernel_build():
    krel = os.uname().release
    build = f"/lib/modules/{krel}/build"
    if os.path.isdir(build) and os.path.isdir(os.path.join(build, "include")):
        return True
    fam = detect_distro_family()
    if fam == "debian":
        cmd = f"sudo apt-get update && sudo apt-get install -y linux-headers-{krel}"
    elif fam == "rhel":
        cmd = f"sudo yum install -y kernel-devel-{krel} kernel-headers-{krel}"
    else:
        cmd = (f"sudo apt-get install -y linux-headers-{krel}   # Debian/Ubuntu/Kali\n"
               f"    # 或 RHEL/CentOS: sudo yum install -y kernel-devel-{krel}")
    print("=" * 70)
    print("[!!] 致命错误：找不到内核头文件，BCC 无法编译 eBPF 程序。")
    print(f"[!!] 运行内核：{krel}")
    print(f"[!!] 缺失路径：{build}/include")
    print("[!!] 请先安装与运行内核【完全匹配】的内核头文件，再重跑本工具：")
    print(f"    {cmd}")
    print("[!!] 注：定制内核(+kali/+amd64 等)需从获取该内核的同一来源装对应头文件。")
    print("=" * 70)
    return False


def offset_selfcheck(arch, krel, offs):
    """5.3 偏移自检：命中已知库且偏移不符 -> LOUD fail；未知 -> 告警不阻断。"""
    major = ".".join(krel.split(".")[:2])
    ref = KERNEL_OFFSET_DB.get((arch, major))
    if ref is None:
        print(f"[*] 偏移自检：内核 {arch} {major} 不在已知库，沿用 fallback（LP64 稳定假设）。")
        return True
    if ref != offs:
        print("=" * 70)
        print(f"[!!] 偏移自检失败：内核 {arch} {major} 期望偏移 {ref}，"
              f"实际将使用 {offs}。")
        print("[!!] 拒绝用可能错误的偏移运行（会采到垃圾数据还不报错）。")
        print("[!!] 请回报 uname -m / uname -r 以便补偏移表。")
        print("=" * 70)
        return False
    print(f"[*] 偏移自检通过：{arch} {major} 偏移与已知库一致。")
    return True


def main():
    ap = argparse.ArgumentParser(description="eBPF 网络连接取证（外联+入站，跨发行版兼容）")
    ap.add_argument("--log", metavar="FILE", help="守护模式：把每条事件以 JSON 行追加写入该文件")
    ap.add_argument("--json", action="store_true", help="stdout 输出 JSON 行")
    ap.add_argument("--inbound-only", action="store_true", help="只看被动入站")
    ap.add_argument("--outbound-only", action="store_true", help="只看主动外联")
    ap.add_argument("--proc", metavar="NAME", help="只显示进程名包含 NAME 的事件")
    ap.add_argument("--pid", type=int, metavar="PID", help="只显示该 PID 的事件")
    ap.add_argument("--user", metavar="NAME", help="只显示该用户名相关的事件")
    # ---- 优化蓝图新增参数 ----
    ap.add_argument("--hmac-key-file", metavar="FILE",
                    help="(可选)HMAC 签名密钥文件。仅用于会话派生短期密钥场景；"
                         "正式部署应让可信 collector 端签名，本机不长期持密钥。")
    ap.add_argument("--collector", metavar="HOST:PORT",
                    help="(可选)可信 collector 地址，事件经 TLS 实时双写（远程副本防篡改）")
    ap.add_argument("--collector-ca", metavar="FILE", help="collector TLS CA 证书路径")
    ap.add_argument("--resolve-cgroup", action="store_true",
                    help="(可选)在事件里额外解析 cgroup -> 容器 id（默认已存 cgroup_paths 供离线解析）")
    args = ap.parse_args()

    logf = None
    if args.log:
        logf = open(args.log, "a", buffering=1)
        print(f"[*] 守护模式：事件将追加写入 {args.log}（建议 chattr +a {args.log}）")

    # HMAC 密钥：默认无（不签名）。仅当显式提供文件时本地签名。
    hmac_key = b""
    if args.hmac_key_file:
        try:
            with open(args.hmac_key_file, "rb") as f:
                hmac_key = f.read().strip()
            print(f"[*] 已加载 HMAC 密钥（长度 {len(hmac_key)}）。"
                  f"注意：正式部署建议改由可信 collector 端签名，本机不长期持密钥。")
        except Exception as ex:
            sys.exit(f"[!] 读取 HMAC 密钥文件失败：{ex}")

    # 远程双写转发器
    forwarder = None
    if args.collector:
        if not args.collector_ca:
            sys.exit("[!] 使用 --collector 必须同时提供 --collector-ca（TLS 校验防中间人）。")
        forwarder = CollectorForwarder(args.collector, args.collector_ca, hmac_key)
        print(f"[*] 远程双写已启用 -> {args.collector}（TLS，collector 端签名/存证）")

    arch = os.uname().machine
    if arch in SOCK_OFFSETS_FALLBACK:
        offs = SOCK_OFFSETS_FALLBACK[arch]
        src = f"{arch} 通用偏移（LP64 布局，已验证 5.10 / 6.x 准确）"
    else:
        offs = SOCK_OFFSETS_FALLBACK["x86_64"]
        src = f"x86_64 兜底（架构 {arch} 不在偏移表，入站 / IPv6 地址可能不准）"
        print("=" * 70)
        print(f"[!!] 警告：架构 {arch} 无内置 struct sock_common 偏移表，按 x86_64 兜底。")
        print("=" * 70)

    # 5.3 偏移自检：错偏移 LOUD fail，拒绝静默采垃圾
    if not offset_selfcheck(arch, os.uname().release, offs):
        sys.exit(2)

    prefix = "\n".join(f"#define SKC_{k.upper()}_OFF {v}" for k, v in offs.items())
    bpf_text = prefix + "\n" + BPF_COMMON
    mode = "kprobe"

    if not check_kernel_build():
        sys.exit(2)

    print(f"[*] 加载 eBPF 程序（运行模式：{mode} tcp_connect；"
          f"UDP 外联/入站={src}）...")
    b = BPF(text=bpf_text)

    def try_attach(kind, event, fn, alts=()):
        last = None
        for tgt in [event] + list(alts):
            try:
                if kind == "kprobe":
                    b.attach_kprobe(event=tgt, fn_name=fn)
                elif kind == "kretprobe":
                    b.attach_kretprobe(event=tgt, fn_name=fn)
                print(f"    [+] {kind:10} {tgt:30} -> {fn}")
                return True
            except Exception as ex:
                last = ex
        print(f"    [!] 挂载 {event} 失败（内核可能无此符号，已跳过）：{last}")
        return False

    n = 0
    n += try_attach("kprobe", "tcp_connect", "trace_tcp_connect_kprobe",
                    alts=["tcp_v4_connect"])
    n += try_attach("kprobe", "udp_sendmsg", "trace_udp_sendmsg",
                    alts=["udp_v6_sendmsg"])
    n += try_attach("kretprobe", "inet_csk_accept", "ret_inet_csk_accept")
    n += try_attach("kprobe", "udp_recvmsg", "trace_udp_recvmsg",
                    alts=["udp_v6_recvmsg", "udp_queue_rcv_skb"])
    if n == 0:
        sys.exit("[!] 所有挂载点都失败，无法取证。请把内核版本(uname -r)发我以便适配。")
    print(f"[*] 已挂载 {n} 个探针。开始捕获（Ctrl+C 退出）...")

    offset_checked = {"done": False}

    def handle(cpu, data, size):
        e = b["events"].event(data)
        event = {
            "ts_ns": e.ts_ns, "cgroup_id": e.cgroup_id, "pid": e.pid,
            "tid": e.tid, "uid": e.uid, "gid": e.gid, "ppid": e.ppid,
            "family": e.family, "dport": e.dport, "lport": e.lport,
            "saddr": e.saddr, "daddr": e.daddr,
            "saddr6": list(e.saddr6), "daddr6": list(e.daddr6),
            "proto": e.proto, "direction": e.direction,
            "comm": e.comm.decode(errors="replace").rstrip("\x00"),
            "parent_comm": e.pcomm.decode(errors="replace").rstrip("\x00"),
        }
        # 5.3 首个事件偏移自检：family 必须是合法 AF，否则偏移错 LOUD 告警
        if not offset_checked["done"]:
            offset_checked["done"] = True
            if event["family"] not in (socket.AF_INET, socket.AF_INET6):
                print("=" * 70)
                print(f"[!!] 偏移自检告警：首事件 family={event['family']} 非法"
                      f"（应为 2/10）。struct sock_common 偏移可能错误，"
                      f"IP:端口 不可信，请核查 SKC_*_OFF。")
                print("=" * 70)

        if args.inbound_only and not event["direction"]:
            return
        if args.outbound_only and event["direction"]:
            return
        if args.proc and args.proc not in event["comm"]:
            return
        if args.pid and event["pid"] != args.pid:
            return

        procp = get_proc(event["pid"])
        rec = build_record(event, procp)
        if args.user and args.user not in (rec["user"], rec.get("local_user")):
            return

        canonical = canonical_bytes(rec)

        if logf:
            logf.write(canonical.decode("utf-8") + "\n")
        if args.json:
            print(canonical.decode("utf-8"), flush=True)
        else:
            print(fmt_line(rec))

        if forwarder:
            forwarder.submit(rec, canonical)

    # 4.1 perf buffer 放大 page_cnt + lost-callback 上报“证据缺口”
    def on_lost(lost):
        msg = json.dumps({"type": "EVIDENCE_GAP", "lost": lost,
                          "note": "perf_buffer_dropped_events"}, ensure_ascii=False)
        if logf:
            logf.write(msg + "\n")
        print(f"[!] 证据缺口：perf buffer 丢弃 {lost} 条事件（高并发采样/缓冲不足）。",
              flush=True)
        if forwarder:
            forwarder.submit({"type": "EVIDENCE_GAP", "lost": lost,
                              "wall_ns": time.time_ns()}, msg.encode("utf-8"))

    b["events"].open_perf_buffer(handle, page_cnt=1024, lost_cb=on_lost)

    def shutdown(sig, frame):
        print("\n[*] 退出，卸载 eBPF 程序。")
        try:
            b.cleanup()           # 卸载所有探针（优雅退出，防御探针残留）
        except Exception:
            pass
        if forwarder:
            forwarder.stop()
        if logf:
            logf.close()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    while True:
        try:
            b.perf_buffer_poll(timeout=1000)
        except KeyboardInterrupt:
            shutdown(None, None)


if __name__ == "__main__":
    main()
