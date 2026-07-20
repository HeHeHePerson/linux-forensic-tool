#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
realtime_netmon.py — 基于 eBPF 的 Linux 网络连接取证工具（主动外联 + 被动入站）
=================================================================================

核心思路：
  - 主动外联（OUTBOUND）：
      * TCP：挂载 tracepoint tcp:tcp_connect。该 tracepoint 在每次 TCP 主动
        连接建立时触发，事件本身已携带「本机源地址/端口(saddr/sport)」与
        「对端目的地址/端口(daddr/dport)」，且运行在发起进程的上下文里，
        故 pid/进程名/uid 由 eBPF 用 bpf_get_current_* 直接取。
        —— 完全不读取内核 struct sock 偏移，跨内核(5.x/6.x 原生；4.x 经
           kprobe tcp_connect 兜底)/架构通用，且**本地 IP:端口天然准确**。
      * UDP：挂载 kprobe udp_sendmsg / udp_v6_sendmsg。本机源地址/端口从
        sock 读取（用 BTF/兜底偏移，与入站同机制），对端目的地址/端口从
        msghdr->msg_name 读取（sendto 的显式对端，用 bpf_probe_read_user）。
        已连接 UDP 的 send() 无显式对端，跳过。
  - 被动入站（INBOUND）：挂载 inet_csk_accept(kretprobe) / udp_recvmsg(kprobe)，
    取「本机服务进程接受/接收连接」的上下文。地址从内核 struct sock 读取
    （BTF 自动解析偏移，无 BTF 时回退 x86_64/5.10 硬编码，对麒麟 V10 正确）。

每次事件都能拿到（无论方向）：
  pid / 进程名(comm) / uid / gid / loginuid(真正登录用户，sudo 后仍保留) /
  ppid / 父进程 / 完整命令行(cmdline) / 源&目的 IP:端口 / 协议 / 方向。

【跨发行版 / 跨内核 / 跨架构兼容性说明】
  - 安装：install.sh 已支持 Debian/Ubuntu/麒麟桌面(apt) 与 CentOS/RHEL/
    openEuler/麒麟服务器(yum|dnf)，并自动按 uname -r 装匹配内核头文件。
  - KYSEC：仅银河麒麟有。其他发行版没有该模块，直接 `sudo python3 ...` 即可，
    无需 setstatus。
  - TCP 外联：**按发行版自动分流**（detect_kylin() 判麒麟）：
    * 麒麟桌面版：因本机 BCC 在生成 tracepoint 包装函数时，对"带
      struct tracepoint__* *args 参数的 handler"会写出错误代码(ctx->di)，
      任何依赖 BCC 自动生成 tracepoint args 结构体的写法（含 TRACEPOINT_PROBE
      宏 / 规范函数名）都**无法编译**。故麒麟**不用 tracepoint**，改用
      kprobe tcp_connect 读 struct sock——local+remote 都从内核 sk 取，
      既绕开麒麟 BCC 的 bug，又能拿到本机 IP:端口（与昨天验证可用的逻辑一致）。
    * 其他发行版：tcp:tcp_connect tracepoint（BCC 自动生成 args 结构体，
      local+remote 均准确）；若通用模式编译失败，自动回退 kprobe tcp_connect。
    * kprobe tcp_connect 读 sk 依赖 struct sock_common 偏移，优先 BTF(bpftool)
      解析，无 BTF 时回退 5.10/x86_64 硬编码（对麒麟 V10 正确）。
  - UDP 外联 / 入站：依赖 struct sock 偏移，用 BTF 自动解析（推荐装 bpftool）；
    无 BTF 时回退 5.10/x86_64 偏移（对麒麟 V10 正确，对其他内核可能需 BTF）。
  - 编译：eBPF 程序刻意**不 include 任何网络协议栈头文件**（避免麒麟"新内核头 ×
    旧 uapi/linux/bpf.h"导致的 BPF_SK_LOOKUP / bpf_link_type / KBUILD_MODNAME 冲突），
    因此在新旧内核头混合的发行版上也能编译通过。

运行要求：Linux 4.9+，已安装 BCC（python3-bpfcc / python3-bcc）。
典型用法：
  sudo python3 realtime_netmon.py                      # 实时打印（含入站/出站）
  sudo python3 realtime_netmon.py --log /var/log/netmon.log   # 守护模式写 JSON
  sudo python3 realtime_netmon.py --json              # 每行一条 JSON
  sudo python3 realtime_netmon.py --inbound-only     # 只看被动入站
  sudo python3 realtime_netmon.py --outbound-only    # 只看主动外联
  sudo python3 realtime_netmon.py --proc telnet
  sudo python3 realtime_netmon.py --pid 1234
  sudo python3 realtime_netmon.py --user root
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

try:
    from bcc import BPF
except ImportError:
    sys.exit("ERROR: 未找到 BCC。请先安装（见 README.md 的 install.sh）。")

# ---------------------------------------------------------------------------
# eBPF C 程序（按发行版分流，见 BPF_COMMON / BPF_OUT_GENERIC）
#   TCP 外联：
#      麒麟：kprobe tcp_connect（读 struct sock 取 local+remote，5.10 验证可用，且不触发
#            麒麟 BCC 的 tracepoint 包装 bug ctx->di）
#      通用：tracepoint tcp:tcp_connect（BCC 自动生成 args，自带 local+remote）
#      兜底：kprobe tcp_connect（读 sk，需偏移）
#   UDP 外联：kprobe udp_sendmsg / udp_v6_sendmsg（local 从 sk，remote 从 msghdr）
#   入站：     inet_csk_accept(ret) / udp_recvmsg（读内核 struct sock，偏移 BTF/兜底）
#
#   关键：不 include 任何网络协议栈头文件，避免麒麟(新内核头 × 旧 uapi)冲突。
#   内核结构体偏移通过加载时注入的 SKC_*_OFF 宏提供（BTF 解析或硬编码兜底）。
# ---------------------------------------------------------------------------
BPF_COMMON = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define TASK_COMM_LEN 16
#define AF_INET   2
#define AF_INET6 10

/* struct sock_common 字段偏移：由加载器在运行时注入（BTF 解析 / 5.10 兜底）。
   若加载器未注入，则使用下面这组 x86_64 / 5.10 的默认值。 */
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

/* 用户态 sockaddr 的最小定义（仅用于 bpf_probe_read_user，不引入网络头） */
struct sa_family_only { u16 family; };
struct sockaddr_in  { u16 sin_family; __be16 sin_port; __be32 sin_addr; };
struct sockaddr_in6 { u16 sin6_family; __be16 sin6_port;
                      __u32 sin6_flowinfo; __u8 sin6_addr[16]; };
/* msghdr 只需 msg_name（偏移 0） */
struct msghdr { void *msg_name; };

struct conn_event_t {
    u64  ts_ns;
    u32  pid;
    u32  tid;
    u32  uid;
    u32  gid;
    u32  ppid;
    u16  family;       // AF_INET / AF_INET6
    u16  dport;        // 对端端口（网络字节序，user 侧 ntohs）
    u16  lport;        // 本机端口（主机字节序）
    u32  saddr;        // 本机地址
    u32  daddr;        // 对端地址
    u8   saddr6[16];
    u8   daddr6[16];
    u32  proto;        // 6=TCP 17=UDP
    u8   direction;    // 0=OUTBOUND(本机主动) 1=INBOUND(被动接受)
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
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = 0;
    bpf_probe_read(&parent, sizeof(parent), &task->parent);
    if (parent) {
        bpf_probe_read(&e->ppid,  sizeof(e->ppid),  &parent->pid);
        bpf_probe_read(&e->pcomm, sizeof(e->pcomm), parent->comm);
    }
}

/* 从【用户态】sockaddr 读取目的地址/端口（UDP 外联路径，地址在用户空间） */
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
        return -1;   // 未知地址族
    }
    return 0;
}

/* 从内核 struct sock 读取地址/端口（入站 / UDP 外联-local / TCP 兜底路径，
   偏移由 SKC_*_OFF 提供） */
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

/* ---- TCP 外联 kprobe handler（trace_tcp_connect_kprobe）放在公共段，麒麟/通用 均可用 ---- */

/* ---- TCP 外联兜底：4.x 内核无 tcp:tcp_connect tracepoint 时，用 kprobe 读 sk ---- */
int trace_tcp_connect_kprobe(struct pt_regs *ctx, void *sk) {
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 6;
    e.direction = 0;            // OUTBOUND
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

/* ---- UDP 外联：kprobe udp_sendmsg / udp_v6_sendmsg ----
   local（saddr/lport）来自 sock；remote（daddr/dport）来自 msghdr->msg_name
   （sendto 的显式对端，位于用户空间，用 bpf_probe_read_user 读取）。 */
int trace_udp_sendmsg(struct pt_regs *ctx, void *sk, struct msghdr *msg) {
    if (!msg || !msg->msg_name) return 0;   // 已连接 UDP 的 send() 无显式对端，跳过
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 17;
    e.direction = 0;            // OUTBOUND
    fill_proc(&e);
    read_sock(&e, sk);                 // local 来自 sk
    if (read_dest_user(msg->msg_name, &e) != 0) return 0;  // remote 来自 msghdr
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}

/* ---- 入站：从内核 struct sock 发起捕获 ---- */
int ret_inet_csk_accept(struct pt_regs *ctx) {
    void *sk = (void*)PT_REGS_RC(ctx);   // 返回被接受的子 sock（含客户端地址）
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 6;
    e.direction = 1;            // INBOUND
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
int trace_udp_recvmsg(struct pt_regs *ctx, void *sk) {
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 17;
    e.direction = 1;            // INBOUND
    fill_proc(&e);
    read_sock(&e, sk);
    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""

# ---------------------------------------------------------------------------
# TCP 外联 handler：
#   BPF_COMMON 已含 kprobe tcp_connect（trace_tcp_connect_kprobe），读 struct sock
#   取 local+remote，不依赖 BCC 的 tracepoint 自动生成，故【麒麟/通用均可用】。
#   BPF_OUT_GENERIC 供"标准发行版"额外启用 tcp:tcp_connect tracepoint（更干净，
#   由 BCC 自动生成 args 结构体，local+remote 均准确）；该 tracepoint 在麒麟 BCC
#   上有包装代码生成 bug(ctx->di)无法编译，故麒麟不启用，直接用 kprobe。
# 选择逻辑见 main()：detect_kylin() 判麒麟；通用模式先试 tracepoint，失败回退 kprobe。
# ---------------------------------------------------------------------------
BPF_OUT_GENERIC = r"""
/* ---- 其他发行版：tcp:tcp_connect tracepoint（自动生成结构体，标准 BCC 可用）---- */
TRACEPOINT_PROBE(tcp, tcp_connect)
{
    struct conn_event_t e = {};
    e.ts_ns = bpf_ktime_get_ns();
    e.proto = 6;
    e.direction = 0;            // OUTBOUND
    fill_proc(&e);
    e.family = args->family;
    e.lport  = args->sport;     // trace 事件已转为主机序
    e.dport  = args->dport;     // 主机序
    if (e.family == AF_INET) {
        e.saddr = args->saddr;
        e.daddr = args->daddr;
    } else if (e.family == AF_INET6) {
        __builtin_memcpy(&e.saddr6, args->saddr_v6, 16);
        __builtin_memcpy(&e.daddr6, args->daddr_v6, 16);
    }
    events.perf_submit(__data, &e, sizeof(e));
    return 0;
}
"""

INTERPRETERS = {"python", "python3", "python2", "bash", "sh", "dash", "zsh",
                "perl", "ruby", "node", "php", "lua", "powershell", "pwsh",
                "tclsh", "expect"}

# struct sock_common 字段偏移兜底表（x86_64 与 aarch64 均为 LP64，布局一致）
# 取值对应 Linux 5.10。其他内核版本建议用 BTF 自动解析（见 resolve_sock_offsets）。
SOCK_OFFSETS_FALLBACK = {
    "x86_64":  {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
    "aarch64": {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
}


def resolve_sock_offsets():
    """用 BTF(bpftool) 解析 struct sock_common 字段偏移；失败返回 None。"""
    needed = {
        "skc_family": "family", "skc_dport": "dport", "skc_num": "num",
        "skc_rcv_saddr": "rcv_saddr", "skc_daddr": "daddr",
        "skc_v6_daddr": "v6_daddr", "skc_v6_rcv_saddr": "v6_rcv",
    }
    try:
        out = subprocess.run(
            "bpftool btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null",
            shell=True, capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return None
    m = re.search(r"struct sock_common\s*\{(.*?)\n\};", out, re.S)
    if not m:
        return None
    found = {}
    for line in m.group(1).splitlines():
        mm = re.search(r"\b(skc_\w+)\s*;.*?/\*\s*(\d+):\d+\s*\*/", line)
        if mm:
            found[mm.group(1)] = int(mm.group(2))
    if not all(k in found for k in needed):
        return None
    return {v: found[k] for k, v in needed.items()}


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


def load_proc(pid):
    info = {"cmdline": "", "exe": "", "loginuid": None,
            "uid_real": None, "ppid_status": None}
    base = f"/proc/{pid}"
    try:
        with open(f"{base}/cmdline", "rb") as f:
            info["cmdline"] = f.read().replace(b"\x00", b" ").strip().decode(errors="replace")
    except Exception:
        pass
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
                    info["ppid_status"] = line.split()[1]
                elif line.startswith("Uid:"):
                    info["uid_real"] = line.split()[1]
    except Exception:
        pass
    return info


def describe_initiator(rec, procp):
    """推断"到底是谁（本机侧）发起/接受了这次连接"。"""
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
        "parent_cmdline": (load_proc(rec["ppid"]).get("cmdline") or "") if rec["ppid"] else "",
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

    # bpf_ktime_get_ns() 返回 CLOCK_MONOTONIC（开机至今的单调时间），
    # 不是墙上时钟(epoch)。需换算：wall_ns = mono_ns + (epoch_ns - mono_ns_now)。
    # 每次事件重新采样偏移，可抗 NTP 跳变。
    wall_ns = event["ts_ns"] + (time.time_ns() - time.monotonic_ns())
    dt = datetime.datetime.fromtimestamp(wall_ns / 1e9)
    rec = {
        "time": dt.strftime("%Y-%m-%d %H:%M:%S.%f"),
        "ts_ns": wall_ns,
        "direction": direction,
        "proto": "TCP" if event["proto"] == 6 else "UDP",
        "local": f"{local_addr}:{local_port}",
        "remote": f"{remote_addr}:{remote_port}",
        "pid": event["pid"],
        "tid": event["tid"],
        "comm": event["comm"],
        "uid": event["uid"],
        "gid": event["gid"],
        "user": uid_to_name(event["uid"]),
        "group": gid_to_name(event["gid"]),
        "ppid": event["ppid"],
        "parent_comm": event["parent_comm"],
        "cmdline": procp.get("cmdline", ""),
        "exe": procp.get("exe", ""),
        "loginuid": procp.get("loginuid"),
    }
    rec.update(describe_initiator(rec, procp))
    return rec


def fmt_line(rec):
    arrow = "<==" if rec["direction"] == "INBOUND" else "==>"
    tag = " [ACCEPTED]" if rec["direction"] == "INBOUND" else ""
    return (f"[{rec['time']}] {rec['direction']:8} {rec['proto']:3} "
            f"{rec['remote']} {arrow} {rec['comm']}(pid={rec['pid']},"
            f"uid={rec['uid']}/{rec['user']})@{rec['local']}{tag} | "
            f"localuser={rec['local_user']} exe={rec['exe']} "
            f"cmd='{rec['cmdline']}' parent={rec['parent_process']}")


def detect_kylin():
    """检测是否为银河麒麟桌面版。

    麒麟(桌面版)的 BCC 在生成 tracepoint 包装函数时，对"带
    struct tracepoint__* *args 参数的 handler"会写出错误代码(ctx->di)，
    任何依赖 BCC 自动生成 tracepoint args 结构体的写法（含
    TRACEPOINT_PROBE 宏 / 规范函数名）都无法编译。
    因此麒麟模式【不启用 tcp:tcp_connect tracepoint】，而是直接用
    kprobe tcp_connect 读 struct sock（local+remote 都准，且本身不触碰
    BCC 的 tracepoint 包装，故可正常编译运行）。通用发行版才优先用
    tracepoint 自动生成，失败再回退 kprobe。"""
    try:
        with open("/etc/os-release") as f:
            txt = f.read().lower()
        if "kylin" in txt:
            return True
    except Exception:
        pass
    try:
        out = subprocess.run("uname -a", shell=True, capture_output=True,
                            text=True, timeout=10).stdout.lower()
        if "kylin" in out:
            return True
    except Exception:
        pass
    return False


def detect_distro_family():
    """返回 'debian' / 'rhel' / 'unknown'，用于给出针对性的内核头文件安装命令。"""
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
    """BCC 编译 eBPF 必须有内核头文件(/lib/modules/$(uname -r)/build 含 include)。

    缺失时任何 tracepoint/kprobe 程序都无法编译。返回 True/False，
    并在缺失时打印针对性的安装命令后由调用方 sys.exit(2)。"""
    krel = os.uname().release
    build = f"/lib/modules/{krel}/build"
    if os.path.isdir(build) and os.path.isdir(os.path.join(build, "include")):
        return True

    # WSL2 定制内核特例：apt 无对应头包，且 linux-headers-amd64 是另一版本（偏移不一致），不能用。
    is_wsl2 = ("microsoft" in krel.lower())
    if not is_wsl2:
        try:
            with open("/proc/version") as f:
                if "microsoft" in f.read().lower():
                    is_wsl2 = True
        except Exception:
            pass
    if is_wsl2:
        bver = krel.split("-microsoft")[0]
        tag = f"linux-msft-wsl-{bver}"
        print("=" * 70)
        print("[!!] 致命错误：WSL2 定制内核找不到匹配头文件，BCC 无法编译 eBPF 程序。")
        print(f"[!!] 运行内核：{krel}")
        print("[!!] apt 无对应头包，且 linux-headers-amd64 是另一版本，struct task_struct")
        print("[!!] 偏移与运行内核不一致，不可用。须从 Microsoft 官方源码按精确 tag 构建：")
        print(f"      sudo git clone --depth 1 --branch {tag} \\")
        print(f"           https://github.com/microsoft/WSL2-Linux-Kernel /usr/src/linux-headers-{krel}")
        print(f"      cd /usr/src/linux-headers-{krel}")
        print("      sudo cp Microsoft/config-wsl .config && sudo make olddefconfig && sudo make modules_prepare")
        print(f"      sudo ln -sfn /usr/src/linux-headers-{krel} /lib/modules/{krel}/build")
        print("[!!] （install.sh 已内置上述自动构建，重跑 sudo bash install.sh 即可）")
        print("=" * 70)
        return False

    fam = detect_distro_family()
    if fam == "debian":
        cmd = (f"sudo apt-get update && sudo apt-get install -y linux-headers-{krel}\n"
               f"    # 若仓库已无此精确版本（旧内核未重启 / +kali 不匹配）：\n"
               f"    #   用发行版源码构建（install.sh 已内置，重跑 sudo bash install.sh 即可）：\n"
               f"    sudo apt-get install -y linux-source && \\\n"
               f"    sudo tar -xf /usr/src/linux-source-*.tar.* -C /usr/src/linux-headers-{krel} --strip-components=1 && \\\n"
               f"    (cd /usr/src/linux-headers-{krel} && sudo cp /boot/config-{krel} .config && sudo make olddefconfig && sudo make modules_prepare) && \\\n"
               f"    sudo ln -sfn /usr/src/linux-headers-{krel} /lib/modules/{krel}/build\n"
               f"    # 或升级并重启到新内核（最稳妥）：\n"
               f"    sudo apt-get install -y linux-image-$(dpkg --print-architecture) linux-headers-$(dpkg --print-architecture) && sudo reboot")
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
    print("[!!] 注：架构元包 linux-headers-$(dpkg --print-architecture) 是另一版本，单独装不能让 BCC 通过校验；")
    print("[!!]      定制内核(+kali/+amd64 等)须按上方源码构建或升级重启到匹配内核。")
    print("=" * 70)
    return False


def main():
    ap = argparse.ArgumentParser(description="eBPF 网络连接取证（外联+入站，跨发行版兼容）")
    ap.add_argument("--log", metavar="FILE", help="守护模式：把每条事件以 JSON 行追加写入该文件")
    ap.add_argument("--json", action="store_true", help="stdout 输出 JSON 行")
    ap.add_argument("--inbound-only", action="store_true", help="只看被动入站")
    ap.add_argument("--outbound-only", action="store_true", help="只看主动外联")
    ap.add_argument("--proc", metavar="NAME", help="只显示进程名包含 NAME 的事件")
    ap.add_argument("--pid", type=int, metavar="PID", help="只显示该 PID 的事件")
    ap.add_argument("--user", metavar="NAME", help="只显示该用户名相关的事件")
    args = ap.parse_args()

    logf = None
    if args.log:
        logf = open(args.log, "a", buffering=1)
        print(f"[*] 守护模式：事件将追加写入 {args.log}（建议 chattr +a {args.log}）")

    # ---- 解析 struct sock_common 偏移：优先 BTF，回退硬编码 ----
    arch = os.uname().machine
    offs = resolve_sock_offsets()
    src = "BTF(bpftool)"
    if offs is None:
        offs = SOCK_OFFSETS_FALLBACK.get(arch) or SOCK_OFFSETS_FALLBACK["x86_64"]
        src = "硬编码兜底(x86_64/5.10 布局)"
        kver = os.uname().release
        warn = []
        if arch not in SOCK_OFFSETS_FALLBACK:
            warn.append(f"架构 {arch} 无任何可信偏移表")
        if not kver.startswith("5.10"):
            warn.append(f"当前内核 {kver} 非 5.10，偏移极可能不准")
        if warn:
            print("=" * 70)
            print("[!!] 警告：未能用 BTF(bpftool) 解析 struct sock_common 偏移，")
            print("[!!]       将使用 5.10/x86_64 硬编码兜底。")
            for w in warn:
                print(f"[!!]       - {w}：入站 / UDP 外联的 IP:端口 可能是乱码。")
            print("[!!] 强烈建议安装 bpftool 后重跑：")
            print("        Debian/Kali/Ubuntu:  sudo apt-get install -y bpftool")
            print("        RHEL/CentOS:          sudo yum install -y bpftool")
            print("=" * 70)
    prefix = "\n".join(f"#define SKC_{k.upper()}_OFF {v}" for k, v in offs.items())

    # ---- 按发行版分流 TCP 外联 handler ----
    #   麒麟桌面版：用 kprobe tcp_connect 读 struct sock（local+remote 均准确，
    #      且不触发麒麟 BCC 的 tracepoint 包装 bug ctx->di），故只用 BPF_COMMON。
    #   其他发行版：优先 tcp:tcp_connect tracepoint，由 BCC 自动生成 args 结构体
    #      （标准 BCC 可用），local+remote 均准确；若编译失败（BCC 被裁剪/过旧）
    #      自动回退 kprobe tcp_connect。
    is_kylin = detect_kylin()

    def build_text(out_block):
        return prefix + "\n" + BPF_COMMON + "\n" + out_block

    if is_kylin:
        bpf_text = build_text("")          # 麒麟：只用 BPF_COMMON 里的 kprobe
        mode = "kylin"
    else:
        bpf_text = build_text(BPF_OUT_GENERIC)
        mode = "generic"

    # ---- 内核头文件硬检查：缺它 BCC 任何 eBPF 都编译不了，提前给出明确指引 ----
    if not check_kernel_build():
        sys.exit(2)

    print(f"[*] 加载 eBPF 程序（运行模式："
          f"{'麒麟(kprobe tcp_connect)' if mode == 'kylin' else '通用(tcp:tcp_connect)'}；"
          f"UDP 外联/入站=BTF/兜底偏移）...")
    print(f"[*] struct sock_common 偏移来源：{src}")
    try:
        b = BPF(text=bpf_text)
    except Exception as e1:
        if mode == "generic":
            # 自动生成 tracepoint 失败 → 回退到纯 kprobe 方式（兼容更多环境）
            print(f"[!] 通用模式(tcp:tcp_connect)编译失败，回退到 kprobe tcp_connect 方式：{e1}")
            bpf_text = build_text("")
            b = BPF(text=bpf_text)
            mode = "kylin"
        else:
            raise

    # 逐个挂载：某个内核符号不存在时只跳过并告警，不让整个工具崩掉。
    def try_attach(kind, event, fn, alts=()):
        last = None
        for tgt in [event] + list(alts):
            try:
                if kind == "kprobe":
                    b.attach_kprobe(event=tgt, fn_name=fn)
                elif kind == "kretprobe":
                    b.attach_kretprobe(event=tgt, fn_name=fn)
                elif kind == "tracepoint":
                    b.attach_tracepoint(tp=tgt, fn_name=fn)
                print(f"    [+] {kind:10} {tgt:30} -> {fn}")
                return True
            except Exception as ex:
                last = ex
        print(f"    [!] 挂载 {event} 失败（内核可能无此符号，已跳过）：{last}")
        return False

    n = 0
    if mode == "kylin":
        # TCP 外联：kprobe tcp_connect 读 struct sock（local+remote 均准确，5.10 验证）
        n += try_attach("kprobe", "tcp_connect", "trace_tcp_connect_kprobe",
                        alts=["tcp_v4_connect"])
        # UDP 外联：kprobe（local 从 sk，remote 从 msghdr）
        n += try_attach("kprobe", "udp_sendmsg", "trace_udp_sendmsg",
                        alts=["udp_v6_sendmsg"])
    else:
        # TCP 外联：优先 tcp:tcp_connect tracepoint 自动生成（local+remote 准确）；
        # 失败（BCC 被裁剪/过旧）回退 kprobe tcp_connect 读 sk
        if try_attach("tracepoint", "tcp:tcp_connect", "tracepoint__tcp__tcp_connect"):
            n += 1
        else:
            n += try_attach("kprobe", "tcp_connect", "trace_tcp_connect_kprobe",
                            alts=["tcp_v4_connect"])
        # UDP 外联：kprobe（local 从 sk，remote 从 msghdr）
        n += try_attach("kprobe", "udp_sendmsg", "trace_udp_sendmsg",
                        alts=["udp_v6_sendmsg"])
    # 入站（两种模式一致）
    n += try_attach("kretprobe", "inet_csk_accept", "ret_inet_csk_accept")
    n += try_attach("kprobe", "udp_recvmsg", "trace_udp_recvmsg",
                    alts=["udp_v6_recvmsg", "udp_queue_rcv_skb"])
    if n == 0:
        sys.exit("[!] 所有挂载点都失败，无法取证。请把内核版本(uname -r)发我以便适配。")
    print(f"[*] 已挂载 {n} 个探针。开始捕获（Ctrl+C 退出）...")

    def handle(cpu, data, size):
        e = b["events"].event(data)
        event = {
            "ts_ns": e.ts_ns, "pid": e.pid, "tid": e.tid, "uid": e.uid,
            "gid": e.gid, "ppid": e.ppid, "family": e.family, "dport": e.dport,
            "lport": e.lport, "saddr": e.saddr, "daddr": e.daddr,
            "saddr6": list(e.saddr6), "daddr6": list(e.daddr6),
            "proto": e.proto, "direction": e.direction,
            "comm": e.comm.decode().rstrip("\x00"),
            "parent_comm": e.pcomm.decode().rstrip("\x00"),
        }
        # 方向过滤
        if args.inbound_only and not event["direction"]:
            return
        if args.outbound_only and event["direction"]:
            return
        if args.proc and args.proc not in event["comm"]:
            return
        if args.pid and event["pid"] != args.pid:
            return
        procp = load_proc(event["pid"])
        rec = build_record(event, procp)
        if args.user and args.user not in (rec["user"], rec.get("local_user")):
            return

        if logf:
            logf.write(json.dumps(rec, ensure_ascii=False) + "\n")
        if args.json:
            print(json.dumps(rec, ensure_ascii=False), flush=True)
        else:
            print(fmt_line(rec))

    b["events"].open_perf_buffer(handle)

    def shutdown(sig, frame):
        print("\n[*] 退出，卸载 eBPF 程序。")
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
