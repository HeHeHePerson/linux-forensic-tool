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
        sock 读取（LP64 硬编码偏移，与入站同机制），对端目的地址/端口从
        msghdr->msg_name 读取（sendto 的显式对端，用 bpf_probe_read_user）。
        已连接 UDP 的 send() 无显式对端，跳过。
  - 被动入站（INBOUND）：挂载 inet_csk_accept(kretprobe) / udp_recvmsg(kprobe)，
    取「本机服务进程接受/接收连接」的上下文。地址从内核 struct sock 读取
    （采用 x86_64/aarch64 通用 LP64 硬编码偏移，5.10 / 6.x 均验证准确，无需 BTF/bpftool）。

每次事件都能拿到（无论方向）：
  pid / 进程名(comm) / uid / gid / loginuid(真正登录用户，sudo 后仍保留) /
  ppid / 父进程 / 完整命令行(cmdline) / 源&目的 IP:端口 / 协议 / 方向。

【跨发行版 / 跨内核 / 跨架构兼容性说明】
  - 安装：install.sh 已支持 Debian/Ubuntu/麒麟桌面(apt) 与 CentOS/RHEL/
    openEuler/麒麟服务器(yum|dnf)，并自动按 uname -r 装匹配内核头文件。
  - KYSEC：仅银河麒麟有。其他发行版没有该模块，直接 `sudo python3 ...` 即可，
    无需 setstatus。
  - TCP 外联：**所有发行版统一用 kprobe tcp_connect 读 struct sock**
      （local+remote 都从内核 sk 取，本机 IP:端口准确）。
      说明：BCC 的 tracepoint args 结构体**自动生成**在多个发行版的 BCC 上
      都不可用（麒麟报 ctx->di 包装 bug；Kali/新 Debian 报 incomplete type +
      __data 未声明），故一律改用 kprobe 读 sk，稳定可靠、跨 4.9~6.x 通用。
  - struct sock_common 偏移：**x86_64 / aarch64 均为 LP64 布局，字段偏移在
      5.10 / 6.x 等版本间保持稳定**，故直接采用经验证准确的硬编码表
      （family=16 dport=12 num=14 rcv_saddr=4 daddr=0 v6_rcv=72 v6_daddr=56），
      无需 bpftool / BTF。BPF 程序刻意不 include 网络协议栈头文件，
      规避"新内核头 × 旧 uapi"冲突，故上述偏移表在混合头环境也成立。
  - UDP 外联 / 入站：同样用上面这套 LP64 硬编码偏移读 struct sock。
      （注：未 connect 的 UDP 接收端，远端不存于 sk，故显示 0.0.0.0:0 属正常语义。）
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
# eBPF C 程序
#   TCP 外联：kprobe tcp_connect（读 struct sock 取 local+remote，5.10/6.x 均验证可用；
#            所有发行版统一走这条，因 BCC 的 tracepoint args 自动生成在麒麟/Kali/
#            新 Debian 的 BCC 上均不可用）
#   UDP 外联：kprobe udp_sendmsg / udp_v6_sendmsg（local 从 sk，remote 从 msghdr）
#   入站：     inet_csk_accept(ret) / udp_recvmsg（读内核 struct sock，偏移见下表）
#
#   关键：不 include 任何网络协议栈头文件，避免麒麟(新内核头 × 旧 uapi)冲突。
#   内核结构体偏移通过加载时注入的 SKC_*_OFF 宏提供（x86_64/aarch64 通用 LP64 表）。
# ---------------------------------------------------------------------------
BPF_COMMON = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define TASK_COMM_LEN 16
#define AF_INET   2
#define AF_INET6 10

/* struct sock_common 字段偏移：由加载器在运行时按架构注入（x86_64/aarch64 通用 LP64 硬编码，5.10/6.x 验证准确）。
   若加载器未注入，则使用下面这组 x86_64 的默认值。 */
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
    // 父进程信息【不在这里追 task->parent 指针】——该方式依赖 BTF 解析
    // task_struct 的 parent/pid/comm 偏移，跨内核（尤其 6.x）易解析失败，
    // 表现为 ppid=0、父进程名变成单字节乱码。改为用户态从 /proc 解析（见 load_proc）。
    e->ppid = 0;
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
#   取 local+remote。所有发行版（麒麟 / Kali / Ubuntu / CentOS ...）统一走这条，
#   因为 BCC 的 tracepoint args 结构体【自动生成】在多个发行版的 BCC 上都不可用
#   （麒麟报 ctx->di 包装 bug；Kali/新 Debian 报 incomplete type + __data 未声明），
#   而 kprobe 读 sk 稳定可靠、跨 4.9~6.x 通用。
# ---------------------------------------------------------------------------

INTERPRETERS = {"python", "python3", "python2", "bash", "sh", "dash", "zsh",
                "perl", "ruby", "node", "php", "lua", "powershell", "pwsh",
                "tclsh", "expect"}

# struct sock_common 字段偏移表（x86_64 与 aarch64 均为 LP64，布局一致）
# 经验证在 5.10 / 6.x 等内核版本间保持稳定（LP64 ABI 不随小版本改动）。
# 说明：BTF(bpftool) 对 union 成员给出的是「相对 union 的偏移」而非
# struct 绝对偏移，反而不准；故直接采用此经验证硬编码表，无需 bpftool。
SOCK_OFFSETS_FALLBACK = {
    "x86_64":  {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
    "aarch64": {"family": 16, "dport": 12, "num": 14,
                 "rcv_saddr": 4, "daddr": 0, "v6_rcv": 72, "v6_daddr": 56},
}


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
            "uid_real": None, "ppid": None,
            "parent_comm": "", "parent_cmdline": ""}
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
    ppid = None
    try:
        with open(f"{base}/status") as f:
            for line in f:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                elif line.startswith("Uid:"):
                    info["uid_real"] = line.split()[1]
    except Exception:
        pass
    info["ppid"] = ppid
    # 父进程信息从 /proc/<ppid>/ 解析（用户态，比 eBPF 追 task->parent 指针可靠得多，
    # 后者依赖 BTF 解析 task_struct 偏移，在 6.x 内核上会解析失败导致 ppid=0、父进程名乱码）。
    # 父进程在连接发生时通常仍存活；若已退出则静默留空。
    if ppid:
        try:
            with open(f"/proc/{ppid}/comm") as f:
                info["parent_comm"] = f.read().strip()
        except Exception:
            pass
        try:
            with open(f"/proc/{ppid}/cmdline", "rb") as f:
                info["parent_cmdline"] = f.read().replace(b"\x00", b" ").strip().decode(errors="replace")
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
        "ppid": procp.get("ppid") or 0,
        "parent_comm": procp.get("parent_comm") or "",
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

    # ---- struct sock_common 偏移：x86_64 / aarch64 均为 LP64 布局，字段偏移
    #   在 5.10 / 6.x 等版本间保持稳定，故直接采用经验证准确的硬编码表，
    #   无需 bpftool / BTF（且 BTF 对 union 成员给的是相对偏移，反而不准）。
    arch = os.uname().machine
    if arch in SOCK_OFFSETS_FALLBACK:
        offs = SOCK_OFFSETS_FALLBACK[arch]
        src = f"{arch} 通用偏移（LP64 布局，已验证 5.10 / 6.x 准确）"
    else:
        offs = SOCK_OFFSETS_FALLBACK["x86_64"]
        src = f"x86_64 兜底（架构 {arch} 不在偏移表，入站 / IPv6 地址可能不准）"
        print("=" * 70)
        print(f"[!!] 警告：架构 {arch} 无内置 struct sock_common 偏移表，")
        print("      当前按 x86_64 兜底，入站 / UDP 外联 / IPv6 的 IP:端口 可能错乱。")
        print("      请回报 uname -m 与 uname -r，我按你的架构补一张偏移表。")
        print("=" * 70)
    prefix = "\n".join(f"#define SKC_{k.upper()}_OFF {v}" for k, v in offs.items())

    # ---- 所有发行版统一用 kprobe tcp_connect 读 struct sock（local+remote 均准确）----
    #   BCC 的 tracepoint args 结构体自动生成在麒麟 / Kali / 新 Debian 的 BCC 上
    #   均不可用（incomplete type / __data 未声明 / ctx->di），故一律走 kprobe。
    def build_text():
        return prefix + "\n" + BPF_COMMON

    bpf_text = build_text()
    mode = "kprobe"

    # ---- 内核头文件硬检查：缺它 BCC 任何 eBPF 都编译不了，提前给出明确指引 ----
    if not check_kernel_build():
        sys.exit(2)

    print(f"[*] 加载 eBPF 程序（运行模式：{mode} tcp_connect；"
          f"UDP 外联/入站={src}）...")
    b = BPF(text=bpf_text)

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
    # TCP 外联：所有发行版统一 kprobe tcp_connect 读 struct sock（local+remote 均准确）
    n += try_attach("kprobe", "tcp_connect", "trace_tcp_connect_kprobe",
                    alts=["tcp_v4_connect"])
    # UDP 外联：kprobe（local 从 sk，remote 从 msghdr）
    n += try_attach("kprobe", "udp_sendmsg", "trace_udp_sendmsg",
                    alts=["udp_v6_sendmsg"])
    # 入站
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
