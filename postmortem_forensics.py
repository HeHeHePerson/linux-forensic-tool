#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
postmortem_forensics.py — Linux 攻击事后取证工具
=================================================

真实场景里，攻击可能已经发生了，此时再上 eBPF 只能看"此后"的连接。
本工具的设计是：把实时工具 realtime_netmon.py 的 --log 持久日志作为
"第一手证据"，再尽量从系统残留中还原"当时"的主动外联行为（需求5）。

取证来源（都是系统里事后仍能找到的痕迹）：
  1. eBPF 持久日志（realtime_netmon.py --log 产生的 JSON 行）—— 最完整、最准
  2. auditd 审计日志（ausearch / /var/log/audit/audit.log 中的 connect 系统调用）
  3. 各用户 shell 历史（.bash_history / .zsh_history / .bashrc HISTTIMEFORMAT）
  4. 定时任务：cron（/etc/cron*、/var/spool/cron/*）、at、systemd timers
  5. 当前 /proc/net 连接表 → 反查到进程/二进制（看是否还有"活"的反连）
  6. 可疑脚本扫描：找出 incident 时间窗附近被修改的 .sh/.py/.pl 等
  7. 登录痕迹：wtmp/last、/var/log/auth.log（谁在案发时段登录过）
  8. 进程记账（psacct/acct 的 lastcomm）—— 若曾开启可还原历史命令

输出：控制台汇总 + 一份 JSON 报告（--report 指定路径）。

用法：
  sudo python3 postmortem_forensics.py --netmon-log /var/log/netmon.log
  sudo python3 postmortem_forensics.py --netmon-log /var/log/netmon.log \
        --window 2026-07-18T12:00:00 --report /tmp/forensics.json
  sudo python3 postmortem_forensics.py --audit --history --cron --all
"""

import sys
import os
import re
import json
import argparse
import subprocess
import glob
import datetime
import pwd

NET_KEYWORDS = ["telnet", "nc", "ncat", "nmap", "curl", "wget", "ssh", "scp",
                 "rsync", "socat", "python", "perl", "bash", "sh ", "ftp",
                 "openssl s_client", "ping", "/dev/tcp", "wget", "tftp", "proxychains"]

# 常见 home / 脚本目录
SCAN_DIRS = ["/tmp", "/var/tmp", "/dev/shm", "/root",
             "/home", "/opt", "/usr/local/bin", "/etc/cron.d"]
SCRIPT_EXT = (".sh", ".py", ".pl", ".rb", ".php", ".lua", ".js", ".bash", ".ksh")


def run(cmd, shell=False):
    try:
        p = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return p.stdout + p.stderr
    except Exception as e:
        return f"<error: {e}>"


def parse_netmon_log(path, window_start=None, window_end=None):
    """解析实时工具的持久 JSON 日志（第一手证据）。"""
    if not path or not os.path.exists(path):
        return []
    out = []
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        ts = rec.get("ts_ns")
        if window_start and ts and ts / 1e9 < window_start:
            continue
        if window_end and ts and ts / 1e9 > window_end:
            continue
        out.append(("eBPF持久日志", rec))
    return out


def parse_audit(window_start=None, window_end=None):
    """从 auditd 中提取 connect 系统调用（需 auditd 曾开启）。"""
    out = []
    raw = ""
    # 优先 ausearch，失败再直接读文件
    if shutil_which("ausearch"):
        raw = run(["ausearch", "-m", "SYSCALL", "-sc", "connect", "--input-logs"])
    audit_file = "/var/log/audit/audit.log"
    if not raw.strip() and os.path.exists(audit_file):
        raw = open(audit_file, errors="replace").read()
    for m in re.finditer(r"type=SYSCALL.*?type=.*?\n", raw, re.S):
        block = m.group(0)
        if "connect" not in block and "sendto" not in block:
            continue
        info = {}
        for k in ("pid", "uid", "auid", "comm", "exe"):
            mm = re.search(rf"\b{k}=([^\s]+)", block)
            if mm:
                info[k] = mm.group(1)
        info["raw"] = block.strip()[:500]
        out.append(("auditd", info))
    return out


def scan_shell_history():
    """扫描所有可发现用户的 shell 历史，找网络外联命令。"""
    out = []
    homes = ["/root"]
    # 从 passwd 取所有用户 home
    try:
        for pw in pwd.getpwall():
            if pw.pw_dir.startswith("/") and os.path.isdir(pw.pw_dir):
                homes.append(pw.pw_dir)
    except Exception:
        pass
    hist_files = []
    for h in set(homes):
        for name in (".bash_history", ".zsh_history", ".histfile", ".bashrc"):
            p = os.path.join(h, name)
            if os.path.exists(p):
                hist_files.append(p)
    for hf in hist_files:
        try:
            txt = open(hf, errors="replace").read()
        except Exception:
            continue
        for i, line in enumerate(txt.splitlines(), 1):
            low = line.lower()
            if any(k in low for k in NET_KEYWORDS):
                out.append(("shell历史", {"file": hf, "line_no": i, "cmd": line.strip()}))
    return out


def scan_cron():
    out = []
    patterns = ["/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/*",
                "/var/spool/cron/crontabs/*", "/etc/cron.hourly/*",
                "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*"]
    for pat in patterns:
        for f in glob.glob(pat):
            if not os.path.isfile(f):
                continue
            try:
                txt = open(f, errors="replace").read()
            except Exception:
                continue
            for i, line in enumerate(txt.splitlines(), 1):
                low = line.lower()
                if any(k in low for k in NET_KEYWORDS) and not line.strip().startswith("#"):
                    out.append(("cron定时任务", {"file": f, "line_no": i, "cmd": line.strip()}))
    # systemd timers
    out.append(("systemd-timers", {"raw": run(["systemctl", "list-timers", "--all"])}))
    # at 队列
    atd = run(["atq"])
    if atd.strip():
        out.append(("at队列", {"raw": atd}))
    return out


def scan_proc_net():
    """当前活动连接 → 反查进程（看是否仍有存活的反连/C2）。"""
    out = []
    try:
        from socket import inet_ntoa
        import struct
        for proto, path in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"),
                             ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")):
            if not os.path.exists(path):
                continue
            for line in open(path).read().splitlines()[1:]:
                f = line.split()
                if len(f) < 10:
                    continue
                local, remote = f[1], f[2]
                st = f[3]
                inode = f[9]
                # 反查持有该 inode 的进程
                pid_exe = ""
                for pe in glob.glob("/proc/[0-9]*/fd/*"):
                    try:
                        tgt = os.readlink(pe)
                        if tgt == f"socket:[{inode}]":
                            pid = pe.split("/")[2]
                            pid_exe = f"pid={pid} exe=" + os.readlink(f"/proc/{pid}/exe")
                            break
                    except Exception:
                        continue
                # 只关心"已建立(0A)"或"对外"的
                if st == "01" or st == "0A" or remote != "00000000:0000":
                    out.append(("当前连接表", {
                        "proto": proto, "local": local, "remote": remote,
                        "state": st, "inode": inode, "process": pid_exe}))
    except Exception as e:
        out.append(("当前连接表", {"error": str(e)}))
    return out


def scan_recent_scripts(window_start=None, window_end=None):
    """找时间窗附近被改过的脚本（攻击者常落地脚本）。"""
    out = []
    now = datetime.datetime.now()
    ws = datetime.datetime.fromtimestamp(window_start) if window_start else now - datetime.timedelta(days=7)
    we = datetime.datetime.fromtimestamp(window_end) if window_end else now
    for d in SCAN_DIRS:
        if not os.path.isdir(d):
            continue
        for root, dirs, files in os.walk(d):
            # 不深入过大目录
            if root.count("/") > 6:
                dirs[:] = []
                continue
            for fn in files:
                if not fn.endswith(SCRIPT_EXT):
                    continue
                fp = os.path.join(root, fn)
                try:
                    mt = datetime.datetime.fromtimestamp(os.path.getmtime(fp))
                except Exception:
                    continue
                if ws <= mt <= we:
                    out.append(("可疑脚本(近期修改)", {
                        "path": fp, "mtime": mt.strftime("%Y-%m-%d %H:%M:%S"),
                        "size": os.path.getsize(fp)}))
    return out


def scan_logins(window_start=None, window_end=None):
    out = []
    # last 命令
    last = run(["last", "-F"])
    for line in last.splitlines():
        out.append(("登录记录(last)", {"raw": line.strip()}))
    # auth.log 中的 Accepted
    for af in ("/var/log/auth.log", "/var/log/secure"):
        if os.path.exists(af):
            txt = open(af, errors="replace").read()
            for line in txt.splitlines():
                if "Accepted" in line or "session opened" in line:
                    out.append(("SSH/登录(auth.log)", {"raw": line.strip()}))
    return out


def scan_process_accounting():
    out = []
    if shutil_which("lastcomm"):
        out.append(("进程记账(lastcomm)", {"raw": run(["lastcomm"])}))
    return out


def shutil_which(name):
    from shutil import which
    return which(name)


def main():
    ap = argparse.ArgumentParser(description="Linux 攻击事后取证")
    ap.add_argument("--netmon-log", metavar="FILE", help="realtime_netmon.py 的持久日志")
    ap.add_argument("--audit", action="store_true", help="解析 auditd 日志")
    ap.add_argument("--history", action="store_true", help="扫描 shell 历史")
    ap.add_argument("--cron", action="store_true", help="扫描 cron/at/systemd")
    ap.add_argument("--proc", action="store_true", help="扫描当前连接表")
    ap.add_argument("--scripts", action="store_true", help="扫描近期修改的脚本")
    ap.add_argument("--logins", action="store_true", help="扫描登录记录")
    ap.add_argument("--all", action="store_true", help="启用全部来源")
    ap.add_argument("--window", metavar="TIME", help="时间窗起点 ISO，如 2026-07-18T12:00:00")
    ap.add_argument("--report", metavar="FILE", help="输出 JSON 报告路径")
    args = ap.parse_args()

    ws = None
    we = None
    if args.window:
        try:
            ws = datetime.datetime.fromisoformat(args.window).timestamp()
            we = datetime.datetime.now().timestamp()
        except Exception:
            print("[!] --window 解析失败，忽略时间窗")

    findings = {"eBPF持久日志": [], "auditd": [], "shell历史": [],
                "cron定时任务": [], "systemd-timers": [], "at队列": [],
                "当前连接表": [], "可疑脚本(近期修改)": [],
                "登录记录(last)": [], "SSH/登录(auth.log)": [],
                "进程记账(lastcomm)": []}

    if args.netmon_log:
        findings["eBPF持久日志"] = parse_netmon_log(args.netmon_log, ws, we)
    if args.all or args.audit:
        findings["auditd"] = parse_audit(ws, we)
    if args.all or args.history:
        findings["shell历史"] = scan_shell_history()
    if args.all or args.cron:
        c = scan_cron()
        for src, item in c:
            findings.setdefault(src, []).append(item)
    if args.all or args.proc:
        findings["当前连接表"] = scan_proc_net()
    if args.all or args.scripts:
        findings["可疑脚本(近期修改)"] = scan_recent_scripts(ws, we)
    if args.all or args.logins:
        for src, item in scan_logins(ws, we):
            findings.setdefault(src, []).append(item)
    if args.all:
        for src, item in scan_process_accounting():
            findings.setdefault(src, []).append(item)

    # 控制台汇总
    print("=" * 78)
    print(" Linux 攻击事后取证报告 ")
    print("=" * 78)
    for src, items in findings.items():
        if not items:
            continue
        print(f"\n### [{src}] 命中 {len(items)} 条")
        for it in items[:40]:
            if isinstance(it, tuple):
                # (src, dict)
                _, d = it
            else:
                d = it
            if isinstance(d, dict):
                brief = " | ".join(f"{k}={v}" for k, v in d.items()
                                   if k not in ("raw",))[:200]
                raw = d.get("raw")
                if raw and len(str(raw).strip()) > 0:
                    brief += "  :: " + str(raw).strip()[:200]
                print("   -", brief)
            else:
                print("   -", str(d)[:200])

    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(findings, f, ensure_ascii=False, indent=2, default=str)
        print(f"\n[*] 完整 JSON 报告已写入 {args.report}")


if __name__ == "__main__":
    main()
