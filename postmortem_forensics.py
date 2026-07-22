#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
postmortem_forensics.py — Linux 攻击事后取证 + collector 端分析
===============================================================

设计（遵循《方案优化蓝图》）：
  - 实时工具 realtime_netmon.py 是**哑传感器**：零检测逻辑、只负责采集并
    （可选）经 TLS 双写到可信 collector。所有检测/IOC 匹配/时间线聚合都
    在本工具（即 collector/分析侧）做 —— 攻击者即便控制了被取证机，也看不到
    也改不了检测规则。
  - 本工具把实时工具的持久日志（或 collector 落盘的 envelope）作为第一手证据，
    再融合 auditd / shell 历史 / cron / 连接表 / 登录记录等系统残留还原攻击。

新增的溯源增强能力（P0/P1）：
  1. 完整性校验：HMAC 逐行签名核验、双时钟篡改检测（wall_ns 回跳 vs mono_ns）、
     探针静默缺口（HEARTBEAT 序号断档）、perf buffer 丢事件（EVIDENCE_GAP）。
  2. IOC 检测：dst_ip / exe sha256 命中已知 C2 / 恶意样本（feed 文件驱动）。
  3. 叙事时间线：按「祖先链根 + 对端 IP + 时间窗」聚合，自动串出
     "进程 → 连接" 的攻击链，并标注 IOC 命中与置信度。

取证来源（系统残留）：
  auditd / shell 历史 / cron / 当前连接表 / 近期修改脚本 / 登录记录 / 进程记账。

输出：控制台叙事时间线 + 完整性结论；--report 指定 JSON 机器可读报告。

用法：
  sudo python3 postmortem_forensics.py --all --netmon-log /var/log/netmon.log \
        --ioc-ip-file ioc_ips.txt --ioc-sha-file ioc_sha.txt \
        --hmac-key-file collector.key --report /tmp/forensics.json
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
import hashlib
import hmac
import ipaddress

NET_KEYWORDS = ["telnet", "nc", "ncat", "nmap", "curl", "wget", "ssh", "scp",
                "rsync", "socat", "python", "perl", "bash", "sh ", "ftp",
                "openssl s_client", "ping", "/dev/tcp", "wget", "tftp", "proxychains"]

SCAN_DIRS = ["/tmp", "/var/tmp", "/dev/shm", "/root",
             "/home", "/opt", "/usr/local/bin", "/etc/cron.d"]
SCRIPT_EXT = (".sh", ".py", ".pl", ".rb", ".php", ".lua", ".js", ".bash", ".ksh")

# 私有网段（用于"无父进程外联私网"等启发式，不依赖外联情报时也有效）
_PRIVATE_NETS = [ipaddress.ip_network(c) for c in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                  "127.0.0.0/8", "169.254.0.0/16", "::1/128",
                  "fc00::/7", "fe80::/10")]


def run(cmd, shell=False):
    try:
        p = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=30)
        return p.stdout + p.stderr
    except Exception as e:
        return f"<error: {e}>"


def _is_private(ip):
    try:
        a = ipaddress.ip_address(ip.split(":")[0])
        return any(a in n for n in _PRIVATE_NETS)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 解析实时工具日志（第一手证据）
#   兼容两种来源：
#     - 本地 --log 写出的原始 NDJSON 记录（字段含 mono_ns / wall_ns / ancestry ...）
#     - collector 落盘的 envelope：{"type":"EVENT","seq","sig","payload":{...}}
#   同时收集 EVIDENCE_GAP / HEARTBEAT 元事件供完整性分析。
# ---------------------------------------------------------------------------
def parse_netmon_log(path, window_start=None, window_end=None):
    if not path or not os.path.exists(path):
        return [], [], []
    events, gaps, heartbeats = [], [], []
    for line in open(path, errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        # collector envelope 解包
        if rec.get("type") == "EVENT" and "payload" in rec:
            env = rec
            rec = rec["payload"]
            rec["_envelope"] = env
        # 元事件分流
        mtype = rec.get("type")
        if mtype == "EVIDENCE_GAP":
            gaps.append(rec)
            continue
        if mtype == "HEARTBEAT":
            heartbeats.append(rec)
            continue
        # 时间窗过滤（用 wall_ns，即 epoch 纳秒）
        ts = rec.get("wall_ns") or rec.get("ts_ns")
        if ts is None:
            continue
        if window_start and ts / 1e9 < window_start:
            continue
        if window_end and ts / 1e9 > window_end:
            continue
        events.append(rec)
    return events, gaps, heartbeats


# ---------------------------------------------------------------------------
# 完整性校验（5.1 / 1.3 / 1.4）
# ---------------------------------------------------------------------------
def verify_integrity(events, gaps, heartbeats, hmac_key):
    """返回完整性结论 dict：
       hmac_ok      : 有签名的事件是否全部验过（无密钥则标 unknown）
       clock_tamper : wall_ns 是否出现"真实时间前进但墙上钟回跳"的篡改迹象
       silent_gaps  : HEARTBEAT 序号断档区间（探针可能静默）
       evidence_gaps: perf buffer 丢事件计数
    """
    report = {
        "hmac_ok": "unknown",
        "hmac_checked": 0,
        "hmac_failed": 0,
        "clock_tamper": False,
        "clock_tamper_detail": "",
        "silent_gaps": [],
        "evidence_gaps": sum(g.get("lost", 0) for g in gaps),
    }

    # HMAC 核验
    if hmac_key:
        ok = fail = 0
        for e in events:
            env = e.get("_envelope")
            if not env or not env.get("sig"):
                continue
            raw = json.dumps(e, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":")).encode("utf-8")
            body = f"{env['seq']}|{e['mono_ns']}|".encode("utf-8") + raw
            mac = hmac.new(hmac_key, body, hashlib.sha256).hexdigest()
            if hmac.compare_digest(mac, env["sig"]):
                ok += 1
            else:
                fail += 1
        report["hmac_checked"] = ok + fail
        report["hmac_failed"] = fail
        report["hmac_ok"] = (fail == 0)

    # 双时钟篡改检测：按 mono_ns 排序后，wall_ns 不应明显回跳
    ordered = sorted(events, key=lambda x: x.get("mono_ns", 0))
    for i in range(1, len(ordered)):
        d_mono = ordered[i].get("mono_ns", 0) - ordered[i - 1].get("mono_ns", 0)
        d_wall = ordered[i].get("wall_ns", 0) - ordered[i - 1].get("wall_ns", 0)
        if d_mono > 0 and d_wall < -5e8:   # 真实时间前进 ≥1s，墙上钟却回跳 ≥0.5s
            report["clock_tamper"] = True
            report["clock_tamper_detail"] = (
                f"mono+{d_mono/1e9:.1f}s 但 wall 回跳 {abs(d_wall)/1e9:.1f}s "
                f"@ wall={datetime.datetime.fromtimestamp(ordered[i]['wall_ns']/1e9)}")
            break

    # 探针静默缺口：HEARTBEAT seq 连续性
    seqs = sorted(h.get("seq", 0) for h in heartbeats if h.get("seq"))
    missing = []
    for i in range(1, len(seqs)):
        if seqs[i] - seqs[i - 1] > 1:
            missing.append((seqs[i - 1] + 1, seqs[i] - 1))
    report["silent_gaps"] = missing
    return report


# ---------------------------------------------------------------------------
# IOC 加载与检测（分支 3：检测全在 collector/分析侧）
# ---------------------------------------------------------------------------
def load_ioc(ip_file=None, sha_file=None, domain_file=None):
    ioc = {"ips": set(), "shas": set(), "domains": set()}
    for f, key in ((ip_file, "ips"), (sha_file, "shas"), (domain_file, "domains")):
        if f and os.path.exists(f):
            with open(f, errors="replace") as fh:
                for ln in fh:
                    ln = ln.strip().lower()
                    if ln and not ln.startswith("#"):
                        ioc[key].add(ln)
    return ioc


def _exe_sha256(rec):
    """优先用事件中自带的 exe_ino 不可靠（那是 inode）；这里按 exe 路径算 sha256。
    文件已删除则返回 None（标注“样本不可得”）。"""
    exe = rec.get("exe")
    if not exe or not os.path.exists(exe):
        return None
    try:
        h = hashlib.sha256()
        with open(exe, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def detect_ioc(rec, ioc):
    hits = []
    remote = rec.get("remote", "")
    ip = remote.rsplit(":", 1)[0] if ":" in remote else remote
    if ip in ioc["ips"]:
        hits.append(("IOC_IP", ip))
    sha = rec.get("exe_sha256") or _exe_sha256(rec)
    if sha and sha in ioc["shas"]:
        hits.append(("IOC_SHA", sha))
    return hits


# ---------------------------------------------------------------------------
# 叙事时间线聚合（分支 3 #1）
#   按「祖先链根(最远祖先) + 对端 IP + 时间窗(按小时桶)」聚合，串出攻击链。
# ---------------------------------------------------------------------------
def _root_ancestor(rec):
    anc = rec.get("ancestry") or []
    if anc:
        return anc[-1]   # 最远祖先 = 真正触发者（人类/服务）
    return {"pid": rec.get("pid"), "comm": rec.get("comm", "?")}


def build_timeline(events, ioc):
    groups = {}
    for rec in events:
        root = _root_ancestor(rec)
        remote = rec.get("remote", "?")
        bucket = int((rec.get("wall_ns", 0) / 1e9) // 3600)  # 1h 桶
        key = (root.get("pid"), root.get("comm"), remote, bucket)
        g = groups.setdefault(key, {
            "root_pid": root.get("pid"), "root_comm": root.get("comm"),
            "remote": remote, "hour_bucket": bucket,
            "count": 0, "proto": set(), "events": [], "ioc_hits": set(),
            "first_seen": None, "last_seen": None,
            "confidence": "high",
        })
        g["count"] += 1
        g["proto"].add(rec.get("proto", "?"))
        g["events"].append(rec)
        for tag, val in detect_ioc(rec, ioc):
            g["ioc_hits"].add(f"{tag}:{val}")
        w = rec.get("wall_ns", 0)
        g["first_seen"] = w if g["first_seen"] is None else min(g["first_seen"], w)
        g["last_seen"] = w if g["last_seen"] is None else max(g["last_seen"], w)
        # 任一事件祖先置信度低 → 整组降为 medium
        for a in (rec.get("ancestry") or []):
            if "low" in str(a.get("confidence", "")):
                g["confidence"] = "medium"
    # 转成时间排序的叙事列表
    out = []
    for g in groups.values():
        g["proto"] = "/".join(sorted(g["proto"]))
        g["ioc_hits"] = sorted(g["ioc_hits"])
        g["first_seen"] = (datetime.datetime.fromtimestamp(g["first_seen"] / 1e9)
                           .strftime("%Y-%m-%d %H:%M:%S") if g["first_seen"] else "")
        g["last_seen"] = (datetime.datetime.fromtimestamp(g["last_seen"] / 1e9)
                          .strftime("%Y-%m-%d %H:%M:%S") if g["last_seen"] else "")
        out.append(g)
    out.sort(key=lambda x: x["first_seen"])
    return out


# ---------------------------------------------------------------------------
# 既有系统残留扫描（保留原实现）
# ---------------------------------------------------------------------------
def parse_audit(window_start=None, window_end=None):
    out = []
    raw = ""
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
    out = []
    homes = ["/root"]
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
    out.append(("systemd-timers", {"raw": run(["systemctl", "list-timers", "--all"])}))
    atd = run(["atq"])
    if atd.strip():
        out.append(("at队列", {"raw": atd}))
    return out


def scan_proc_net():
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
                if st == "01" or st == "0A" or remote != "00000000:0000":
                    out.append(("当前连接表", {
                        "proto": proto, "local": local, "remote": remote,
                        "state": st, "inode": inode, "process": pid_exe}))
    except Exception as e:
        out.append(("当前连接表", {"error": str(e)}))
    return out


def scan_recent_scripts(window_start=None, window_end=None):
    out = []
    now = datetime.datetime.now()
    ws = datetime.datetime.fromtimestamp(window_start) if window_start else now - datetime.timedelta(days=7)
    we = datetime.datetime.fromtimestamp(window_end) if window_end else now
    for d in SCAN_DIRS:
        if not os.path.isdir(d):
            continue
        for root, dirs, files in os.walk(d):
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
    last = run(["last", "-F"])
    for line in last.splitlines():
        out.append(("登录记录(last)", {"raw": line.strip()}))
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


# ---------------------------------------------------------------------------
# 报告生成
# ---------------------------------------------------------------------------
def print_narrative(timeline, integrity, ioc_counts):
    print("\n" + "=" * 78)
    print(" 完整性结论")
    print("=" * 78)
    print(f"  HMAC 签名核验      : {integrity['hmac_ok']}"
          f"（已检 {integrity['hmac_checked']}，失败 {integrity['hmac_failed']}）")
    print(f"  双时钟篡改检测      : {'⚠ 发现篡改迹象' if integrity['clock_tamper'] else '未检出'}")
    if integrity["clock_tamper_detail"]:
        print(f"      -> {integrity['clock_tamper_detail']}")
    print(f"  探针静默缺口(HEARTBEAT 断档): "
          f"{integrity['silent_gaps'] if integrity['silent_gaps'] else '无'}")
    print(f"  perf buffer 丢事件  : {integrity['evidence_gaps']} 条（证据缺口）")

    print("\n" + "=" * 78)
    print(f" 叙事时间线（按 祖先根 + 对端IP + 小时窗 聚合，共 {len(timeline)} 条链路）")
    print("=" * 78)
    for g in timeline:
        flag = " [IOC命中]" if g["ioc_hits"] else ""
        print(f"\n• {g['root_comm']}(pid={g['root_pid']}) → {g['remote']} "
              f"[{g['proto']}]  x{g['count']}  {g['first_seen']}~{g['last_seen']}"
              f"  置信度={g['confidence']}{flag}")
        if g["ioc_hits"]:
            for h in g["ioc_hits"]:
                print(f"    ⚠ {h}")
        # 打印该链的代表性事件（最多 3 条，带完整祖先链）
        for rec in g["events"][:3]:
            anc = " → ".join(f"{a.get('comm','?')}({a.get('pid')})"
                             for a in (rec.get("ancestry") or []))
            print(f"    └ {rec.get('comm')}(pid={rec.get('pid')},"
                  f"uid={rec.get('user')}) exe={rec.get('exe')} 链=[{anc}]")
    if ioc_counts:
        print("\nIOC 命中汇总:", ioc_counts)


def main():
    ap = argparse.ArgumentParser(description="Linux 攻击事后取证 + collector 端分析")
    ap.add_argument("--netmon-log", metavar="FILE", help="realtime_netmon.py 的持久日志/collector 落盘")
    ap.add_argument("--audit", action="store_true", help="解析 auditd 日志")
    ap.add_argument("--history", action="store_true", help="扫描 shell 历史")
    ap.add_argument("--cron", action="store_true", help="扫描 cron/at/systemd")
    ap.add_argument("--proc", action="store_true", help="扫描当前连接表")
    ap.add_argument("--scripts", action="store_true", help="扫描近期修改的脚本")
    ap.add_argument("--logins", action="store_true", help="扫描登录记录")
    ap.add_argument("--all", action="store_true", help="启用全部残留来源")
    ap.add_argument("--window", metavar="TIME", help="时间窗起点 ISO，如 2026-07-18T12:00:00")
    ap.add_argument("--report", metavar="FILE", help="输出 JSON 报告路径")
    # ---- 溯源增强（蓝图 P0/P1）----
    ap.add_argument("--hmac-key-file", metavar="FILE",
                    help="(可选)collector 端 HMAC 验签密钥；不提供则跳过验签")
    ap.add_argument("--ioc-ip-file", metavar="FILE", help="IOC: 已知 C2 IP 列表（每行一个）")
    ap.add_argument("--ioc-sha-file", metavar="FILE", help="IOC: 已知恶意样本 sha256 列表")
    ap.add_argument("--ioc-domain-file", metavar="FILE", help="IOC: 域名列表（预留，事件含域名时生效）")
    args = ap.parse_args()

    ws = None
    we = None
    if args.window:
        try:
            ws = datetime.datetime.fromisoformat(args.window).timestamp()
            we = datetime.datetime.now().timestamp()
        except Exception:
            print("[!] --window 解析失败，忽略时间窗")

    hmac_key = b""
    if args.hmac_key_file:
        try:
            with open(args.hmac_key_file, "rb") as f:
                hmac_key = f.read().strip()
        except Exception as ex:
            print(f"[!] 读取 HMAC 密钥失败：{ex}")

    ioc = load_ioc(args.ioc_ip_file, args.ioc_sha_file, args.ioc_domain_file)

    # ---- 第一手证据：实时日志 ----
    events, gaps, heartbeats = ([], [], [])
    if args.netmon_log:
        events, gaps, heartbeats = parse_netmon_log(args.netmon_log, ws, we)

    integrity = verify_integrity(events, gaps, heartbeats, hmac_key)
    timeline = build_timeline(events, ioc)

    # IOC 命中计数（按类型）
    ioc_counts = {}
    for g in timeline:
        for h in g["ioc_hits"]:
            ioc_counts[h] = ioc_counts.get(h, 0) + 1

    # ---- 系统残留（保留）----
    findings = {"eBPF持久日志": [("eBPF", e) for e in events],
                "auditd": [], "shell历史": [], "cron定时任务": [],
                "systemd-timers": [], "at队列": [], "当前连接表": [],
                "可疑脚本(近期修改)": [], "登录记录(last)": [],
                "SSH/登录(auth.log)": [], "进程记账(lastcomm)": []}
    if args.all or args.audit:
        findings["auditd"] = parse_audit(ws, we)
    if args.all or args.history:
        findings["shell历史"] = scan_shell_history()
    if args.all or args.cron:
        for src, item in scan_cron():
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

    # ---- 控制台：叙事时间线（核心交付）----
    print_narrative(timeline, integrity, ioc_counts)

    # ---- 控制台：残留来源摘要 ----
    print("\n" + "=" * 78)
    print(" 系统残留来源摘要")
    print("=" * 78)
    for src, items in findings.items():
        if src == "eBPF持久日志" or not items:
            continue
        print(f"\n### [{src}] 命中 {len(items)} 条")
        for it in items[:20]:
            d = it[1] if isinstance(it, tuple) else it
            if isinstance(d, dict):
                brief = " | ".join(f"{k}={v}" for k, v in d.items()
                                   if k != "raw")[:200]
                if d.get("raw"):
                    brief += "  :: " + str(d["raw"]).strip()[:200]
                print("   -", brief)

    if args.report:
        report = {
            "verify": {
                "hmac_ok": integrity["hmac_ok"],
                "hmac_checked": integrity["hmac_checked"],
                "hmac_failed": integrity["hmac_failed"],
                "clock_tamper": integrity["clock_tamper"],
                "clock_tamper_detail": integrity["clock_tamper_detail"],
                "silent_gaps": integrity["silent_gaps"],
                "evidence_gaps": integrity["evidence_gaps"],
            },
            "timeline": timeline,
            "ioc_hits": ioc_counts,
            "residual": {k: (v if isinstance(v, list) else v)
                         for k, v in findings.items()},
        }
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2, default=str)
        print(f"\n[*] 完整 JSON 报告已写入 {args.report}")


if __name__ == "__main__":
    main()
