#!/usr/bin/env bash
# install.sh — 安装 Linux 攻击溯源取证工具的依赖（BCC + 内核头文件 + bpftool）
# 已适配：Ubuntu/Debian、银河麒麟桌面版 V10（apt / deb 系）、Kali；
#          CentOS/RHEL/Rocky/Alma/openEuler、银河麒麟服务器版 V10（yum/dnf / rpm 系）。
# 注意：不要使用 set -e，否则任一个包安装失败会让整条命令中止。
echo "[*] 开始安装依赖..."

# 读取发行版信息（ID / ID_LIKE）
if [ -f /etc/os-release ]; then
    . /etc/os-release
fi
ID_LIKE="${ID_LIKE:-}"

detect_family() {
    if echo " $ID_LIKE $ID " | grep -qiE ' ubuntu | debian '; then
        echo debian; return
    fi
    if echo " $ID_LIKE $ID " | grep -qiE ' rhel | centos | fedora | openEuler '; then
        echo rhel; return
    fi
    if [ "$ID" = "kylin" ]; then
        # 桌面版(apt) 还是 服务器版(yum)：看哪个包管理器真正存在
        if command -v apt-get >/dev/null 2>&1; then echo debian; return; fi
        if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then echo rhel; return; fi
    fi
    echo unknown
}

# ---- apt 锁处理：其他 apt 进程占用时，等待而非直接失败 ----
# Kali/Ubuntu 等常因后台自动更新(apt-daily)或其他终端的 apt 占用锁，
# 导致脚本瞬间报 "Could not get lock"，所有后续安装连带失败。这里改为等待其释放。
APT_LOCKS="/var/lib/dpkg/lock /var/lib/dpkg/lock-frontend /var/cache/apt/archives/lock /var/lib/apt/lists/lock"
wait_for_apt() {
    local waited=0 max=180
    while true; do
        local held=0
        if command -v fuser >/dev/null 2>&1; then
            sudo fuser $APT_LOCKS >/dev/null 2>&1 && held=1
        else
            pgrep -x apt-get >/dev/null 2>&1 && held=1
            pgrep -x dpkg    >/dev/null 2>&1 && held=1
            pgrep -x apt     >/dev/null 2>&1 && held=1
        fi
        [ "$held" -eq 0 ] && return 0
        waited=$((waited+5))
        if [ "$waited" -ge "$max" ]; then
            echo "[!!] apt/dpkg 锁被其他进程占用超过 ${max}s，无法继续。"
            echo "[!!] 请结束占用进程后再重跑本脚本（不要手动删锁文件）："
            echo "      sudo pkill -x apt-get ; sudo pkill -x dpkg ; sudo pkill -x apt"
            echo "      或等其自行完成（如后台自动更新 apt-daily）后重跑。"
            exit 1
        fi
        echo "[*] 等待 apt 锁释放... (${waited}s/${max}s)"
        sleep 5
    done
}
apt_run() { wait_for_apt; sudo apt-get "$@"; }

install_debian() {
    apt_run update

    # 1) 编译/运行基础依赖（个别包缺失也不应阻断其余）
    apt_run install -y --no-install-recommends \
        bison build-essential cmake flex git libedit-dev \
        libclang-dev python3 python3-dev \
        libelf-dev net-tools || {
        echo "[!] 部分基础依赖安装失败，但继续（不影响 eBPF 运行）。"
    }

    # 2) 内核头文件（BCC 编译 eBPF 的硬性前提，缺它任何 tracepoint/kprobe 都编译失败）。
    #    单独安装，避免被其它包安装失败拖累而整体中止。
    #    注意：麒麟桌面版(基于 18.04)即使装好本包，因用户态 linux-libc-dev 里的 uapi/linux/bpf.h
    #    较旧、与 5.10 内核头冲突，realtime_netmon.py 已通过"不引入网络头 + 自定义最小 struct sock
    #    镜像"规避该冲突，故装好本包即可运行。
    apt_run install -y "linux-headers-$(uname -r)" || {
        echo "[!] 按精确版本 linux-headers-$(uname -r) 安装失败（常见于定制内核，如 +kali / +amd64）。"
        echo "[!] 尝试架构元包 linux-headers-$(dpkg --print-architecture) ..."
        apt_run install -y "linux-headers-$(dpkg --print-architecture)" 2>/dev/null || true
    }

    # 3) 确保 /lib/modules/$(uname -r)/build 指向头文件目录（BCC 靠它定位匹配头文件）。
    #    某些麒麟/定制环境下该软链不会自动创建，需手动补。
    if [ ! -e "/lib/modules/$(uname -r)/build" ] && [ -d "/usr/src/linux-headers-$(uname -r)" ]; then
        sudo ln -sfn "/usr/src/linux-headers-$(uname -r)" "/lib/modules/$(uname -r)/build"
    fi

    # 4) BCC 工具集与 Python 绑定（Debian 系包名 python3-bpfcc）。
    #    注意：libbpfcc-dev 为开发头、运行取证不需要，不强制安装。
    #    不使用 pip（Kali/新 Debian 启用了 PEP 668 externally-managed，pip 系统级安装被禁止）。
    apt_run install -y bpfcc-tools libbpfcc python3-bpfcc || {
        echo "[!] BCC 安装失败。请确认已启用对应软件源(universe 等)后重试："
        echo "    sudo apt-get update && sudo apt-get install -y python3-bpfcc bpfcc-tools"
    }

    # 5) bpftool：现已【不再需要】。
    #    realtime_netmon.py 从 v6 起不再用 BTF 解析结构体偏移，改为 LP64 硬编码偏移表
    #    （family=16 dport=12 num=14 rcv_saddr=4 daddr=0 v6_rcv=72 v6_daddr=56），
    #    在 5.10 / 6.x 的 x86_64 / aarch64 上均验证准确，无需 bpftool / BTF。
    #    这里仍尝试安装（无害，便于其它 eBPF 调试），但即使没装也不影响本工具运行。
    apt_run install -y bpftool 2>/dev/null || \
        apt_run install -y linux-tools-common 2>/dev/null || \
        echo "[*] 未安装 bpftool（可选，本工具无需）：偏移用 LP64 硬编码，无需 BTF。"
}

install_rhel() {
    local PM
    PM="$(command -v dnf || command -v yum)"
    if [ -z "$PM" ]; then
        echo "[!] 未找到 yum/dnf，请先确认包管理器。" ; exit 1
    fi
    echo "[*] 检测到 rpm 系，使用 $PM 安装 bcc ..."
    sudo $PM install -y bcc bcc-tools python3-bcc \
        "kernel-devel-$(uname -r)" "kernel-headers-$(uname -r)" \
        elfutils-libelf-devel clang llvm perl net-tools || {
        echo "[!] 默认源未找到 bcc。请先启用对应更新源后再试，例如："
        echo "    sudo $PM install -y --enablerepo=ks10-adv-updates-sp2 bcc bcc-tools python3-bcc"
        exit 1
    }
    # 可选：bpftool（运行时自动解析 struct sock 偏移，入站更准；无则回退 5.10 兜底）
    sudo $PM install -y bpftool 2>/dev/null || \
        echo "[*] 未安装 bpftool（可选）：入站地址将使用 5.10 兜底偏移。"
}

FAMILY="$(detect_family)"
echo "[*] 检测到派系: $FAMILY (ID=$ID ID_LIKE=$ID_LIKE)"

case "$FAMILY" in
    debian)
        echo "[*] 使用 apt 安装（Ubuntu / 麒麟桌面版 / Kali 路径）"
        install_debian
        ;;
    rhel)
        echo "[*] 使用 yum/dnf 安装（CentOS / openEuler / 麒麟服务器版 路径）"
        install_rhel
        ;;
    *)
        echo "[!] 未识别发行版：ID=$ID  ID_LIKE=$ID_LIKE"
        echo "    若你是 桌面版麒麟/Debian/Ubuntu/Kali(apt)，请手动执行："
        echo "    sudo apt-get update && sudo apt-get install -y bpfcc-tools libbpfcc python3-bpfcc linux-headers-\$(uname -r) bpftool"
        echo "    若你是 服务器版麒麟(yum)，请手动执行："
        echo "    sudo yum install -y bcc bcc-tools python3-bcc kernel-devel-\$(uname -r) clang llvm"
        exit 1
        ;;
esac

echo "[*] 验证 BCC 是否可用..."
python3 -c "import bcc; print('BCC OK:', bcc.__file__)" || {
    echo "[!] BCC 导入失败。常见原因：内核版本过低(<4.9)、内核头文件缺失/不匹配、或 python3-bcc 未装。"
    exit 1
}

echo "[*] 校验内核头文件是否就位（BCC 编译 eBPF 的硬性前提）..."
if [ -e "/lib/modules/$(uname -r)/build/include" ]; then
    echo "[*] 内核头文件 OK: /lib/modules/$(uname -r)/build/include"
else
    echo "==================================================================="
    echo "[!!] 内核头文件仍未就绪！取证工具将无法编译 eBPF 程序。"
    echo "[!!] 当前运行内核： $(uname -r)"
    echo "[!!] 请手动安装与运行内核【匹配】的头文件："
    echo "      sudo apt-get update"
    echo "      sudo apt-get install -y linux-headers-$(uname -r)"
    echo "      若仓库无此精确版本（定制内核常见），可试架构元包："
    echo "      sudo apt-get install -y linux-headers-$(dpkg --print-architecture)"
    echo "      内核与头文件须同源同版本；若仍失败，回到获取该内核的同一来源安装对应头文件。"
    echo "==================================================================="
fi

echo "[*] 安装完成。下一步："
echo "    sudo python3 realtime_netmon.py            # 实时取证"
echo "    sudo python3 postmortem_forensics.py --all --netmon-log /var/log/netmon.log"
