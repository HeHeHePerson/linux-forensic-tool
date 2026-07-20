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

# ---- WSL2 定制内核检测与头文件构建 ----
# WSL2 运行的是 Microsoft 定制内核（uname -r 含 "-microsoft-standard-WSL2"），
# apt 仓库里没有与之精确匹配的头包；即便装 linux-headers-amd64 也是"另一个版本"，
# struct task_struct 布局与运行内核不一致，eBPF 编译出的偏移会错甚至直接编译失败。
# 必须从 Microsoft 官方 WSL2-Linux-Kernel 按精确 tag 准备匹配头文件。
detect_wsl2() {
    case "$(uname -r)" in
        *microsoft*) return 0 ;;
    esac
    grep -qi microsoft /proc/version 2>/dev/null && return 0
    return 1
}

install_wsl2_headers() {
    local KREL BVER TAG REPO SRC
    KREL="$(uname -r)"
    BVER="${KREL%-microsoft*}"            # 6.18.35.2-microsoft-standard-WSL2 -> 6.18.35.2
    TAG="linux-msft-wsl-${BVER}"
    REPO="https://github.com/microsoft/WSL2-Linux-Kernel"
    SRC="/usr/src/linux-headers-${KREL}"

    if [ -e "/lib/modules/${KREL}/build/include/linux/sched.h" ]; then
        echo "[*] WSL2 匹配头文件已存在，跳过构建。"
        return 0
    fi
    if [ "${WSL2_SKIP_HEADER_BUILD:-0}" = "1" ]; then
        echo "[*] WSL2_SKIP_HEADER_BUILD=1：跳过自动构建，请按 README『WSL2 定制内核』手动处理。"
        return 1
    fi
    if ! command -v git >/dev/null 2>&1; then
        echo "[!] 未找到 git，无法自动构建 WSL2 头文件（见 README『WSL2 定制内核』）。"
        return 1
    fi

    if [ ! -f "$SRC/Makefile" ]; then
        echo "[*] 克隆 WSL2 内核源码 tag=${TAG}（浅克隆，首次约数百 MB）..."
        sudo rm -rf "$SRC"
        if ! sudo git clone --depth 1 --branch "$TAG" "$REPO" "$SRC" 2>&1 | tail -8; then
            echo "[!!] 克隆失败：请检查网络，并确认当前为官方 WSL2 内核（tag=${TAG} 应存在）。"
            echo "[!!] 手动步骤见 README『WSL2 定制内核』一节。"
            return 1
        fi
    fi

    echo "[*] 准备匹配头文件（make olddefconfig + modules_prepare，不编译内核本体，约 1-3 分钟）..."
    sudo bash -c "cd '$SRC' && { [ -f Microsoft/config-wsl ] && cp Microsoft/config-wsl .config || make defconfig >/dev/null 2>&1; } && make olddefconfig >/dev/null 2>&1 && make modules_prepare" || {
        echo "[!!] make modules_prepare 失败：请确认已安装 build-essential / bison / flex。"
        return 1
    }
    if [ ! -e "$SRC/include/linux/sched.h" ]; then
        echo "[!!] 头文件准备后仍缺 include/linux/sched.h，构建可能不完整。"
        return 1
    fi
    sudo mkdir -p "/lib/modules/${KREL}"
    sudo ln -sfn "$SRC" "/lib/modules/${KREL}/build"
    echo "[*] WSL2 匹配头文件已就绪：/lib/modules/${KREL}/build -> $SRC"
    return 0
}

install_debian_source_headers() {
    # 通用 Debian/Ubuntu/Kali 兜底：当精确 linux-headers-$(uname -r) 在仓库装不上时
    # （常见于旧内核未重启、或 +kali/+amd64 版本不匹配），用发行版自带的 linux-source
    # 包构建匹配头文件。关键在于用运行内核的 /boot/config-$(uname -r) 配置，
    # 保证 struct task_struct 等布局与运行内核一致，避免 eBPF 偏移错误。
    local KREL SRC TBALL EXTRACTED
    KREL="$(uname -r)"
    SRC="/usr/src/linux-headers-${KREL}"

    if [ -e "/lib/modules/${KREL}/build/include/linux/sched.h" ]; then
        echo "[*] 匹配头文件已存在，跳过构建。"
        return 0
    fi
    if [ "${SOURCE_HEADER_BUILD:-1}" = "0" ]; then
        echo "[*] SOURCE_HEADER_BUILD=0：跳过源码构建。"
        return 1
    fi
    if [ ! -f "/boot/config-${KREL}" ] && [ "${FORCE_SOURCE_BUILD:-0}" != "1" ]; then
        echo "[!] 未找到 /boot/config-${KREL}，无法保证 struct 布局匹配，跳过源码构建。"
        return 1
    fi

    echo "[*] 安装发行版内核源码包 linux-source（提供内核源码 tarball）..."
    apt_run install -y linux-source 2>/dev/null || apt_run install -y "linux-source-${KREL}" 2>/dev/null || {
        echo "[!] 无法安装 linux-source 包（请检查软件源是否启用）。"
        return 1
    }
    TBALL=$(ls -1 /usr/src/linux-source-*.tar.xz /usr/src/linux-source-*.tar.bz2 /usr/src/linux-source-*.tar.gz 2>/dev/null | head -1)
    [ -z "$TBALL" ] && { echo "[!] 未找到 linux-source tarball，构建中止。"; return 1; }

    sudo rm -rf "$SRC"
    sudo mkdir -p "$SRC"
    echo "[*] 解压内核源码（约数十 MB，不编译内核本体）..."
    if ! sudo tar -xf "$TBALL" -C "$SRC" --strip-components=1 2>/dev/null; then
        sudo tar -xf "$TBALL" -C "$(dirname "$SRC")" 2>/dev/null || { echo "[!] 解压失败。"; return 1; }
    fi
    if [ ! -f "$SRC/Makefile" ]; then
        EXTRACTED="$(ls -d "$(dirname "$SRC")"/linux-source-* 2>/dev/null | head -1)"
        [ -n "$EXTRACTED" ] && SRC="$EXTRACTED"
    fi
    [ ! -f "$SRC/Makefile" ] && { echo "[!] 解压后未找到内核 Makefile。"; return 1; }

    # 配置：优先用运行内核的 /boot/config-$(uname -r)（最匹配 struct 布局）
    if [ -f "/boot/config-${KREL}" ]; then
        sudo cp "/boot/config-${KREL}" "$SRC/.config"
        echo "[*] 使用 /boot/config-${KREL} 配置（与运行内核最匹配）。"
    else
        sudo make -C "$SRC" defconfig >/dev/null 2>&1 || true
    fi

    echo "[*] 准备匹配头文件（make olddefconfig + modules_prepare，约 1-3 分钟）..."
    sudo bash -c "cd '$SRC' && make olddefconfig >/dev/null 2>&1 && make modules_prepare" || {
        echo "[!!] make modules_prepare 失败：请确认已安装 build-essential / bison / flex。"
        return 1
    }
    sudo mkdir -p "/lib/modules/${KREL}"
    sudo ln -sfn "$SRC" "/lib/modules/${KREL}/build"
    echo "[*] 匹配头文件已就绪：/lib/modules/${KREL}/build -> $SRC"
    return 0
}

install_debian() {
    apt_run update

    # 1) 编译/运行基础依赖（个别包缺失也不应阻断其余）
    apt_run install -y --no-install-recommends \
        bison build-essential cmake flex git libedit-dev \
        libclang-dev python3 python3-dev \
        libelf-dev net-tools || {
        echo "[!] 部分基础依赖安装失败，但继续（不影响 eBPF 运行）。"
    }

    # 2) 内核头文件（BCC 编译 eBPF 的硬性前提）。
    #    - WSL2 用 Microsoft 定制内核，apt 无对应头包，改为官方源码构建匹配头文件；
    #    - 其它 Debian/Ubuntu/Kali：先装精确版本 linux-headers-$(uname -r)，装不上则
    #      从发行版 linux-source 用 /boot/config-$(uname -r) 构建匹配头文件。
    #    注意：架构元包 linux-headers-<arch> 是【另一个版本】，单独装上也无法让
    #    BCC 通过 /lib/modules/$(uname -r)/build 校验，故不再作为头文件兜底。
    if detect_wsl2; then
        echo "[*] 检测到 WSL2 定制内核（$(uname -r)）：apt 无对应头包，改用官方源码构建匹配头文件。"
        install_wsl2_headers || {
            echo "[!!] WSL2 头文件自动构建未成功，请按 README『WSL2 定制内核』手动处理后再跑本脚本。"
        }
    else
        if apt_run install -y "linux-headers-$(uname -r)"; then
            echo "[*] 已安装精确版本头文件 linux-headers-$(uname -r)。"
        else
            echo "[!] 精确版本 linux-headers-$(uname -r) 安装失败（定制/旧内核，或仓库已无此版本）。"
            echo "[*] 回退：从发行版 linux-source 构建匹配头文件（用 /boot/config-$(uname -r) 保证布局一致）..."
            install_debian_source_headers || {
                echo "[!!] 源码构建也未成功。最稳妥的解法是升级并重启到新内核："
                echo "      sudo apt-get install -y linux-image-$(dpkg --print-architecture) linux-headers-$(dpkg --print-architecture)"
                echo "      sudo reboot   # 重启进入新内核后重跑 sudo bash install.sh"
            }
        fi
        # 3) 确保 /lib/modules/$(uname -r)/build 指向头文件目录（BCC 靠它定位匹配头文件）。
        #    某些麒麟/定制环境下该软链不会自动创建，需手动补。
        if [ ! -e "/lib/modules/$(uname -r)/build" ] && [ -d "/usr/src/linux-headers-$(uname -r)" ]; then
            sudo ln -sfn "/usr/src/linux-headers-$(uname -r)" "/lib/modules/$(uname -r)/build"
        fi
    fi

    # 4) BCC 工具集与 Python 绑定（Debian 系包名 python3-bpfcc）。
    #    注意：libbpfcc-dev 为开发头、运行取证不需要，不强制安装。
    #    不使用 pip（Kali/新 Debian 启用了 PEP 668 externally-managed，pip 系统级安装被禁止）。
    apt_run install -y bpfcc-tools libbpfcc python3-bpfcc || {
        echo "[!] BCC 安装失败。请确认已启用对应软件源(universe 等)后重试："
        echo "    sudo apt-get update && sudo apt-get install -y python3-bpfcc bpfcc-tools"
    }

    # 5) 强烈推荐：bpftool —— 运行时自动解析 struct sock_common 偏移（入站/UDP 外联更准）。
    #    内核不是 5.10 时（如 6.x）必须装，否则工具会回退 5.10 硬编码偏移，IP:端口 极可能错乱。
    #    6.x 内核默认带 BTF(/sys/kernel/btf/vmlinux)，装 bpftool 即可精准取偏移。
    apt_run install -y bpftool 2>/dev/null || \
        apt_run install -y linux-tools-common 2>/dev/null || \
        echo "[*] 未安装 bpftool（建议安装）：非 5.10 内核上入站/UDP 外联地址将用 5.10 兜底偏移。"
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
if [ -e "/lib/modules/$(uname -r)/build/include/linux/sched.h" ]; then
    echo "[*] 内核头文件 OK: /lib/modules/$(uname -r)/build/include"
else
    echo "==================================================================="
    echo "[!!] 内核头文件仍未就绪！取证工具将无法编译 eBPF 程序。"
    echo "[!!] 当前运行内核： $(uname -r)"
    if detect_wsl2; then
        BVER="$(uname -r)"; BVER="${BVER%-microsoft*}"
        echo "[!!] 这是 WSL2 定制内核：apt 无对应头包，且 linux-headers-amd64 是另一版本、不能用。"
        echo "[!!] 请从 Microsoft 官方源码按精确 tag 构建匹配头文件（install.sh 已内置，重跑即可）："
        echo "      sudo git clone --depth 1 --branch linux-msft-wsl-${BVER} \\"
        echo "           https://github.com/microsoft/WSL2-Linux-Kernel /usr/src/linux-headers-$(uname -r)"
        echo "      cd /usr/src/linux-headers-$(uname -r)"
        echo "      sudo cp Microsoft/config-wsl .config && sudo make olddefconfig && sudo make modules_prepare"
        echo "      sudo ln -sfn /usr/src/linux-headers-$(uname -r) /lib/modules/$(uname -r)/build"
    else
        echo "[!!] 请安装与运行内核【匹配】的头文件："
        echo "      sudo apt-get update"
        echo "      sudo apt-get install -y linux-headers-$(uname -r)"
        echo "      若仓库无此精确版本（定制/旧内核常见）："
        echo "      a) 用发行版源码构建（install.sh 已内置，重跑 sudo bash install.sh 即可）："
        echo "         sudo apt-get install -y linux-source && \\"
        echo "         sudo tar -xf /usr/src/linux-source-*.tar.* -C /usr/src/linux-headers-$(uname -r) --strip-components=1 && \\"
        echo "         (cd /usr/src/linux-headers-$(uname -r) && sudo cp /boot/config-$(uname -r) .config && sudo make olddefconfig && sudo make modules_prepare) && \\"
        echo "         sudo ln -sfn /usr/src/linux-headers-$(uname -r) /lib/modules/$(uname -r)/build"
        echo "      b) 或升级并重启到新内核（最稳妥）："
        echo "         sudo apt-get install -y linux-image-$(dpkg --print-architecture) linux-headers-$(dpkg --print-architecture) && sudo reboot"
        echo "      注意：架构元包 linux-headers-$(dpkg --print-architecture) 是另一版本，单独装不能让 BCC 通过校验。"
    fi
    echo "==================================================================="
fi

echo "[*] 安装完成。下一步："
echo "    sudo python3 realtime_netmon.py            # 实时取证"
echo "    sudo python3 postmortem_forensics.py --all --netmon-log /var/log/netmon.log"
