#!/usr/bin/env bash
# ============================================================
#  nftables-forward 公共函数库 (lib/common.sh)
#  提供日志、权限、架构、包管理、安全下载/校验、公网 IP 探测、
#  输入校验、端口检测与 systemd 管理等基础能力。
# ============================================================

# 防止重复加载
if [[ -n "${_NFT_COMMON_SH_LOADED:-}" ]]; then
    return 0
fi
_NFT_COMMON_SH_LOADED=1

# --- 颜色定义 ---
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
CYAN="\033[36m"
PLAIN="\033[0m"

# --- 日志函数 ---
_nft_log_to_file() {
    local msg="$1"
    if [[ -n "${LOG_FILE:-}" ]]; then
        printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE" 2>/dev/null || true
    fi
}

log_info() {
    printf '%b[INFO]%b %s\n' "$CYAN" "$PLAIN" "$1"
    _nft_log_to_file "INFO: $1"
}

log_ok() {
    printf '%b[OK]%b %s\n' "$GREEN" "$PLAIN" "$1"
    _nft_log_to_file "OK: $1"
}

log_warn() {
    printf '%b[WARN]%b %s\n' "$YELLOW" "$PLAIN" "$1" >&2
    _nft_log_to_file "WARN: $1"
}

log_err() {
    printf '%b[ERROR]%b %s\n' "$RED" "$PLAIN" "$1" >&2
    _nft_log_to_file "ERROR: $1"
}

log_only() {
    _nft_log_to_file "$1"
}

# --- 基础环境检测 ---
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        log_err "此脚本必须以 root 用户身份运行！"
        exit 1
    fi
}

# 返回标准化架构: amd64 / arm64 / armv7 / 386
detect_arch() {
    local machine
    machine="$(uname -m)"
    case "$machine" in
        x86_64|amd64)   printf '%s\n' "amd64" ;;
        aarch64|arm64)  printf '%s\n' "arm64" ;;
        armv7l|armv7)   printf '%s\n' "armv7" ;;
        i386|i686)      printf '%s\n' "386" ;;
        *)
            log_err "不支持的 CPU 架构: ${machine}"
            return 1
            ;;
    esac
}

# --- 安全临时目录管理 ---
_NFT_TEMP_DIRS=()

cleanup_temp_dirs() {
    local d
    for d in "${_NFT_TEMP_DIRS[@]:-}"; do
        if [[ -n "$d" && -d "$d" ]]; then
            rm -rf -- "$d"
        fi
    done
    return 0
}

make_temp_dir() {
    local prefix="${1:-nft-forward}"
    local tmpdir
    tmpdir="$(mktemp -d "/tmp/${prefix}.XXXXXX")"
    chmod 700 "$tmpdir"
    _NFT_TEMP_DIRS+=("$tmpdir")
    printf '%s\n' "$tmpdir"
}

# --- 包管理器检测与安装（绝不执行全系统 dnf/yum update）---
detect_pkg_manager() {
    if command_exists apt-get; then
        printf '%s\n' "apt"
    elif command_exists dnf; then
        printf '%s\n' "dnf"
    elif command_exists yum; then
        printf '%s\n' "yum"
    elif command_exists zypper; then
        printf '%s\n' "zypper"
    elif command_exists pacman; then
        printf '%s\n' "pacman"
    else
        return 1
    fi
}

_wait_dpkg_lock() {
    local max_wait=60
    local waited=0
    if ! command_exists fuser; then
        return 0
    fi
    while fuser /var/lib/dpkg/lock /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
        if (( waited >= max_wait )); then
            log_warn "等待 dpkg 锁超时 (${max_wait}s)，尝试继续..."
            return 0
        fi
        log_info "等待 dpkg 锁释放... (${waited}/${max_wait}s)"
        sleep 3
        waited=$((waited + 3))
    done
}

# 用法: pkg_install pkg1 pkg2 ...
pkg_install() {
    if [[ $# -eq 0 ]]; then
        return 0
    fi
    local pm
    pm="$(detect_pkg_manager)" || {
        log_err "不支持的包管理器，请手动安装依赖: $*"
        return 1
    }

    local -a pkgs=("$@")
    case "$pm" in
        apt)
            _wait_dpkg_lock
            DEBIAN_FRONTEND=noninteractive apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}"
            ;;
        dnf)
            # 仅安装所需软件包，严禁 dnf update -y 触发全系统升级
            dnf install -y -q "${pkgs[@]}"
            ;;
        yum)
            yum install -y -q epel-release >/dev/null 2>&1 || true
            yum install -y -q "${pkgs[@]}"
            ;;
        zypper)
            zypper --non-interactive install "${pkgs[@]}"
            ;;
        pacman)
            pacman -Sy --noconfirm --needed "${pkgs[@]}"
            ;;
    esac
}

# --- 安全下载与完整性校验 ---
# 强制 HTTPS TLS 1.2+ 与 curl -f (--fail)，绝不关闭证书校验
fetch_url() {
    local url="$1"
    local dest="$2"
    local max_time="${3:-180}"

    if command_exists curl; then
        curl -fsSL --proto '=https' --tlsv1.2 \
            --connect-timeout 15 --max-time "$max_time" \
            --retry 3 --retry-delay 2 \
            -o "$dest" "$url"
        return $?
    elif command_exists wget; then
        wget --https-only --secure-protocol=TLSv1_2 \
            --timeout=15 --tries=3 -q -O "$dest" "$url"
        return $?
    else
        log_err "缺少 curl 和 wget，无法下载: $url"
        return 1
    fi
}

# 校验单个文件 SHA256
# 用法: verify_sha256 <file> <expected_hex_or_checksum_file>
verify_sha256() {
    local file="$1"
    local expected="$2"
    if [[ ! -f "$file" ]]; then
        log_err "待校验文件不存在: $file"
        return 1
    fi
    local actual=""
    if command_exists sha256sum; then
        actual="$(sha256sum "$file" | awk '{print tolower($1)}')"
    elif command_exists shasum; then
        actual="$(shasum -a 256 "$file" | awk '{print tolower($1)}')"
    else
        log_err "系统缺少 sha256sum / shasum，无法校验文件完整性"
        return 1
    fi

    local target_hash=""
    if [[ -f "$expected" ]]; then
        local bname
        bname="$(basename "$file")"
        # 支持标准 "hash  filename" 或单列纯 hash 文件
        target_hash="$(awk -v fn="$bname" '
            NF == 1 && $1 ~ /^[0-9a-fA-F]{64}$/ { print tolower($1); exit }
            NF >= 2 {
                name = $2
                sub(/^\*/, "", name)
                sub(/^.*\//, "", name)
                if (name == fn && $1 ~ /^[0-9a-fA-F]{64}$/) { print tolower($1); exit }
            }
        ' "$expected")"
    else
        target_hash="$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')"
    fi

    if [[ ! "$target_hash" =~ ^[0-9a-f]{64}$ ]]; then
        log_err "无法解析有效的 SHA256 预期值: $expected"
        return 1
    fi
    if [[ "$actual" != "$target_hash" ]]; then
        log_err "SHA256 校验失败! 预期=${target_hash} 实际=${actual}"
        return 1
    fi
    log_ok "SHA256 完整性校验通过 (${actual:0:16}...)"
    return 0
}

# 通过 GitHub /releases/latest 重定向头获取最新 Tag（不消耗 GitHub API 60次/时 配额）
github_latest_tag() {
    local repo="$1"
    local loc=""
    local tag=""

    if command_exists curl; then
        loc="$(curl -fsSLI --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 15 \
            "https://github.com/${repo}/releases/latest" 2>/dev/null \
            | awk 'tolower($1)=="location:" {gsub(/\r/, "", $2); print $2}' | tail -n 1)"
    fi

    if [[ -n "$loc" && "$loc" == *"/releases/tag/"* ]]; then
        tag="${loc##*/releases/tag/}"
        tag="${tag%%\?*}"
    fi

    # 回退 API（过滤 null）
    if [[ -z "$tag" ]] && command_exists curl && command_exists jq; then
        tag="$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 15 \
            "https://api.github.com/repos/${repo}/releases/latest" 2>/dev/null \
            | jq -r '.tag_name // empty' 2>/dev/null || true)"
    fi

    if [[ -z "$tag" || "$tag" == "null" || ! "$tag" =~ ^v?[0-9A-Za-z._-]+$ ]]; then
        return 1
    fi
    printf '%s\n' "$tag"
}

# --- 输入与网络校验（绝不在校验函数中 exit，仅 return 0/1）---
validate_port() {
    local port="${1:-}"
    [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 ))
}

validate_ipv4() {
    local ip="${1:-}"
    [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
    local o1 o2 o3 o4
    IFS='.' read -r o1 o2 o3 o4 <<< "$ip"
    (( 10#$o1 <= 255 && 10#$o2 <= 255 && 10#$o3 <= 255 && 10#$o4 <= 255 ))
}

validate_ipv6() {
    local ip="${1:-}"
    ip="${ip#[}"
    ip="${ip%]}"
    [[ "$ip" == *":"* ]] && [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] && [[ ${#ip} -le 45 ]]
}

validate_domain() {
    local domain="${1:-}"
    [[ -n "$domain" && ${#domain} -le 253 ]] || return 1
    validate_ipv4 "$domain" && return 1
    [[ "$domain" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]] || return 1
    # Reject all-numeric TLDs (e.g. IPv4-like strings such as 999.999.999.999 or 1.2.3.4)
    [[ "${domain##*.}" =~ [a-zA-Z] ]]
}

validate_address() {
    local addr="${1:-}"
    validate_ipv4 "$addr" || validate_ipv6 "$addr" || validate_domain "$addr"
}

is_ipv6() {
    local addr="${1:-}"
    [[ "$addr" == *":"* ]]
}

format_host_for_uri() {
    local host="$1"
    host="${host#[}"
    host="${host%]}"
    if is_ipv6 "$host"; then
        printf '[%s]' "$host"
    else
        printf '%s' "$host"
    fi
}

# --- 并行公网 IP 获取（HTTPS 优先，单轮最坏 <= 3s，绝不串行阻塞 50-75s）---
get_public_ip() {
    local tmpdir
    tmpdir="$(mktemp -d /tmp/nft-ip.XXXXXX)"
    chmod 700 "$tmpdir"

    _probe_ip() {
        local family="$1"
        local url="$2"
        local out="$3"
        local raw=""
        if [[ "$url" == *"cdn-cgi/trace"* ]]; then
            raw="$(curl -fsS "$family" --proto '=https' --tlsv1.2 --connect-timeout 2 --max-time 3 "$url" 2>/dev/null \
                | awk -F'=' '$1=="ip"{gsub(/\r/,"",$2); print $2; exit}')"
        else
            raw="$(curl -fsS "$family" --proto '=https' --tlsv1.2 --connect-timeout 2 --max-time 3 "$url" 2>/dev/null \
                | tr -d '[:space:]')"
        fi
        if [[ "$family" == "-4" ]] && validate_ipv4 "$raw"; then
            printf '%s\n' "$raw" > "$out"
        elif [[ "$family" == "-6" ]] && validate_ipv6 "$raw"; then
            printf '%s\n' "$raw" > "$out"
        fi
    }

    # 并行探测 IPv4 与 IPv6，优先取 IPv4，无 IPv4 则立即可用 IPv6
    _probe_ip -4 "https://www.cloudflare.com/cdn-cgi/trace" "$tmpdir/v4_1" &
    _probe_ip -4 "https://api.ipify.org" "$tmpdir/v4_2" &
    _probe_ip -4 "https://ipv4.icanhazip.com" "$tmpdir/v4_3" &
    _probe_ip -6 "https://www.cloudflare.com/cdn-cgi/trace" "$tmpdir/v6_1" &
    _probe_ip -6 "https://ipv6.icanhazip.com" "$tmpdir/v6_2" &
    wait

    local ip=""
    local f
    for f in "$tmpdir/v4_1" "$tmpdir/v4_2" "$tmpdir/v4_3" "$tmpdir/v6_1" "$tmpdir/v6_2"; do
        if [[ -s "$f" ]]; then
            ip="$(head -n 1 "$f")"
            break
        fi
    done

    rm -rf -- "$tmpdir"
    if [[ -n "$ip" ]]; then
        printf '%s\n' "$ip"
        return 0
    fi
    return 1
}

# --- 密码 / UUID / Hex 生成（pipefail 安全）---
gen_random_secret() {
    local length="${1:-16}"
    local result=""
    # 用 dd 定量读取避免 head 提前关闭管道触发 SIGPIPE
    result="$(dd if=/dev/urandom bs=64 count=4 2>/dev/null | base64 | tr -dc 'A-Za-z0-9' | cut -c "1-${length}")"
    if [[ ${#result} -lt "$length" ]]; then
        log_err "随机密钥生成失败"
        return 1
    fi
    printf '%s\n' "$result"
}

gen_random_hex() {
    local bytes="${1:-4}"
    if command_exists openssl; then
        openssl rand -hex "$bytes"
    else
        od -An -N "$bytes" -tx1 /dev/urandom | tr -d ' \n'
        printf '\n'
    fi
}

gen_uuid() {
    local uuid=""
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        uuid="$(cat /proc/sys/kernel/random/uuid)"
    elif command_exists uuidgen; then
        uuid="$(uuidgen | tr '[:upper:]' '[:lower:]')"
    elif command_exists python3; then
        uuid="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    else
        log_err "无法生成 UUID（缺少 /proc/sys/kernel/random/uuid、uuidgen 或 python3）"
        return 1
    fi
    if [[ ! "$uuid" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
        log_err "生成的 UUID 格式无效: $uuid"
        return 1
    fi
    printf '%s\n' "$uuid"
}

# --- 端口占用检测（TCP + UDP，使用 ss 替代废弃的 netstat）---
# 若端口被占用返回 0 并输出占用行，未占用返回 1
check_port_occupied() {
    local port="$1"
    local snapshot=""
    if command_exists ss; then
        snapshot="$(ss -tulnpH 2>/dev/null || true)"
    elif command_exists netstat; then
        snapshot="$(netstat -tulnp 2>/dev/null || true)"
    else
        return 1
    fi
    local matched
    matched="$(printf '%s\n' "$snapshot" | awk -v p=":${port}" '$5 ~ (p "$") || $4 ~ (p "$") { print }')"
    if [[ -n "$matched" ]]; then
        printf '%s\n' "$matched"
        return 0
    fi
    return 1
}

# --- systemd 服务部署与健康探活 ---
systemd_reload_and_start() {
    local service="$1"
    local wait_secs="${2:-5}"
    systemctl daemon-reload
    systemctl enable "$service" >/dev/null 2>&1 || true
    systemctl restart "$service"

    local i
    for ((i = 1; i <= wait_secs; i++)); do
        if systemctl is-active --quiet "$service"; then
            # 额外短暂等待确保初始化阶段不会立即退出
            sleep 1
            if systemctl is-active --quiet "$service"; then
                return 0
            fi
        fi
        sleep 1
    done
    return 1
}

# --- 跨进程共享文件锁（与 web/internal/store/lock.go 共享 <target>.lock 旁路锁协议）---
# 用法: with_file_lock <target_path> <cmd> [args...]
with_file_lock() {
    local target_path="$1"
    shift
    if [[ -z "$target_path" || $# -eq 0 ]]; then
        log_err "with_file_lock 参数无效"
        return 1
    fi
    if ! command_exists flock; then
        log_err "缺少 flock 工具，无法获取跨进程文件锁: ${target_path}.lock"
        return 1
    fi
    local lock_file="${target_path}.lock"
    local lock_dir
    lock_dir="$(dirname "$lock_file")"
    mkdir -p "$lock_dir"
    local lock_fd
    exec {lock_fd}>"$lock_file"
    chmod 600 "$lock_file" 2>/dev/null || true
    if ! flock -w 30 "$lock_fd"; then
        exec {lock_fd}>&-
        log_err "等待文件锁超时 (30s): ${lock_file}"
        return 1
    fi
    local rc=0
    "$@" || rc=$?
    flock -u "$lock_fd" || true
    exec {lock_fd}>&-
    return "$rc"
}
