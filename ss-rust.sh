#!/usr/bin/env bash
# ============================================================
#  Shadowsocks Rust 一键安装脚本（安全加固版）
#  特性：
#    - 强制 HTTPS TLS 1.2+ 与官方 .sha256 完整性校验（移除 --no-check-certificate）
#    - 使用静态 -unknown-linux-musl 二进制，兼容低版本 glibc 及 armv7l
#    - 通过 /releases/latest 重定向获取版本（不消耗 GitHub API 配额）
#    - 严禁 dnf/yum update -y 升级全系统；配置文件 chmod 600；输出 SIP002 URI
# ============================================================
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-wsuming97/nftnode}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_load_common() {
    if [[ -f "${SCRIPT_DIR}/lib/common.sh" ]]; then
        # shellcheck source=lib/common.sh
        source "${SCRIPT_DIR}/lib/common.sh"
        return 0
    fi
    local tmp_lib
    tmp_lib="$(mktemp /tmp/nft-common.XXXXXX.sh)"
    chmod 600 "$tmp_lib"
    if curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 \
        "https://raw.githubusercontent.com/${GITHUB_REPO}/main/lib/common.sh" -o "$tmp_lib" \
        && bash -n "$tmp_lib"; then
        # shellcheck source=/dev/null
        source "$tmp_lib"
        rm -f -- "$tmp_lib"
        return 0
    fi
    rm -f -- "$tmp_lib"
    echo "[ERROR] 无法加载 lib/common.sh，请检查网络连接。" >&2
    exit 1
}
_load_common

trap cleanup_temp_dirs EXIT

SS_METHOD="aes-128-gcm"
SS_PORT=""
SS_PASSWORD=""
SERVER_IP=""

ensure_dependencies() {
    local -a missing=()
    local cmd
    for cmd in curl tar xz jq ss; do
        if ! command_exists "$cmd"; then
            case "$cmd" in
                xz)
                    if [[ "$(detect_pkg_manager || true)" == "apt" ]]; then
                        missing+=("xz-utils")
                    else
                        missing+=("xz")
                    fi
                    ;;
                ss) missing+=("iproute2") ;;
                *)  missing+=("$cmd") ;;
            esac
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_info "安装缺失依赖包: ${missing[*]}"
        pkg_install "${missing[@]}"
    fi
}

pick_free_random_port() {
    local i candidate
    for ((i = 0; i < 20; i++)); do
        candidate="$(shuf -i 10000-65000 -n 1)"
        if ! check_port_occupied "$candidate" >/dev/null; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    shuf -i 10000-65000 -n 1
}

generate_credentials() {
    SS_PASSWORD="$(gen_uuid)"

    printf '%b请输入端口号 [1-65535]（回车或等待 15 秒自动选择空闲随机端口）:%b ' "$YELLOW" "$PLAIN"
    local port_input=""
    read -r -t 15 port_input || true
    echo ""

    if [[ -z "$port_input" ]]; then
        SS_PORT="$(pick_free_random_port)"
    elif validate_port "$port_input"; then
        local occupied
        if occupied="$(check_port_occupied "$port_input")"; then
            if ! printf '%s\n' "$occupied" | grep -q '"ssserver"'; then
                log_warn "端口 ${port_input} 已被其他进程占用，自动切换空闲随机端口"
                SS_PORT="$(pick_free_random_port)"
            else
                SS_PORT="$port_input"
            fi
        else
            SS_PORT="$port_input"
        fi
    else
        log_warn "输入的端口无效，自动选择空闲随机端口"
        SS_PORT="$(pick_free_random_port)"
    fi
    log_ok "已选定端口: ${SS_PORT}"
}

resolve_ss_target() {
    local arch
    arch="$(detect_arch)"
    case "$arch" in
        amd64) printf '%s\n' "x86_64-unknown-linux-musl" ;;
        arm64) printf '%s\n' "aarch64-unknown-linux-musl" ;;
        armv7) printf '%s\n' "armv7-unknown-linux-musleabihf" ;;
        386)   printf '%s\n' "i686-unknown-linux-musl" ;;
        *)
            log_err "Shadowsocks Rust 不支持当前架构: ${arch}"
            return 1
            ;;
    esac
}

install_shadowsocks() {
    local target
    target="$(resolve_ss_target)"
    log_info "检测到目标架构三元组: ${target}"

    local version="${SS_RUST_VERSION:-}"
    if [[ -z "$version" ]]; then
        version="$(github_latest_tag "shadowsocks/shadowsocks-rust")" || {
            log_err "无法获取 Shadowsocks Rust 最新版本，请检查网络或手动设置 SS_RUST_VERSION"
            exit 1
        }
    fi
    log_ok "Shadowsocks Rust 目标版本: ${version}"

    local tmpdir
    tmpdir="$(make_temp_dir "ss-rust")"
    local archive="shadowsocks-${version}.${target}.tar.xz"
    local base_url="https://github.com/shadowsocks/shadowsocks-rust/releases/download/${version}"
    local archive_path="${tmpdir}/${archive}"
    local sha_path="${tmpdir}/${archive}.sha256"

    log_info "下载 ${archive} ..."
    fetch_url "${base_url}/${archive}" "$archive_path" 300

    # 强制校验官方 .sha256（支持外部传入 SS_RUST_SHA256 覆盖）
    if [[ -n "${SS_RUST_SHA256:-}" ]]; then
        verify_sha256 "$archive_path" "$SS_RUST_SHA256"
    else
        log_info "下载官方校验文件 ${archive}.sha256 ..."
        if fetch_url "${base_url}/${archive}.sha256" "$sha_path" 30; then
            verify_sha256 "$archive_path" "$sha_path"
        else
            log_err "无法获取官方 .sha256 校验文件，已中止安装以确保完整性。"
            exit 1
        fi
    fi

    log_info "解压并安装 ssserver ..."
    tar -xJf "$archive_path" -C "$tmpdir" --no-same-owner ssserver
    if [[ ! -f "${tmpdir}/ssserver" ]]; then
        log_err "压缩包中未找到 ssserver 二进制！"
        exit 1
    fi

    install -m 755 "${tmpdir}/ssserver" /usr/local/bin/ssserver
    if ! /usr/local/bin/ssserver --version >/dev/null 2>&1; then
        log_err "ssserver 二进制自检失败！"
        exit 1
    fi
    log_ok "Shadowsocks Rust 安装完成: $(/usr/local/bin/ssserver --version | head -n 1)"
}

_write_ss_config_locked() {
    local tmp_cfg="$1"
    chown root:root "$tmp_cfg"
    chmod 600 "$tmp_cfg"
    mv -f "$tmp_cfg" /etc/shadowsocks/config.json
}

configure_shadowsocks() {
    log_info "写入 Shadowsocks 配置与 systemd 服务..."
    mkdir -p /etc/shadowsocks
    chmod 750 /etc/shadowsocks

    local tmp_cfg
    tmp_cfg="$(mktemp /etc/shadowsocks/.config.json.XXXXXX)"
    jq -n \
        --arg server "::" \
        --argjson port "$SS_PORT" \
        --arg password "$SS_PASSWORD" \
        --argjson timeout 600 \
        --arg mode "tcp_and_udp" \
        --arg method "$SS_METHOD" \
        '{
            server: $server,
            server_port: $port,
            password: $password,
            timeout: $timeout,
            mode: $mode,
            method: $method
        }' > "$tmp_cfg"
    with_file_lock /etc/shadowsocks/config.json _write_ss_config_locked "$tmp_cfg"

    cat > /etc/systemd/system/shadowsocks.service <<'EOF'
[Unit]
Description=Shadowsocks Rust Server
After=network.target network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ssserver -c /etc/shadowsocks/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

    if ! systemd_reload_and_start shadowsocks.service 5; then
        log_err "shadowsocks.service 启动失败，请检查: journalctl -u shadowsocks -n 30 --no-pager"
        exit 1
    fi
    log_ok "Shadowsocks 服务已启动并运行中！"
}

display_client_info() {
    SERVER_IP="$(get_public_ip || true)"

    echo ""
    echo "==========================================="
    printf '       %bShadowsocks Rust 安装完成%b\n' "$GREEN" "$PLAIN"
    echo "==========================================="
    printf '%b服务器地址:%b %s\n' "$YELLOW" "$PLAIN" "${SERVER_IP:-<获取失败，请手工替换>}"
    printf '%b端口:%b       %s\n' "$YELLOW" "$PLAIN" "$SS_PORT"
    printf '%b密码:%b       %s\n' "$YELLOW" "$PLAIN" "$SS_PASSWORD"
    printf '%b加密方式:%b   %s\n' "$YELLOW" "$PLAIN" "$SS_METHOD"
    printf '%b传输协议:%b   tcp+udp\n' "$YELLOW" "$PLAIN"
    printf '%b配置文件:%b   /etc/shadowsocks/config.json (chmod 600)\n' "$YELLOW" "$PLAIN"
    echo "-------------------------------------------"

    if [[ -n "$SERVER_IP" ]]; then
        local ss_host userinfo_b64 ss_uri
        ss_host="$(format_host_for_uri "$SERVER_IP")"
        # 标准 SIP002 URI 格式（与 Web 面板 web/main.go 严格对齐）
        userinfo_b64="$(printf '%s:%s' "$SS_METHOD" "$SS_PASSWORD" | base64 | tr -d '\n')"
        ss_uri="ss://${userinfo_b64}@${ss_host}:${SS_PORT}#SS-${SS_PORT}"
        printf '%bSIP002 连接链接:%b\n\n%s\n\n' "$YELLOW" "$PLAIN" "$ss_uri"
    else
        log_warn "未能自动获取公网 IP，跳过生成连接链接；请手动填入服务器 IP。"
    fi
    echo "==========================================="
}

main() {
    require_root
    ensure_dependencies
    generate_credentials
    install_shadowsocks
    configure_shadowsocks
    display_client_info
}

main "$@"
