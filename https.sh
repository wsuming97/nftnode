#!/usr/bin/env bash
# ============================================================
#  Caddy HTTPS 正向代理安装脚本（安全加固版）
#  特性：
#    - 非特权系统用户 caddy + 独立 WorkingDirectory + ProtectHome=true
#    - 彻底消除裸 file_server 暴露根文件系统风险（绑定空伪装目录）
#    - 自动检测 amd64 / arm64 架构，支持 SHA256 校验
#    - ss 检测 80/443 占用，jq 生成合法 JSON，凭据文件 chmod 600/640
# ============================================================
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-wsuming97/nftnode}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 加载公共函数库（本地优先，单独运行时自动安全拉取）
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

ensure_dependencies() {
    local -a missing=()
    local cmd
    for cmd in curl jq ss; do
        if ! command_exists "$cmd"; then
            case "$cmd" in
                ss) missing+=("iproute2") ;;
                *)  missing+=("$cmd") ;;
            esac
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_info "安装缺失依赖: ${missing[*]}"
        pkg_install "${missing[@]}"
    fi
}

ensure_caddy_user() {
    if ! id -u caddy >/dev/null 2>&1; then
        local nologin="/usr/sbin/nologin"
        [[ -x "$nologin" ]] || nologin="/sbin/nologin"
        [[ -x "$nologin" ]] || nologin="/bin/false"
        useradd --system --home-dir /var/lib/caddy --create-home --shell "$nologin" caddy
        log_ok "已创建非特权系统用户: caddy"
    fi
    mkdir -p /var/lib/caddy /var/log/caddy /etc/caddy /var/www/caddy-decoy
    chown -R caddy:caddy /var/lib/caddy /var/log/caddy
    chmod 750 /var/lib/caddy /var/log/caddy
    chmod 755 /etc/caddy /var/www/caddy-decoy

    # 独立伪装静态页（与系统根目录彻底隔离）
    if [[ ! -f /var/www/caddy-decoy/index.html ]]; then
        cat > /var/www/caddy-decoy/index.html <<'HTML'
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Welcome</title></head>
<body><h1>Service Online</h1></body>
</html>
HTML
        chmod 644 /var/www/caddy-decoy/index.html
    fi
}

install_caddy_binary() {
    local arch
    arch="$(detect_arch)"
    case "$arch" in
        amd64|arm64) ;;
        *)
            log_err "Caddy 正向代理当前仅支持 amd64 / arm64 架构（当前: ${arch}）"
            exit 1
            ;;
    esac

    local tmpdir
    tmpdir="$(make_temp_dir "caddy-install")"
    local bin_tmp="${tmpdir}/caddy"

    # 允许通过环境变量指定钉死版本的镜像 URL 与 SHA256；默认从 Caddy 官方构建服务下载含 forwardproxy 插件的二进制
    local download_url="${CADDY_BIN_URL:-https://caddyserver.com/api/download?os=linux&arch=${arch}&p=github.com%2Fcaddyserver%2Fforwardproxy%40caddy2%3Dgithub.com%2Fklzgrad%2Fforwardproxy%40naive}"
    log_info "正在下载官方 Caddy (${arch}, 含 forwardproxy 模块)..."
    fetch_url "$download_url" "$bin_tmp" 300

    # 若提供了预期 SHA256，执行强制校验；否则校验 ELF 二进制头、版本与模块
    if [[ -n "${CADDY_BIN_SHA256:-}" ]]; then
        verify_sha256 "$bin_tmp" "$CADDY_BIN_SHA256"
    else
        log_info "来源为 caddyserver.com 官方动态编译接口（无预发布静态 SHA256），正在执行二进制格式与模块自检..."
    fi

    # 校验 ELF 魔数（拒绝 HTML 错误页）
    if [[ "$(od -An -N4 -tx1 "$bin_tmp" | tr -d ' \n')" != "7f454c46" ]]; then
        log_err "下载的 Caddy 文件不是合法 ELF 可执行文件！"
        exit 1
    fi

    chmod 755 "$bin_tmp"
    if ! "$bin_tmp" version >/dev/null 2>&1; then
        log_err "Caddy 二进制无法在当前系统运行（可能架构不兼容）"
        exit 1
    fi
    if ! "$bin_tmp" list-modules 2>/dev/null | grep -q "http.handlers.forward_proxy"; then
        log_err "下载的 Caddy 缺少 http.handlers.forward_proxy 模块"
        exit 1
    fi

    install -m 755 "$bin_tmp" /usr/local/bin/caddy
    # 向后兼容旧路径 /usr/local/caddy
    ln -sfn /usr/local/bin/caddy /usr/local/caddy
    log_ok "Caddy 安装成功: $(/usr/local/bin/caddy version)"
}

main() {
    require_root
    ensure_dependencies

    local domain=""
    local attempt=0
    while true; do
        printf '%b请输入已解析到本机的合法域名（例如 proxy.example.com）:%b ' "$YELLOW" "$PLAIN"
        read -r domain
        if validate_domain "$domain"; then
            break
        fi
        attempt=$((attempt + 1))
        log_err "域名格式无效: '${domain}'"
        if (( attempt >= 3 )); then
            log_err "连续输入无效，已退出安装。"
            exit 1
        fi
    done

    # 检查 80 与 443 端口占用（忽略当前已运行的 caddy 自身）
    local port occupied
    for port in 80 443; do
        if occupied="$(check_port_occupied "$port")"; then
            if ! printf '%s\n' "$occupied" | grep -q '"caddy"'; then
                log_err "端口 ${port} 已被其他进程占用，请先释放后再运行："
                printf '%s\n' "$occupied" >&2
                exit 1
            fi
        fi
    done

    local proxy_user proxy_pass
    proxy_user="p$(gen_random_hex 4)"
    proxy_pass="$(gen_random_secret 16)"

    install_caddy_binary
    ensure_caddy_user

    # 写入安全 Caddyfile：强制显式伪装根目录，彻底杜绝暴露宿主机 /
    local tmp_cf
    tmp_cf="$(mktemp /etc/caddy/.https.caddyfile.XXXXXX)"
    cat > "$tmp_cf" <<EOF
{
	admin off
	order forward_proxy before file_server
}

:443, ${domain} {
	forward_proxy {
		basic_auth ${proxy_user} ${proxy_pass}
		hide_ip
		hide_via
		probe_resistance
	}
	handle {
		root * /var/www/caddy-decoy
		file_server
	}
}
EOF

    if ! /usr/local/bin/caddy validate --config "$tmp_cf" --adapter caddyfile >/dev/null 2>&1; then
        log_err "生成的 Caddyfile 语法校验失败："
        /usr/local/bin/caddy validate --config "$tmp_cf" --adapter caddyfile || true
        rm -f -- "$tmp_cf"
        exit 1
    fi

    chown root:caddy "$tmp_cf"
    chmod 640 "$tmp_cf"
    mv -f "$tmp_cf" /etc/caddy/https.caddyfile

    # 写入最小权限 systemd 服务文件
    cat > /etc/systemd/system/caddy.service <<'EOF'
[Unit]
Description=Caddy HTTPS Forward Proxy
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=caddy
Group=caddy
WorkingDirectory=/var/lib/caddy
Environment=XDG_DATA_HOME=/var/lib/caddy
Environment=XDG_CONFIG_HOME=/var/lib/caddy
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/https.caddyfile --adapter caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/https.caddyfile --adapter caddyfile --force
TimeoutStopSec=5s
LimitNOFILE=1048576
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=/var/lib/caddy /var/log/caddy
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
Restart=on-failure
RestartSec=3s

[Install]
WantedBy=multi-user.target
EOF

    if ! systemd_reload_and_start caddy.service 5; then
        log_err "caddy.service 启动失败，请检查日志: journalctl -u caddy -n 30 --no-pager"
        exit 1
    fi

    # 使用 jq 生成合法 JSON 凭据文件，严格 600 权限
    local client_line="http=${domain}:443, username=${proxy_user}, password=${proxy_pass}, over-tls=true, tls-verification=true, tls-host=${domain}, udp-relay=false, tls13=true, tag=https"
    local tmp_json
    tmp_json="$(mktemp /etc/caddy/.https.json.XXXXXX)"
    jq -n \
        --arg mode "https-forward-proxy" \
        --arg domain "$domain" \
        --argjson port 443 \
        --arg username "$proxy_user" \
        --arg password "$proxy_pass" \
        --arg link "$client_line" \
        '{
            mode: $mode,
            domain: $domain,
            port: $port,
            username: $username,
            password: $password,
            client_line: $link
        }' > "$tmp_json"
    chown root:root "$tmp_json"
    chmod 600 "$tmp_json"
    mv -f "$tmp_json" /etc/caddy/https.json

    echo ""
    log_ok "Caddy HTTPS 正向代理安装并启动成功！"
    echo "========================================="
    printf '  地址:   %s\n' "$domain"
    printf '  端口:   443\n'
    printf '  用户名: %s\n' "$proxy_user"
    printf '  密码:   %s\n' "$proxy_pass"
    echo "-----------------------------------------"
    printf '  客户端配置:\n  %s\n' "$client_line"
    echo "========================================="
    echo "  凭据文件: /etc/caddy/https.json (chmod 600)"
}

main "$@"
