#!/usr/bin/env bash
# ============================================================
#  Xray Reality 一键安装脚本（安全加固版）
#  特性：
#    - set -euo pipefail，零 eval，校验失败仅 return 1 不误杀生产 Xray
#    - 仅停止本次新建失败服务，绝不中断已有运行中的 xray.service
#    - 随机 8 位 hex shortId；纯 IPv6 正确包裹 [...]；reclient.json 与面板对齐
#    - 凭据文件最小权限（config.json 600 属 xray 运行用户，reclient.json/日志 600）
#    - 备份存入 /var/backups/nft-forward (0700)，不残留 /tmp 私钥文件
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

# --- 全局状态（支持环境变量覆写用于隔离测试） ---
LOG_FILE="${LOG_FILE:-/var/log/reality_install.log}"
BACKUP_ROOT="${BACKUP_ROOT:-/var/backups/nft-forward}"
XRAY_BIN="${XRAY_BIN:-/usr/local/bin/xray}"
XRAY_CONF="${XRAY_CONF:-/usr/local/etc/xray/config.json}"
XRAY_CLIENT_CONF="${XRAY_CLIENT_CONF:-/usr/local/etc/xray/reclient.json}"

SERVER_IP=""
PORT_NUMBER="443"
REALITY_DEFAULT_SNI="www.amazon.com"
REALITY_SNI_CANDIDATES=(
    "www.amazon.com"
    "aws.amazon.com"
    "www.ebay.com"
    "www.paypal.com"
    "www.samsung.com"
    "www.nvidia.com"
    "www.amd.com"
    "www.intel.com"
    "www.bing.com"
)
SERVER_SNI="$REALITY_DEFAULT_SNI"
UUID=""
SHORT_ID=""
RE_PRIVATE_KEY=""
RE_PUBLIC_KEY=""
XRAY_WAS_ACTIVE="false"
XRAY_INSTALLED_BY_US="false"

init_logging() {
    mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null || true
    if touch "$LOG_FILE" 2>/dev/null; then
        chmod 600 "$LOG_FILE" 2>/dev/null || true
    else
        LOG_FILE=""
    fi
}

cleanup_on_exit() {
    cleanup_temp_dirs
}

on_interrupt() {
    log_warn "收到中断信号，正在清理临时文件（不会停止已有 Xray 服务）..."
    cleanup_temp_dirs
    exit 130
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    trap cleanup_on_exit EXIT
    trap on_interrupt INT TERM
fi

ensure_dependencies() {
    local -a missing=()
    local cmd
    for cmd in curl jq unzip ss; do
        if ! command_exists "$cmd"; then
            case "$cmd" in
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

# --- SNI 候选选择与可选 HTTPS/TLS 1.3/HTTP/2 兼容性检测 ---
# 注意：普通 HTTPS 探测仅作为基础兼容性参考，绝不等同于 REALITY 在实际网络环境必然可用。
# 严格要求：必须由同一次有效 HTTPS 连接同时满足 TLS 1.3、HTTP/2 与证书校验通过，严禁合并不同连接的成功结果。
check_sni_compatibility() {
    local domain="$1"
    local probe_timeout="${SNI_PROBE_TIMEOUT:-5}"
    local conn_timeout="$probe_timeout"
    if ! [[ "$probe_timeout" =~ ^[1-9][0-9]*$ ]]; then
        probe_timeout=5
        conn_timeout=5
    fi
    if (( conn_timeout > 3 )); then
        conn_timeout=3
    fi

    if ! validate_domain "$domain"; then
        log_err "域名格式无效（拒绝纯 IP 或非法域名），跳过检测: ${domain}"
        return 1
    fi

    echo ""
    printf '%b--- 兼容性检测: %s (超时 %ss) ---%b\n' "$CYAN" "$domain" "$probe_timeout" "$PLAIN"

    # 1. DNS 检测（带超时控制，不扫描其他 IP/端口）
    local dns_ok="false"
    local dns_ip=""
    if command_exists getent; then
        dns_ip="$(timeout "$probe_timeout" getent ahosts "$domain" 2>/dev/null | awk 'NR==1 {print $1; exit}' || true)"
        [[ -n "$dns_ip" ]] && dns_ok="true"
    fi

    # 2. 单次主连接同时检测 HTTPS / TLS 1.3 / HTTP/2 / 证书有效性 / 跳转 / 握手耗时
    local curl_out="" curl_rc=0
    local http_code="000" http_ver="-" ssl_verify="unknown" appconnect="0" redirect_url="" remote_ip=""
    local tls13_ok="false" h2_ok="false" cert_ok="false" https_ok="false"
    local handshake_ms="-"
    local diag_note=""

    if ! command_exists curl; then
        log_warn "未安装 curl，无法执行 HTTPS/TLS 兼容性检测"
        printf '  DNS 解析:  %s\n' "$([[ "$dns_ok" == "true" ]] && echo "通过 (${dns_ip})" || echo "未检测")"
        printf '  %b[提示]%b 以上仅为常规 HTTPS/TLS 1.3/H2 兼容性参考，不等同于 REALITY 实际可用。\n' "$YELLOW" "$PLAIN"
        return 1
    fi

    # 唯一判定连接：严格要求 HTTPS + TLS 1.3 + HTTP/2 + 有效证书（绝不加 -k，绝不加 -L 以保留跳转信息）
    curl_out="$(curl -sS -o /dev/null --proto '=https' --tlsv1.3 --http2 \
        --connect-timeout "$conn_timeout" --max-time "$probe_timeout" \
        -w '%{http_code}|%{http_version}|%{ssl_verify_result}|%{time_appconnect}|%{redirect_url}|%{remote_ip}\n' \
        "https://${domain}/" 2>/dev/null)" || curl_rc=$?

    IFS='|' read -r http_code http_ver ssl_verify appconnect redirect_url remote_ip <<<"$curl_out"
    [[ -n "$remote_ip" && "$dns_ok" == "false" ]] && { dns_ok="true"; dns_ip="$remote_ip"; }

    local passed="false"
    if [[ "$curl_rc" -eq 0 && "$http_code" =~ ^[1-5][0-9]{2}$ ]]; then
        https_ok="true"
        tls13_ok="true"
        if [[ "$http_ver" == "2" || "$http_ver" == "2.0" ]]; then
            h2_ok="true"
        fi
        if [[ "$ssl_verify" == "0" ]]; then
            cert_ok="true"
        fi
        if [[ "$dns_ok" == "true" && "$h2_ok" == "true" && "$cert_ok" == "true" ]]; then
            passed="true"
        fi
    else
        # 可选辅助诊断（仅用于展示失败原因提示，绝不回写主连接判定变量）
        local fb_out="" fb_rc=0 fb_code="000" fb_ver="-" fb_verify="unknown" fb_app="0" fb_redir="" fb_ip=""
        fb_out="$(curl -sS -o /dev/null --proto '=https' --http2 \
            --connect-timeout "$conn_timeout" --max-time "$probe_timeout" \
            -w '%{http_code}|%{http_version}|%{ssl_verify_result}|%{time_appconnect}|%{redirect_url}|%{remote_ip}\n' \
            "https://${domain}/" 2>/dev/null)" || fb_rc=$?
        if [[ -n "$fb_out" ]]; then
            # shellcheck disable=SC2034
            IFS='|' read -r fb_code fb_ver fb_verify _fb_app fb_redir fb_ip <<<"$fb_out"
            [[ -n "$fb_ip" && "$dns_ok" == "false" ]] && { dns_ok="true"; dns_ip="$fb_ip"; }
            diag_note="辅助探测(不参与通过判定): rc=${fb_rc}, HTTP=${fb_code}, ver=${fb_ver}, verify=${fb_verify}"
            [[ -n "$fb_redir" ]] && diag_note="${diag_note}, redirect=${fb_redir}"
        fi
        if [[ "$dns_ok" == "true" ]] && command_exists openssl; then
            local tls_probe="" diag_tls="" diag_alpn=""
            tls_probe="$(printf '' | timeout "$probe_timeout" openssl s_client -servername "$domain" -connect "${domain}:443" -tls1_3 -alpn h2 2>/dev/null || true)"
            if printf '%s' "$tls_probe" | grep -qE 'TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3'; then
                diag_tls="TLSv1.3"
            fi
            if printf '%s' "$tls_probe" | grep -qE 'ALPN protocol:[[:space:]]*h2'; then
                diag_alpn="h2"
            fi
            if [[ -n "$diag_tls" || -n "$diag_alpn" ]]; then
                diag_note="${diag_note:+${diag_note}; }openssl诊断=${diag_tls:-unknown}/${diag_alpn:-unknown}"
            fi
        fi
    fi

    if [[ -n "$appconnect" && "$appconnect" != "0" && "$appconnect" != "0.000000" ]]; then
        handshake_ms="$(awk -v t="$appconnect" 'BEGIN { printf "%.0f ms", t * 1000 }' 2>/dev/null || printf '%ss' "$appconnect")"
    fi

    if [[ "$curl_rc" -eq 6 && "$dns_ok" == "false" ]]; then
        printf '  DNS 解析:   %b失败%b\n' "$RED" "$PLAIN"
    else
        printf '  DNS 解析:   %b%s%b%s\n' \
            "$([[ "$dns_ok" == "true" ]] && printf '%s' "$GREEN" || printf '%s' "$RED")" \
            "$([[ "$dns_ok" == "true" ]] && echo "正常" || echo "失败")" \
            "$PLAIN" \
            "$([[ -n "$dns_ip" ]] && printf ' (%s)' "$dns_ip" || true)"
    fi
    printf '  HTTPS 连通: %b%s%b (HTTP %s)\n' \
        "$([[ "$https_ok" == "true" ]] && printf '%s' "$GREEN" || printf '%s' "$RED")" \
        "$([[ "$https_ok" == "true" ]] && echo "通过" || echo "失败/超时")" \
        "$PLAIN" "$http_code"
    printf '  TLS 1.3:    %b%s%b\n' \
        "$([[ "$tls13_ok" == "true" ]] && printf '%s' "$GREEN" || printf '%s' "$RED")" \
        "$([[ "$tls13_ok" == "true" ]] && echo "支持" || echo "未通过（主连接未建立 TLS 1.3）")" \
        "$PLAIN"
    printf '  HTTP/2:     %b%s%b\n' \
        "$([[ "$h2_ok" == "true" ]] && printf '%s' "$GREEN" || printf '%s' "$RED")" \
        "$([[ "$h2_ok" == "true" ]] && echo "支持" || echo "未通过 (HTTP ${http_ver})")" \
        "$PLAIN"
    printf '  证书有效性: %b%s%b\n' \
        "$([[ "$cert_ok" == "true" ]] && printf '%s' "$GREEN" || printf '%s' "$RED")" \
        "$([[ "$cert_ok" == "true" ]] && echo "有效 (verify=0)" || echo "无效或未完成校验 (verify=${ssl_verify})")" \
        "$PLAIN"
    if [[ -n "$redirect_url" ]]; then
        printf '  跳转情况:   %b存在跳转%b -> %s\n' "$YELLOW" "$PLAIN" "$redirect_url"
    else
        printf '  跳转情况:   无跳转\n'
    fi
    printf '  握手耗时:   %s\n' "$handshake_ms"
    if [[ -n "$diag_note" ]]; then
        printf '  诊断参考:   %s\n' "$diag_note"
    fi

    if [[ "$passed" == "true" ]]; then
        printf '  综合结论:   %bHTTPS 基础兼容性检测通过（同连接同时满足 TLS 1.3 / HTTP/2 / 有效证书）%b\n' "$GREEN" "$PLAIN"
    else
        printf '  综合结论:   %b检测未通过（curl_rc=%s；不合并不同探测连接结果）%b\n' "$RED" "$curl_rc" "$PLAIN"
    fi
    printf '  %b[提示]%b 以上仅为常规 HTTPS/TLS 1.3/H2 兼容性参考，不等同于 REALITY 实际可用，请以客户端实测为准。\n' "$YELLOW" "$PLAIN"

    [[ "$passed" == "true" ]]
}

_print_sni_candidates() {
    echo ""
    echo "================================================"
    echo "  选择 Xray REALITY 伪装域名 (SNI)"
    echo "================================================"
    local i
    for ((i = 0; i < ${#REALITY_SNI_CANDIDATES[@]}; i++)); do
        local d="${REALITY_SNI_CANDIDATES[$i]}"
        if [[ "$d" == "$REALITY_DEFAULT_SNI" ]]; then
            printf '  %d. %s (默认)\n' "$((i + 1))" "$d"
        else
            printf '  %d. %s\n' "$((i + 1))" "$d"
        fi
    done
    echo "------------------------------------------------"
    echo "  - 直接回车或等待超时: 使用默认 ${REALITY_DEFAULT_SNI}"
    echo "  - 输入编号 1-${#REALITY_SNI_CANDIDATES[@]}: 选择对应候选域名"
    echo "  - 输入自定义域名: 如 example.com"
    echo "  - 输入 t: 可选兼容性检测（DNS/TLS1.3/H2/证书）"
    echo "================================================"
}

select_reality_sni() {
    local input_timeout="${SNI_INPUT_TIMEOUT:-30}"
    if ! [[ "$input_timeout" =~ ^[1-9][0-9]*$ ]]; then
        input_timeout=30
    fi

    _print_sni_candidates

    while true; do
        local sni_input=""
        local read_rc=0
        printf '%b请选择编号/输入域名/输入 t 检测（回车或等待 %ss 默认 %s）:%b ' \
            "$YELLOW" "$input_timeout" "$REALITY_DEFAULT_SNI" "$PLAIN"
        read -r -t "$input_timeout" sni_input || read_rc=$?
        echo ""

        # 等待超时 (rc > 128) 或 EOF 空输入 -> 使用默认域名
        if [[ "$read_rc" -gt 128 ]]; then
            SERVER_SNI="$REALITY_DEFAULT_SNI"
            log_info "输入超时，使用默认 SNI: ${SERVER_SNI}"
            break
        fi
        if [[ "$read_rc" -ne 0 && -z "$sni_input" ]]; then
            SERVER_SNI="$REALITY_DEFAULT_SNI"
            log_info "未读取到输入，使用默认 SNI: ${SERVER_SNI}"
            break
        fi

        # 去除首尾空白
        sni_input="${sni_input#"${sni_input%%[![:space:]]*}"}"
        sni_input="${sni_input%"${sni_input##*[![:space:]]}"}"

        if [[ -z "$sni_input" ]]; then
            SERVER_SNI="$REALITY_DEFAULT_SNI"
            break
        fi

        # 可选候选域名检测入口
        if [[ "$sni_input" == "t" || "$sni_input" == "T" ]]; then
            local probe_choice=""
            printf '%b输入要检测的编号 [1-%d]、自定义域名，或回车检测全部候选:%b ' \
                "$YELLOW" "${#REALITY_SNI_CANDIDATES[@]}" "$PLAIN"
            read -r -t "$input_timeout" probe_choice || true
            echo ""
            probe_choice="${probe_choice#"${probe_choice%%[![:space:]]*}"}"
            probe_choice="${probe_choice%"${probe_choice##*[![:space:]]}"}"
            if [[ -z "$probe_choice" ]]; then
                local cand
                for cand in "${REALITY_SNI_CANDIDATES[@]}"; do
                    check_sni_compatibility "$cand" || true
                done
            elif [[ "$probe_choice" =~ ^[0-9]+$ ]] && (( probe_choice >= 1 && probe_choice <= ${#REALITY_SNI_CANDIDATES[@]} )); then
                check_sni_compatibility "${REALITY_SNI_CANDIDATES[$((probe_choice - 1))]}" || true
            elif validate_domain "$probe_choice"; then
                check_sni_compatibility "$probe_choice" || true
            else
                log_warn "检测目标 '${probe_choice}' 无效（请输入 1-${#REALITY_SNI_CANDIDATES[@]} 或合法域名）"
            fi
            continue
        fi

        local chosen=""
        if [[ "$sni_input" =~ ^[0-9]+$ ]]; then
            if (( sni_input >= 1 && sni_input <= ${#REALITY_SNI_CANDIDATES[@]} )); then
                chosen="${REALITY_SNI_CANDIDATES[$((sni_input - 1))]}"
            else
                log_warn "编号 '${sni_input}' 超出范围 (1-${#REALITY_SNI_CANDIDATES[@]})，请重新选择"
                continue
            fi
        elif validate_domain "$sni_input"; then
            chosen="$sni_input"
        else
            log_warn "域名格式 '${sni_input}' 无效，请重新输入合法域名或候选编号"
            continue
        fi

        # 选中后可选单域名兼容性检测（默认跳过，超时 10s 自动跳过）
        local run_check=""
        printf '%b是否对 %s 执行可选兼容性检测? [y/N]（10秒内不输入跳过）:%b ' "$YELLOW" "$chosen" "$PLAIN"
        read -r -t 10 run_check || true
        echo ""
        if [[ "$run_check" == "y" || "$run_check" == "Y" ]]; then
            if ! check_sni_compatibility "$chosen"; then
                local reselect=""
                printf '%b检测未通过，是否重新选择 SNI? [Y/n]:%b ' "$YELLOW" "$PLAIN"
                read -r -t 15 reselect || true
                echo ""
                if [[ "$reselect" != "n" && "$reselect" != "N" ]]; then
                    continue
                fi
                log_warn "已保留未通过检测的 SNI: ${chosen}（请安装后使用客户端实测连通性）"
            fi
        fi

        SERVER_SNI="$chosen"
        break
    done

    log_ok "使用 SNI: ${SERVER_SNI}"
}

get_user_input() {
    log_info "配置 Xray Reality 参数..."

    UUID="$(gen_uuid)"
    SHORT_ID="$(gen_random_hex 4)"
    log_only "已生成 UUID（已脱敏: ${UUID:0:8}-****）与 shortId: ${SHORT_ID}"

    # 1. 端口号（校验函数仅 return 1，安全回退默认 443）
    local port_input=""
    printf '%b回车或等待 15 秒使用默认端口 443，或输入自定义端口 (1-65535):%b ' "$YELLOW" "$PLAIN"
    read -r -t 15 port_input || true
    echo ""

    if [[ -z "$port_input" ]]; then
        PORT_NUMBER="443"
    elif validate_port "$port_input"; then
        PORT_NUMBER="$port_input"
    else
        log_warn "端口号 '${port_input}' 无效，使用默认端口 443"
        PORT_NUMBER="443"
    fi

    # 检查端口是否被非 xray 进程占用
    local occupied
    if occupied="$(check_port_occupied "$PORT_NUMBER")"; then
        if ! printf '%s\n' "$occupied" | grep -q '"xray"'; then
            log_warn "检测到端口 ${PORT_NUMBER} 已被其他进程占用："
            printf '%s\n' "$occupied" >&2
            printf '%b仍要继续使用该端口吗? [y/N]:%b ' "$YELLOW" "$PLAIN"
            local cont=""
            read -r cont || true
            if [[ "$cont" != "y" && "$cont" != "Y" ]]; then
                log_info "已取消安装（未修改现有服务）。"
                exit 0
            fi
        fi
    fi
    log_ok "使用端口: ${PORT_NUMBER}"

    # 2. SNI 域名（默认 www.amazon.com，支持 9 候选编号、自定义输入与可选兼容性检测）
    select_reality_sni

}

backup_existing_config() {
    if [[ -f "$XRAY_CONF" ]]; then
        mkdir -p "$BACKUP_ROOT"
        chmod 700 "$BACKUP_ROOT"
        local ts
        ts="$(date '+%Y%m%d%H%M%S')"
        local dst="${BACKUP_ROOT}/xray-config.${ts}.json"
        cp -p "$XRAY_CONF" "$dst"
        chmod 600 "$dst"
        log_info "已安全备份原 Xray 配置至: ${dst} (chmod 600)"
    fi
}

install_xray() {
    log_info "下载并安装 Xray..."
    backup_existing_config

    local tmpdir
    tmpdir="$(make_temp_dir "xray-install")"
    local install_script="${tmpdir}/install-release.sh"
    local install_url="${XRAY_INSTALL_URL:-https://github.com/XTLS/Xray-install/raw/main/install-release.sh}"

    fetch_url "$install_url" "$install_script" 120

    if [[ -n "${XRAY_INSTALL_SHA256:-}" ]]; then
        verify_sha256 "$install_script" "$XRAY_INSTALL_SHA256"
    else
        log_info "来源为 XTLS 官方 install-release.sh（未指定静态 SHA256），正在执行脚本头与语法自检..."
    fi

    if [[ ! -s "$install_script" ]] || ! head -n 1 "$install_script" | grep -q '^#!/'; then
        log_err "下载的 Xray 安装脚本无效或为空！"
        exit 1
    fi
    if ! bash -n "$install_script"; then
        log_err "下载的 Xray 安装脚本语法检查失败！"
        exit 1
    fi

    chmod 700 "$install_script"
    log_info "执行 XTLS 官方安装脚本..."
    if ! timeout 600 bash "$install_script" install; then
        log_err "Xray 安装失败或超时！"
        exit 1
    fi

    if [[ ! -x "$XRAY_BIN" ]] || ! "$XRAY_BIN" version >/dev/null 2>&1; then
        log_err "Xray 二进制校验失败: ${XRAY_BIN}"
        exit 1
    fi
    XRAY_INSTALLED_BY_US="true"
    log_ok "Xray 安装完成: $("$XRAY_BIN" version | head -n 1)"
}

generate_keys() {
    log_info "生成 Reality X25519 密钥对..."
    local raw=""
    local tries=0
    while (( tries < 5 )); do
        if raw="$(timeout 30 "$XRAY_BIN" x25519 2>/dev/null)" && [[ -n "$raw" ]]; then
            break
        fi
        tries=$((tries + 1))
        sleep 1
    done

    if [[ -z "$raw" ]]; then
        log_err "生成 X25519 密钥失败"
        exit 1
    fi

    # 兼容 Xray v25+ (PrivateKey / Password) 与旧版 (Private key / Public key)
    RE_PRIVATE_KEY="$(printf '%s\n' "$raw" | awk -F':' 'tolower($1) ~ /private/ {gsub(/[ \t\r\n]/, "", $2); print $2; exit}')"
    RE_PUBLIC_KEY="$(printf '%s\n' "$raw" | awk -F':' 'tolower($1) ~ /password/ {gsub(/[ \t\r\n]/, "", $2); print $2; exit}')"
    if [[ -z "$RE_PUBLIC_KEY" ]]; then
        RE_PUBLIC_KEY="$(printf '%s\n' "$raw" | awk -F':' 'tolower($1) ~ /public/ {gsub(/[ \t\r\n]/, "", $2); print $2; exit}')"
    fi
    if [[ -z "$RE_PRIVATE_KEY" || -z "$RE_PUBLIC_KEY" ]]; then
        RE_PRIVATE_KEY="$(printf '%s\n' "$raw" | sed -n '1s/.*:[[:space:]]*//p' | tr -d ' \r\n\t')"
        RE_PUBLIC_KEY="$(printf '%s\n' "$raw" | sed -n '2s/.*:[[:space:]]*//p' | tr -d ' \r\n\t')"
    fi

    if [[ ${#RE_PRIVATE_KEY} -lt 40 || ${#RE_PUBLIC_KEY} -lt 40 ]] \
        || [[ ! "$RE_PRIVATE_KEY" =~ ^[A-Za-z0-9+/=_-]+$ ]] \
        || [[ ! "$RE_PUBLIC_KEY" =~ ^[A-Za-z0-9+/=_-]+$ ]]; then
        log_err "无法解析合法的 X25519 密钥对"
        exit 1
    fi
    log_ok "Reality 密钥对生成成功（私钥已隐藏，不写入日志）"
}

apply_xray_config_permissions() {
    local target="$1"
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        chmod 600 "$target"
        return 0
    fi
    # 适配 XTLS 官方 systemd unit 的运行用户（默认 nobody），避免 chmod 600 root:root 导致权限拒绝，同时绝不使用 644 全局可读
    local xray_user=""
    if command_exists systemctl; then
        xray_user="$(systemctl show -p User --value xray.service 2>/dev/null || true)"
    fi
    if [[ -n "$xray_user" && "$xray_user" != "root" ]] && id -u "$xray_user" >/dev/null 2>&1; then
        chown "${xray_user}:root" "$target"
        chmod 600 "$target"
    else
        chown root:root "$target"
        chmod 600 "$target"
    fi
}

_install_xray_config_locked() {
    local tmp_cfg="$1"
    mv -f "$tmp_cfg" "$XRAY_CONF"
    apply_xray_config_permissions "$XRAY_CONF"
}

configure_xray() {
    log_info "生成并校验 Xray 配置文件..."
    mkdir -p "$(dirname "$XRAY_CONF")"
    chmod 755 "$(dirname "$XRAY_CONF")"

    local tmpdir
    tmpdir="$(make_temp_dir "xray-cfg")"
    local tmp_cfg="${tmpdir}/config.json"

    jq -n \
        --argjson port "$PORT_NUMBER" \
        --arg uuid "$UUID" \
        --arg dest "${SERVER_SNI}:443" \
        --arg sni "$SERVER_SNI" \
        --arg priv "$RE_PRIVATE_KEY" \
        --arg sid "$SHORT_ID" \
        '{
            log: { loglevel: "warning" },
            inbounds: [{
                port: $port,
                protocol: "vless",
                settings: {
                    clients: [{
                        id: $uuid,
                        flow: "xtls-rprx-vision"
                    }],
                    decryption: "none"
                },
                streamSettings: {
                    network: "tcp",
                    security: "reality",
                    realitySettings: {
                        show: false,
                        dest: $dest,
                        xver: 0,
                        serverNames: [$sni],
                        privateKey: $priv,
                        minClientVer: "",
                        maxClientVer: "",
                        maxTimeDiff: 0,
                        shortIds: [$sid]
                    }
                }
            }],
            outbounds: [
                { protocol: "freedom", tag: "direct" },
                { protocol: "blackhole", tag: "blocked" }
            ]
        }' > "$tmp_cfg"

    chmod 600 "$tmp_cfg"
    if ! "$XRAY_BIN" run -test -config "$tmp_cfg" >/dev/null 2>&1; then
        log_err "Xray 配置文件校验失败："
        "$XRAY_BIN" run -test -config "$tmp_cfg" || true
        exit 1
    fi

    with_file_lock "$XRAY_CONF" _install_xray_config_locked "$tmp_cfg"
    log_ok "Xray 配置文件验证通过并已应用最小权限"

    # 启动并探活服务
    if command_exists systemctl && systemctl --version >/dev/null 2>&1; then
        if ! systemd_reload_and_start xray.service 6; then
            log_err "xray.service 启动失败，最近日志："
            journalctl -u xray.service --no-pager -n 20 || true
            if [[ "$XRAY_WAS_ACTIVE" == "false" && "$XRAY_INSTALLED_BY_US" == "true" ]]; then
                systemctl stop xray.service 2>/dev/null || true
            fi
            exit 1
        fi
    elif command_exists service; then
        service xray restart
    else
        log_err "未找到 systemctl 或 service 管理器"
        exit 1
    fi
    log_ok "Xray 服务启动成功"
}

generate_client_config() {
    local host_uri
    host_uri="$(format_host_for_uri "$SERVER_IP")"
    local vless_link="vless://${UUID}@${host_uri}:${PORT_NUMBER}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SERVER_SNI}&fp=chrome&pbk=${RE_PUBLIC_KEY}&sid=${SHORT_ID}&spx=&type=tcp#VLESS-${PORT_NUMBER}"

    local client_dir
    client_dir="$(dirname "$XRAY_CLIENT_CONF")"
    mkdir -p "$client_dir"
    local tmp_client
    tmp_client="$(mktemp "${client_dir}/.reclient.json.XXXXXX")"
    # 与 web/internal/node/local.go UpdateXrayClientLink 契约严格对齐（包含 指纹 / spiderX / Short ID / 公钥 / 地址 / 端口 等全部字段）
    jq -n \
        --arg mode "vless" \
        --arg addr "$SERVER_IP" \
        --argjson port "$PORT_NUMBER" \
        --arg uuid "$UUID" \
        --arg flow "xtls-rprx-vision" \
        --arg network "tcp" \
        --arg pbk "$RE_PUBLIC_KEY" \
        --arg security "reality" \
        --arg sni "$SERVER_SNI" \
        --arg sid "$SHORT_ID" \
        --arg fp "chrome" \
        --arg spx "" \
        --arg link "$vless_link" \
        '{
            "配置参数": {
                "代理模式": $mode,
                "地址": $addr,
                "端口": $port,
                "UUID": $uuid,
                "流控": $flow,
                "传输协议": $network,
                "公钥": $pbk,
                "底层传输": $security,
                "SNI": $sni,
                "Short ID": $sid,
                "指纹": $fp,
                "spiderX": $spx
            },
            "连接链接": $link
        }' > "$tmp_client"

    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        chown root:root "$tmp_client"
    fi
    chmod 600 "$tmp_client"
    mv -f "$tmp_client" "$XRAY_CLIENT_CONF"

    echo ""
    printf '%b=========== Xray Reality 安装完成 ===========%b\n' "$GREEN" "$PLAIN"
    printf '  地址:      %s\n' "$SERVER_IP"
    printf '  端口:      %s\n' "$PORT_NUMBER"
    printf '  UUID:      %s\n' "$UUID"
    printf '  流控:      xtls-rprx-vision\n'
    printf '  公钥:      %s\n' "$RE_PUBLIC_KEY"
    printf '  SNI:       %s\n' "$SERVER_SNI"
    printf '  Short ID:  %s\n' "$SHORT_ID"
    printf '  指纹:      chrome\n'
    printf '%b=============================================%b\n' "$GREEN" "$PLAIN"
    printf '\n%b客户端连接链接:%b\n%s\n\n' "$GREEN" "$PLAIN" "$vless_link"
    printf '  客户端配置已保存: %s (chmod 600)\n' "$XRAY_CLIENT_CONF"
    if [[ -n "$LOG_FILE" ]]; then
        printf '  安装日志位置:     %s (chmod 600，已脱敏)\n' "$LOG_FILE"
    fi
}

main() {
    require_root
    init_logging
    log_info "开始 Xray Reality 安装..."

    if command_exists systemctl && systemctl is-active --quiet xray.service 2>/dev/null; then
        XRAY_WAS_ACTIVE="true"
    fi

    ensure_dependencies
    get_user_input

    log_info "正在获取服务器公网 IP..."
    SERVER_IP="$(get_public_ip)" || {
        log_err "无法获取服务器公网 IP，请检查网络连接"
        exit 1
    }
    log_ok "服务器公网 IP: ${SERVER_IP}"

    install_xray
    generate_keys
    configure_xray
    generate_client_config
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
