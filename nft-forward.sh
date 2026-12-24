#!/usr/bin/env bash
# ============================================================
#  nftables & Realm 一键端口转发管理脚本 (v2.1.0)
#  基于 nftables inet 表 + ct mark 隔离，支持 IPv4/IPv6 双栈转发
# ============================================================
set -euo pipefail

sh_ver="2.1.0"
panel_ver="v2.1.0"
GITHUB_REPO="${GITHUB_REPO:-wsuming97/nftnode}"

SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "$SELF_PATH")" && pwd)"

# 加载公共函数库（本地优先，单文件执行时自动安全下载）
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

# --- 路径定义（与 Web 面板 web/main.go 共享契约） ---
NFT_DIR="/root/.nft-forward"
RULES_FILE="${NFT_DIR}/rules.json"
REALM_RULES_FILE="${NFT_DIR}/realm_rules.json"
NFT_CONF_DIR="/etc/nftables.d"
NFT_CONF="${NFT_CONF_DIR}/nft-forward.nft"
SYSTEM_NFT_CONF="/etc/nftables.conf"
PANEL_DIR="/root/nft-forward/web"
PANEL_BIN="${PANEL_DIR}/nft_panel"
PANEL_SERVICE="/etc/systemd/system/nft-panel.service"

# 已知的代理服务列表（运行子安装脚本时保护不被意外停止）
PROXY_SERVICES=("xray" "shadowsocks" "caddy")

# --- 状态检测函数 ---
get_nft_status() {
    if command_exists nft && nft list table inet nft_forward >/dev/null 2>&1; then
        printf '%b运行中%b' "$GREEN" "$PLAIN"
    else
        printf '%b未运行%b' "$RED" "$PLAIN"
    fi
}

get_panel_status() {
    if [[ ! -f "$PANEL_BIN" ]]; then
        printf '%b未安装%b' "$RED" "$PLAIN"
    elif systemctl is-active --quiet nft-panel 2>/dev/null; then
        printf '%b运行中%b' "$GREEN" "$PLAIN"
    else
        printf '%b已安装但未启动%b' "$YELLOW" "$PLAIN"
    fi
}

get_realm_status() {
    if [[ ! -f /usr/local/bin/realm ]]; then
        printf '%b未安装%b' "$RED" "$PLAIN"
    elif systemctl is-active --quiet realm 2>/dev/null; then
        printf '%b运行中%b' "$GREEN" "$PLAIN"
    else
        printf '%b已安装但未启动%b' "$YELLOW" "$PLAIN"
    fi
}

# --- 依赖检测 ---
check_dependencies() {
    local -a missing=()
    local dep
    for dep in nft curl jq; do
        if ! command_exists "$dep"; then
            case "$dep" in
                nft) missing+=("nftables") ;;
                *)   missing+=("$dep") ;;
            esac
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_info "安装缺失依赖: ${missing[*]} ..."
        pkg_install "${missing[@]}"
    fi
}

# --- 幂等引入 /etc/nftables.d/*.nft（绝不覆写宿主机 /etc/nftables.conf） ---
ensure_nft_include() {
    mkdir -p "$NFT_CONF_DIR"
    chmod 755 "$NFT_CONF_DIR"

    if [[ -f "$SYSTEM_NFT_CONF" ]]; then
        if [[ ! -f "${NFT_DIR}/nftables.conf.orig" ]]; then
            cp -p "$SYSTEM_NFT_CONF" "${NFT_DIR}/nftables.conf.orig"
            chmod 600 "${NFT_DIR}/nftables.conf.orig"
        fi
        if ! grep -qE '^\s*include\s+"/etc/nftables\.d/\*\.nft"' "$SYSTEM_NFT_CONF" 2>/dev/null; then
            printf '\n# Added by nftables-forward\ninclude "/etc/nftables.d/*.nft"\n' >> "$SYSTEM_NFT_CONF"
            touch "${NFT_DIR}/.state-nft-include"
            log_ok "已在 ${SYSTEM_NFT_CONF} 末尾追加 include \"/etc/nftables.d/*.nft\"（未覆写原有规则）"
        fi
    else
        cat > "$SYSTEM_NFT_CONF" <<'EOF'
#!/usr/sbin/nft -f
include "/etc/nftables.d/*.nft"
EOF
        chmod 644 "$SYSTEM_NFT_CONF"
        touch "${NFT_DIR}/.state-nft-include"
    fi
}

# --- 配置保守中转机内核参数（不开启 flowtable 以保障 forward 链计费） ---
configure_sysctl() {
    if grep -qE '^\s*net\.ipv4\.ip_forward\s*=\s*0' /etc/sysctl.conf 2>/dev/null; then
        sed -i 's/^\s*net\.ipv4\.ip_forward\s*=\s*0/net.ipv4.ip_forward=1/' /etc/sysctl.conf
        touch "${NFT_DIR}/.state-sysctl-ipv4"
        log_warn "已修正 /etc/sysctl.conf 中的 ip_forward=0"
    fi
    if grep -qE '^\s*net\.ipv6\.conf\.all\.forwarding\s*=\s*0' /etc/sysctl.conf 2>/dev/null; then
        sed -i 's/^\s*net\.ipv6\.conf\.all\.forwarding\s*=\s*0/net.ipv6.conf.all.forwarding=1/' /etc/sysctl.conf
        touch "${NFT_DIR}/.state-sysctl-ipv6"
    fi

    # 按宿主机内存分级计算保守 nf_conntrack_max
    local mem_kb ct_max=262144
    mem_kb="$(awk '/MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 1048576)"
    if [[ "$mem_kb" =~ ^[0-9]+$ ]]; then
        if (( mem_kb >= 8388608 )); then
            ct_max=1048576
        elif (( mem_kb >= 2097152 )); then
            ct_max=524288
        fi
    fi

    # 探测默认 IPv6 出口网卡以设置 accept_ra=2，避免开启 forwarding 后 SLAAC 失联
    local wan6_if=""
    wan6_if="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"

    # 探测 BBR 可用性
    local bbr_lines=""
    modprobe tcp_bbr 2>/dev/null || true
    if grep -qw "bbr" /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
        bbr_lines=$'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr'
    fi

    local tmp_sys
    tmp_sys="$(mktemp /etc/sysctl.d/.99-nft-forward.conf.XXXXXX)"
    cat > "$tmp_sys" <<EOF
# Managed by nftables-forward (conservative relay tuning; flowtable intentionally disabled)
net.ipv4.ip_forward=1
net.ipv6.conf.all.forwarding=1
net.ipv4.tcp_mtu_probing=1
net.core.netdev_max_backlog=16384
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.netfilter.nf_conntrack_max=${ct_max}
net.netfilter.nf_conntrack_tcp_timeout_established=7200
net.netfilter.nf_conntrack_udp_timeout=30
net.netfilter.nf_conntrack_udp_timeout_stream=120
EOF
    if [[ -n "$bbr_lines" ]]; then
        printf '%s\n' "$bbr_lines" >> "$tmp_sys"
    fi
    if [[ -n "$wan6_if" && "$wan6_if" =~ ^[a-zA-Z0-9._-]+$ ]]; then
        printf 'net.ipv6.conf.%s.accept_ra=2\n' "$wan6_if" >> "$tmp_sys"
        log_info "已为 IPv6 默认接口 ${wan6_if} 启用 accept_ra=2 以保护 SLAAC 路由"
    fi

    chmod 644 "$tmp_sys"
    mv -f "$tmp_sys" /etc/sysctl.d/99-nft-forward.conf
    sysctl --system >/dev/null 2>&1 || true
}

# --- Docker / FORWARD DROP 兼容（按 ct mark 精准放行，不绕过 DOCKER-USER） ---
_ensure_ipt_forward_accept() {
    local bin="$1"
    local state_file="$2"
    if ! command_exists "$bin"; then
        return 0
    fi
    local fw_policy
    fw_policy="$("$bin" -L FORWARD -n 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="(policy"){gsub(/\)/,"",$(i+1)); print $(i+1); exit}}' || true)"
    if [[ "$fw_policy" != "DROP" && "$fw_policy" != "REJECT" ]]; then
        return 0
    fi

    # 优先使用 connmark 精准匹配本项目中转流量，避免放行无关容器流量
    if "$bin" -C FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT 2>/dev/null; then
        return 0
    fi
    if "$bin" -I FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT 2>/dev/null; then
        printf 'connmark\n' > "$state_file"
        log_warn "检测到 ${bin} FORWARD ${fw_policy} 策略，已添加本项目 connmark 精准放行规则"
    elif ! "$bin" -C FORWARD -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null; then
        if "$bin" -I FORWARD -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null; then
            printf 'dnat\n' > "$state_file"
            log_warn "检测到 ${bin} FORWARD ${fw_policy} 策略，已添加 DNAT 放行规则（回退模式）"
        fi
    fi

    if command_exists netfilter-persistent; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
}

_init_rules_file_locked() {
    if [[ ! -f "$RULES_FILE" ]]; then
        printf '[]\n' > "$RULES_FILE"
        chmod 600 "$RULES_FILE"
    fi
}

# --- 初始化环境（仅在安装时按需调用，进入菜单不再主动篡改宿主机） ---
init_env() {
    mkdir -p "$NFT_DIR" "/root/nft-forward"
    chmod 700 "$NFT_DIR"

    with_file_lock "$RULES_FILE" _init_rules_file_locked

    configure_sysctl
    ensure_nft_include
    _ensure_ipt_forward_accept iptables "${NFT_DIR}/.state-iptables-dnat"
    _ensure_ipt_forward_accept ip6tables "${NFT_DIR}/.state-ip6tables-dnat"

    if command_exists systemctl && ! systemctl is-enabled nftables >/dev/null 2>&1; then
        systemctl enable nftables >/dev/null 2>&1 || true
        touch "${NFT_DIR}/.state-systemd-enabled"
    fi
}

# --- nftables 配置生成与原子应用（与 web/internal/nft 严格共享 ct mark 与 flock 契约） ---
_read_rules_snapshot_locked() {
    local dst="$1"
    _init_rules_file_locked
    cp "$RULES_FILE" "$dst"
}

_render_and_load_nft_locked() {
    local snap_dir
    snap_dir="$(make_temp_dir "rules-snap")"
    local rules_snap="${snap_dir}/rules.json"
    # 必须在持有 NFT_CONF.lock 的临界区内再锁并读取最新 RULES_FILE，杜绝读取与渲染之间被面板抢先更新导致旧快照覆盖
    with_file_lock "$RULES_FILE" _read_rules_snapshot_locked "$rules_snap" || return 1

    local tmp_nft
    tmp_nft="$(mktemp "${NFT_CONF_DIR}/.nft-forward.nft.XXXXXX")"

    {
        cat <<'HEADER'
#!/usr/sbin/nft -f

# 仅管理本项目专属表 inet nft_forward，不影响宿主机其他防火墙规则
# 注意：严禁开启 flowtable（会绕过 forward 链导致流量计费与配额封停失效）
table inet nft_forward
delete table inet nft_forward

table inet nft_forward {

    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
HEADER

        # 第一遍：渲染启用规则的 DNAT（仅有效 IP 或已有 last_resolved_ip 的域名）
        while IFS=$'\x1f' read -r lport raddr rport rid rnote enabled resolved_ip; do
            [[ -z "$lport" ]] && continue
            if ! validate_port "$lport" || ! validate_port "$rport"; then
                log_warn "跳过非法端口规则: id=${rid} local=${lport} remote=${rport}"
                continue
            fi
            if [[ "$enabled" == "false" ]]; then
                continue
            fi

            local target_ip="${raddr#[}"
            target_ip="${target_ip%]}"
            if ! validate_ipv4 "$target_ip" && ! validate_ipv6 "$target_ip"; then
                local cached="${resolved_ip#[}"
                cached="${cached%]}"
                if validate_ipv4 "$cached" || validate_ipv6 "$cached"; then
                    target_ip="$cached"
                else
                    log_warn "规则 ${rid} 目标域名 '${raddr}' 尚无可用解析 IP (last_resolved_ip)，已安全跳过"
                    printf '        # Rule %s (skipped: unresolved domain)\n' "${rid//[^a-zA-Z0-9._-]/}"
                    continue
                fi
            fi

            local mark
            mark="$(printf '0x%08x' $((0x10000 + 10#$lport)))"

            # 纯 Bash 参数展开清洗注释（零子进程 fork）
            local safe_id="${rid//[^a-zA-Z0-9._-]/}"
            local safe_note="${rnote//[^a-zA-Z0-9._-]/}"
            safe_note="${safe_note:0:60}"
            local nft_comment="fwd_${lport}"
            [[ -n "$safe_note" ]] && nft_comment="fwd_${lport}:${safe_note}"

            if is_ipv6 "$target_ip"; then
                printf '        # Rule %s\n' "$safe_id"
                printf '        meta nfproto ipv6 tcp dport %s ct mark set %s dnat ip6 to [%s]:%s comment "%s"\n' \
                    "$lport" "$mark" "$target_ip" "$rport" "$nft_comment"
                printf '        meta nfproto ipv6 udp dport %s ct mark set %s dnat ip6 to [%s]:%s comment "%s"\n' \
                    "$lport" "$mark" "$target_ip" "$rport" "$nft_comment"
            else
                printf '        # Rule %s\n' "$safe_id"
                printf '        meta nfproto ipv4 tcp dport %s ct mark set %s dnat ip to %s:%s comment "%s"\n' \
                    "$lport" "$mark" "$target_ip" "$rport" "$nft_comment"
                printf '        meta nfproto ipv4 udp dport %s ct mark set %s dnat ip to %s:%s comment "%s"\n' \
                    "$lport" "$mark" "$target_ip" "$rport" "$nft_comment"
            fi
        done < <(
            jq -r '.[] | [
                (.local_port // "" | tostring),
                (.remote_addr // "" | tostring),
                (.remote_port // "" | tostring),
                (.id // "" | tostring),
                (.note // "" | tostring | gsub("[\r\n\u001f]"; " ")),
                (if .enabled == false then "false" else "true" end),
                (.last_resolved_ip // "" | tostring)
            ] | join("\u001f")' "$rules_snap"
        )

        cat <<'MID'
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
MID

        # 第二遍：forward 链与 web/internal/nft/render.go 严格对齐：
        # 启用规则按 ct direction 拆分上下行计费；手动暂停输出 paused_<port> drop（立即阻断既有会话）；
        # 超额/其他禁用输出 blocked_<port> drop；未解析域名与 prerouting 保持一致跳过。
        while IFS=$'\x1f' read -r lport raddr enabled disabled_reason resolved_ip; do
            [[ -z "$lport" ]] && continue
            validate_port "$lport" || continue
            local mark
            mark="$(printf '0x%08x' $((0x10000 + 10#$lport)))"
            if [[ "$enabled" == "false" ]]; then
                if [[ "$disabled_reason" == "manual" ]]; then
                    printf '        ct mark %s drop comment "paused_%s"\n' "$mark" "$lport"
                else
                    printf '        ct mark %s drop comment "blocked_%s"\n' "$mark" "$lport"
                fi
                continue
            fi
            local fwd_target_ip="${raddr#[}"
            fwd_target_ip="${fwd_target_ip%]}"
            if ! validate_ipv4 "$fwd_target_ip" && ! validate_ipv6 "$fwd_target_ip"; then
                local fwd_cached="${resolved_ip#[}"
                fwd_cached="${fwd_cached%]}"
                if ! validate_ipv4 "$fwd_cached" && ! validate_ipv6 "$fwd_cached"; then
                    continue
                fi
            fi
            printf '        ct mark %s ct direction original counter comment "fwd_%s:up"\n' "$mark" "$lport"
            printf '        ct mark %s ct direction reply counter comment "fwd_%s:down"\n' "$mark" "$lport"
        done < <(
            jq -r '.[] | [
                (.local_port // "" | tostring),
                (.remote_addr // "" | tostring),
                (if .enabled == false then "false" else "true" end),
                (.disabled_reason // "" | tostring),
                (.last_resolved_ip // "" | tostring)
            ] | join("\u001f")' "$rules_snap"
        )

        cat <<'FOOTER'
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ct mark & 0xffff0000 == 0x00010000 masquerade
    }
}
FOOTER
    } > "$tmp_nft"

    chmod 644 "$tmp_nft"

    # 语法预检（保留错误输出便于排障）
    if ! nft -c -f "$tmp_nft"; then
        log_err "nftables 配置语法预检失败，已中止加载（原生效规则未受影响）"
        rm -f -- "$tmp_nft"
        return 1
    fi

    mv -f "$tmp_nft" "$NFT_CONF"

    # 单次 netlink 原子事务加载（严禁再执行 systemctl restart nftables 触发 flush ruleset）
    if nft -f "$NFT_CONF"; then
        log_ok "nftables 规则已原子生成并加载 (${NFT_CONF})"
        return 0
    else
        log_err "nft -f ${NFT_CONF} 应用失败！"
        return 1
    fi
}

generate_and_apply_nft() {
    mkdir -p "$NFT_DIR" "$NFT_CONF_DIR"
    with_file_lock "$NFT_CONF" _render_and_load_nft_locked
}

# --- 安装 nftables ---
install_nftables() {
    log_info "开始部署 nftables 转发环境..."
    check_dependencies
    init_env
    generate_and_apply_nft
    log_ok "安装完成！nftables 端口转发环境已就绪（配置位于 ${NFT_CONF}）。"
}

# --- 卸载转发配置（安全检测 Docker/WireGuard，绝不误伤其他表） ---
_has_other_forwarding_services() {
    if command_exists systemctl && systemctl is-active --quiet docker 2>/dev/null; then
        return 0
    fi
    if ip link show docker0 >/dev/null 2>&1; then
        return 0
    fi
    if [[ -n "$(ip link show type wireguard 2>/dev/null || true)" ]]; then
        return 0
    fi
    return 1
}

_remove_ipt_forward_accept() {
    local bin="$1"
    local state_file="$2"
    if [[ ! -f "$state_file" ]] || ! command_exists "$bin"; then
        return 0
    fi
    local mode
    mode="$(cat "$state_file" 2>/dev/null || true)"
    if [[ "$mode" == "connmark" ]] && "$bin" -C FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT 2>/dev/null; then
        "$bin" -D FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT || true
        log_info "已移除 ${bin} connmark 放行规则"
    elif "$bin" -C FORWARD -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null; then
        "$bin" -D FORWARD -m conntrack --ctstate DNAT -j ACCEPT || true
        log_info "已移除 ${bin} DNAT 放行规则"
    fi
    if command_exists netfilter-persistent; then
        netfilter-persistent save >/dev/null 2>&1 || true
    fi
    rm -f -- "$state_file"
}

uninstall_nftables() {
    local confirm=""
    read -r -p "确定卸载 nftables 转发配置? [y/N]: " confirm
    [[ "$confirm" != "y" && "$confirm" != "Y" ]] && return 0

    # 1. 仅删除本项目表，绝不执行 systemctl stop nftables（避免 flush ruleset 清空其他表）
    nft delete table inet nft_forward 2>/dev/null || true

    # 2. 删除本项目独立配置文件，不覆写宿主机 /etc/nftables.conf
    if [[ -f "$NFT_CONF" ]]; then
        rm -f -- "$NFT_CONF"
        log_ok "已移除独立规则文件: ${NFT_CONF}（宿主机 ${SYSTEM_NFT_CONF} 原有规则保持完好）"
    fi

    # 3. 清理独立 sysctl 配置文件
    rm -f -- /etc/sysctl.d/99-nft-forward.conf

    # 4. 还原 /etc/sysctl.conf 前检查 Docker / WireGuard 是否正在使用转发
    if [[ -f "${NFT_DIR}/.state-sysctl-ipv4" || -f "${NFT_DIR}/.state-sysctl-ipv6" ]]; then
        if _has_other_forwarding_services; then
            log_warn "检测到 Docker 或 WireGuard 正在运行，跳过还原 ip_forward=0 以免中断其他服务"
        else
            if [[ -f "${NFT_DIR}/.state-sysctl-ipv4" ]] && [[ -f /etc/sysctl.conf ]]; then
                sed -i 's/^\s*net\.ipv4\.ip_forward\s*=\s*1/net.ipv4.ip_forward=0/' /etc/sysctl.conf
                log_info "已还原 /etc/sysctl.conf 中的 ip_forward=0"
            fi
            if [[ -f "${NFT_DIR}/.state-sysctl-ipv6" ]] && [[ -f /etc/sysctl.conf ]]; then
                sed -i 's/^\s*net\.ipv6\.conf\.all\.forwarding\s*=\s*1/net.ipv6.conf.all.forwarding=0/' /etc/sysctl.conf
                log_info "已还原 /etc/sysctl.conf 中的 ipv6.forwarding=0"
            fi
        fi
        rm -f -- "${NFT_DIR}/.state-sysctl-ipv4" "${NFT_DIR}/.state-sysctl-ipv6"
    fi
    sysctl --system >/dev/null 2>&1 || true

    # 5. 移除本项目添加的 iptables / ip6tables 放行规则
    _remove_ipt_forward_accept iptables "${NFT_DIR}/.state-iptables-dnat"
    _remove_ipt_forward_accept ip6tables "${NFT_DIR}/.state-ip6tables-dnat"

    # 6. 若本项目启用过 nftables.service，仅 disable（绝不 stop 触发 flush ruleset）
    if [[ -f "${NFT_DIR}/.state-systemd-enabled" ]]; then
        systemctl disable nftables >/dev/null 2>&1 || true
        rm -f -- "${NFT_DIR}/.state-systemd-enabled"
        log_ok "已取消 nftables 开机自启（未执行 flush ruleset）"
    fi
    rm -f -- "${NFT_DIR}/.state-nft-include"

    # 7. 是否删除规则数据目录
    local del_conf=""
    read -r -p "删除转发规则配置目录 (${NFT_DIR})? [y/N]: " del_conf
    if [[ "$del_conf" == "y" || "$del_conf" == "Y" ]]; then
        rm -rf -- "$NFT_DIR"
        [[ -d "/root/nft-forward" ]] && rmdir /root/nft-forward 2>/dev/null || true
    fi

    log_ok "已安全卸载 nftables 转发配置"

    # 8. 可选卸载 Realm
    if [[ -f /usr/local/bin/realm ]] || systemctl is-enabled realm >/dev/null 2>&1; then
        local del_realm=""
        read -r -p "是否同时卸载 Realm 转发服务? [y/N]: " del_realm
        if [[ "$del_realm" == "y" || "$del_realm" == "Y" ]]; then
            systemctl stop realm 2>/dev/null || true
            systemctl disable realm 2>/dev/null || true
            rm -f -- /etc/systemd/system/realm.service
            systemctl daemon-reload
            rm -f -- /usr/local/bin/realm
            rm -rf -- /etc/realm
            log_ok "Realm 已卸载"
        fi
    fi
}

# --- 代理子脚本安全执行（本地优先，远程下载走隔离 mktemp + 语法校验） ---
run_proxy_script() {
    local script_name="$1"
    local -a running_before=()
    local svc
    for svc in "${PROXY_SERVICES[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            running_before+=("$svc")
        fi
    done

    local target_script=""
    if [[ -f "${SCRIPT_DIR}/${script_name}" ]]; then
        target_script="${SCRIPT_DIR}/${script_name}"
        log_info "使用本地脚本运行 ${script_name}..."
    else
        local tmpdir
        tmpdir="$(make_temp_dir "proxy-script")"
        target_script="${tmpdir}/${script_name}"
        local script_url="https://raw.githubusercontent.com/${GITHUB_REPO}/main/${script_name}"
        log_info "下载 ${script_name} ..."
        if ! fetch_url "$script_url" "$target_script" 60; then
            log_err "下载 ${script_name} 失败，请检查网络或 GITHUB_REPO 配置。"
            return 1
        fi
        # 同步下载 lib/common.sh 至同临时目录，避免二次网络拉取
        mkdir -p "${tmpdir}/lib"
        if [[ -f "${SCRIPT_DIR}/lib/common.sh" ]]; then
            cp -p "${SCRIPT_DIR}/lib/common.sh" "${tmpdir}/lib/common.sh"
        else
            fetch_url "https://raw.githubusercontent.com/${GITHUB_REPO}/main/lib/common.sh" "${tmpdir}/lib/common.sh" 60 || true
        fi
    fi

    if ! bash -n "$target_script"; then
        log_err "子脚本语法检查失败: ${script_name}"
        return 1
    fi

    chmod 700 "$target_script"
    bash "$target_script" || log_warn "${script_name} 退出状态非零"

    # 恢复被意外停止的其他代理服务
    for svc in "${running_before[@]:-}"; do
        if [[ -n "$svc" ]] && ! systemctl is-active --quiet "$svc" 2>/dev/null; then
            log_warn "检测到 ${svc} 服务被意外停止，正在尝试恢复..."
            if systemctl start "$svc" 2>/dev/null && systemctl is-active --quiet "$svc" 2>/dev/null; then
                log_ok "${svc} 服务已恢复"
            else
                log_err "${svc} 服务恢复失败，请手动检查: systemctl status ${svc}"
            fi
        fi
    done
}

# --- 查看当前转发配置 ---
view_rules() {
    if [[ ! -f "$RULES_FILE" ]]; then
        log_warn "规则文件不存在 (${RULES_FILE})，当前无转发规则"
        return 0
    fi
    local count
    count="$(jq 'length' "$RULES_FILE" 2>/dev/null || echo 0)"
    if [[ "$count" -eq 0 ]]; then
        log_warn "当前无转发规则"
    else
        echo ""
        echo "================================================================================"
        printf "  ${CYAN}%-4s %-10s %-24s %-8s %-8s %-12s %-14s${PLAIN}\n" "序号" "本机端口" "目标地址" "目标端口" "状态" "分组" "备注"
        echo "--------------------------------------------------------------------------------"
        local idx=0
        while IFS=$'\x1f' read -r lp ra rp en dr rg rn; do
            idx=$((idx + 1))
            local st="运行中"
            if [[ "$en" == "false" ]]; then
                case "$dr" in
                    manual) st="已暂停" ;;
                    quota)  st="已超额" ;;
                    *)      st="已禁用" ;;
                esac
            fi
            printf "  ${GREEN}%-4s${PLAIN} %-10s %-24s %-8s %-8s %-12s %-14s\n" "$idx" "$lp" "$ra" "$rp" "$st" "${rg:--}" "${rn:--}"
        done < <(
            jq -r '.[] | [
                (.local_port // "" | tostring),
                (.remote_addr // "" | tostring),
                (.remote_port // "" | tostring),
                (if .enabled == false then "false" else "true" end),
                (.disabled_reason // "" | tostring),
                (if (.group // "" | tostring) == "" then "-" else (.group | tostring | gsub("[\r\n\u001f]"; " ")) end),
                (if (.note // "" | tostring) == "" then "-" else (.note | tostring | gsub("[\r\n\u001f]"; " ")) end)
            ] | join("\u001f")' "$RULES_FILE"
        )
        echo "================================================================================"
    fi
    echo ""
    printf '%b当前 inet nft_forward 规则表:%b\n' "$CYAN" "$PLAIN"
    nft list table inet nft_forward 2>/dev/null || log_warn "inet nft_forward 表尚未加载"
}

# --- 查看已部署节点（Xray Reality / Shadowsocks / Caddy HTTPS） ---
view_nodes() {
    echo ""
    printf '%b================================================%b\n' "$CYAN" "$PLAIN"
    printf '%b          已部署节点信息%b\n' "$CYAN" "$PLAIN"
    printf '%b================================================%b\n' "$CYAN" "$PLAIN"
    echo ""

    local found=0

    # 1. Xray Reality
    if [[ -f "/usr/local/etc/xray/config.json" ]]; then
        found=1
        local xray_status="${RED}未运行${PLAIN}"
        systemctl is-active --quiet xray 2>/dev/null && xray_status="${GREEN}运行中${PLAIN}"
        printf '  %b[Xray Reality]%b  状态: %b\n' "$GREEN" "$PLAIN" "$xray_status"
        echo "  ────────────────────────────────────────"

        local port uuid sni
        port="$(jq -r '.inbounds[0].port // "N/A"' /usr/local/etc/xray/config.json 2>/dev/null || echo "N/A")"
        uuid="$(jq -r '.inbounds[0].settings.clients[0].id // "N/A"' /usr/local/etc/xray/config.json 2>/dev/null || echo "N/A")"
        sni="$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0] // "N/A"' /usr/local/etc/xray/config.json 2>/dev/null || echo "N/A")"
        printf '  端口: %b%s%b\n' "$YELLOW" "$port" "$PLAIN"
        printf '  UUID: %b%s%b\n' "$YELLOW" "$uuid" "$PLAIN"
        printf '  SNI:  %b%s%b\n' "$YELLOW" "$sni" "$PLAIN"

        if [[ -f "/usr/local/etc/xray/reclient.json" ]]; then
            local link pubkey
            link="$(jq -r '."连接链接" // empty' /usr/local/etc/xray/reclient.json 2>/dev/null || true)"
            pubkey="$(jq -r '."配置参数"."公钥" // empty' /usr/local/etc/xray/reclient.json 2>/dev/null || true)"
            [[ -n "$pubkey" ]] && printf '  公钥: %b%s%b\n' "$YELLOW" "$pubkey" "$PLAIN"
            if [[ -n "$link" ]]; then
                printf '\n  %b连接链接:%b\n  %b%s%b\n' "$GREEN" "$PLAIN" "$YELLOW" "$link" "$PLAIN"
            fi
        else
            log_warn "未找到客户端配置文件 (/usr/local/etc/xray/reclient.json)"
        fi
        echo ""
    fi

    # 2. Shadowsocks Rust（标准 SIP002 URI）
    if [[ -f "/etc/shadowsocks/config.json" ]]; then
        found=1
        local ss_status="${RED}未运行${PLAIN}"
        systemctl is-active --quiet shadowsocks 2>/dev/null && ss_status="${GREEN}运行中${PLAIN}"
        printf '  %b[Shadowsocks Rust]%b  状态: %b\n' "$GREEN" "$PLAIN" "$ss_status"
        echo "  ────────────────────────────────────────"

        local ss_port ss_pwd ss_method
        ss_port="$(jq -r '.server_port // "N/A"' /etc/shadowsocks/config.json 2>/dev/null || echo "N/A")"
        ss_pwd="$(jq -r '.password // "N/A"' /etc/shadowsocks/config.json 2>/dev/null || echo "N/A")"
        ss_method="$(jq -r '.method // "N/A"' /etc/shadowsocks/config.json 2>/dev/null || echo "N/A")"
        printf '  端口: %b%s%b\n' "$YELLOW" "$ss_port" "$PLAIN"
        printf '  密码: %b%s%b\n' "$YELLOW" "$ss_pwd" "$PLAIN"
        printf '  加密: %b%s%b\n' "$YELLOW" "$ss_method" "$PLAIN"

        local server_ip=""
        if server_ip="$(get_public_ip 2>/dev/null)"; then
            local ss_host userinfo_b64 ss_link
            ss_host="$(format_host_for_uri "$server_ip")"
            userinfo_b64="$(printf '%s:%s' "$ss_method" "$ss_pwd" | base64 | tr -d '\n')"
            ss_link="ss://${userinfo_b64}@${ss_host}:${ss_port}#SS-${ss_port}"
            printf '\n  %b连接链接 (SIP002):%b\n  %b%s%b\n' "$GREEN" "$PLAIN" "$YELLOW" "$ss_link" "$PLAIN"
        fi
        echo ""
    fi

    # 3. Caddy HTTPS 正向代理
    if [[ -f "/etc/caddy/https.json" ]]; then
        found=1
        local caddy_status="${RED}未运行${PLAIN}"
        systemctl is-active --quiet caddy 2>/dev/null && caddy_status="${GREEN}运行中${PLAIN}"
        printf '  %b[Caddy HTTPS]%b  状态: %b\n' "$GREEN" "$PLAIN" "$caddy_status"
        echo "  ────────────────────────────────────────"

        if jq -e . /etc/caddy/https.json >/dev/null 2>&1; then
            local c_domain c_user c_line
            c_domain="$(jq -r '.domain // "N/A"' /etc/caddy/https.json)"
            c_user="$(jq -r '.username // "N/A"' /etc/caddy/https.json)"
            c_line="$(jq -r '.client_line // empty' /etc/caddy/https.json)"
            printf '  域名:   %b%s%b\n' "$YELLOW" "$c_domain" "$PLAIN"
            printf '  用户名: %b%s%b\n' "$YELLOW" "$c_user" "$PLAIN"
            [[ -n "$c_line" ]] && printf '\n  %b客户端配置:%b\n  %b%s%b\n' "$GREEN" "$PLAIN" "$YELLOW" "$c_line" "$PLAIN"
        else
            log_warn "/etc/caddy/https.json 不是合法 JSON（旧版脚本产物），建议通过菜单 4 重新安装"
        fi
        echo ""
    fi

    if [[ $found -eq 0 ]]; then
        printf '  %b暂无已部署节点（可通过菜单 4/5/6 安装 Caddy HTTPS / Xray Reality / Shadowsocks Rust）%b\n' "$YELLOW" "$PLAIN"
    fi

    printf '%b================================================%b\n' "$CYAN" "$PLAIN"
}

# --- 服务控制（原子操作 inet nft_forward 表，绝不 flush 宿主机其他表） ---
start_service() {
    generate_and_apply_nft && log_ok "nftables 转发规则已启动" || log_err "启动失败"
}

stop_service() {
    if nft delete table inet nft_forward 2>/dev/null; then
        log_ok "已停止转发（仅移除 inet nft_forward 表，未影响其他防火墙规则）"
    else
        log_warn "inet nft_forward 表当前未加载"
    fi
}

restart_service() {
    if generate_and_apply_nft; then
        log_ok "nftables 转发规则已原子重载（零断流、未清除宿主机其他表）"
    else
        log_err "nftables 规则重载失败"
    fi
}

extract_panel_binary() {
    local archive_path="$1"
    local dest_bin="$2"
    local tmpdir
    tmpdir="$(make_temp_dir "nft-panel-extract")"

    tar -xzf "$archive_path" -C "$tmpdir" --no-same-owner

    # 统一契约主名：nft-panel（兼容旧版包内 nft_panel）
    local extracted=""
    local candidate
    for candidate in "nft-panel" "nft_panel"; do
        if [[ -f "${tmpdir}/${candidate}" ]]; then
            extracted="${tmpdir}/${candidate}"
            break
        fi
        extracted="$(find "$tmpdir" -maxdepth 2 -type f -name "$candidate" | head -n 1 || true)"
        if [[ -n "$extracted" && -f "$extracted" ]]; then
            break
        fi
    done

    if [[ -z "$extracted" || ! -f "$extracted" ]]; then
        log_err "解压后未找到 nft-panel（或兼容旧版 nft_panel）可执行文件"
        return 1
    fi
    if [[ "$(od -An -N4 -tx1 "$extracted" | tr -d ' \n')" != "7f454c46" ]]; then
        log_err "解压文件 $(basename "$extracted") 不是合法 ELF 可执行文件"
        return 1
    fi

    install -m 755 "$extracted" "$dest_bin"
}

# --- 面板下载统一封装（合并 install_panel / update_panel 重复逻辑） ---
download_panel_release() {
    local dest_bin="$1"
    local arch
    arch="$(detect_arch)"
    local p_file=""
    case "$arch" in
        amd64) p_file="nft-panel-linux-amd64.tar.gz" ;;
        arm64) p_file="nft-panel-linux-arm64.tar.gz" ;;
        *)
            log_err "面板暂不支持当前架构: ${arch}"
            return 1
            ;;
    esac

    local target_ver=""
    if target_ver="$(github_latest_tag "$GITHUB_REPO" 2>/dev/null)"; then
        log_info "检测到最新面板版本: ${target_ver}"
    else
        target_ver="$panel_ver"
        log_warn "未能查询最新 Release，回退使用内置版本: ${target_ver}"
    fi

    local tmpdir
    tmpdir="$(make_temp_dir "nft-panel")"
    local base_url="https://github.com/${GITHUB_REPO}/releases/download/${target_ver}"
    local archive_path="${tmpdir}/${p_file}"
    local sha_path="${tmpdir}/SHA256SUMS"

    log_info "下载面板 ${target_ver}: ${base_url}/${p_file}"
    fetch_url "${base_url}/${p_file}" "$archive_path" 300

    # 校验 SHA256SUMS（官方 Release 附带时强制校验）
    if [[ -n "${PANEL_SHA256:-}" ]]; then
        verify_sha256 "$archive_path" "$PANEL_SHA256"
    elif fetch_url "${base_url}/SHA256SUMS" "$sha_path" 30 2>/dev/null; then
        verify_sha256 "$archive_path" "$sha_path"
    else
        log_warn "Release ${target_ver} 未提供 SHA256SUMS 文件，正在执行 tar/ELF 完整性检查..."
    fi

    extract_panel_binary "$archive_path" "$dest_bin" || return 1
    RESOLVED_PANEL_VER="$target_ver"
    return 0
}

# --- 面板管理 ---
panel_management() {
    while true; do
        clear
        echo "=== nftables 面板管理 ==="
        printf '面板状态: %b\n' "$(get_panel_status)"
        echo "================================="
        echo "  1. 安装面板"
        echo "  2. 启动面板"
        echo "  3. 停止面板"
        echo "  4. 卸载面板"
        echo "  5. 更新面板"
        echo "  0. 返回上级"
        local pc=""
        read -r -p "选择: " pc
        case "$pc" in
            1) install_panel ;;
            2) systemctl start nft-panel && log_ok "面板已启动" || log_err "启动失败" ;;
            3) systemctl stop nft-panel && log_ok "面板已停止" || log_err "停止失败" ;;
            4) uninstall_panel ;;
            5) update_panel ;;
            0) break ;;
            *) log_warn "无效选择" ;;
        esac
        read -r -p "按回车继续..." _
    done
}

_write_panel_config_locked() {
    local init_pass="$1"
    if [[ -f "${PANEL_DIR}/config.toml" ]]; then
        return 0
    fi
    local tmp_cfg
    tmp_cfg="$(mktemp "${PANEL_DIR}/.config.toml.XXXXXX")"
    cat > "$tmp_cfg" <<CFGEOF
# nftables 转发面板配置（由 nft-forward.sh v${sh_ver} 自动生成）

[auth]
# 首次运行后会自动转为 bcrypt 哈希并清空明文 password
password = "${init_pass}"

[server]
port = 3456

[https]
enabled = false
cert_file = "./certificate/cert.pem"
key_file = "./certificate/private.key"

[nftables]
config_path = "${NFT_CONF}"
rules_path = "${RULES_FILE}"

[realm]
config_path = "/etc/realm/config.toml"
rules_path = "${REALM_RULES_FILE}"

[telegram]
enabled = false
bot_token = ""
chat_id = ""
daily_report = false
report_time = "08:00"
alert_quota = false
alert_gfw = false

[session]
# 首次运行自动生成 64 位随机密钥

[metrics]
# 首次运行自动生成随机 Bearer Token
CFGEOF
    chown root:root "$tmp_cfg"
    chmod 600 "$tmp_cfg"
    mv -f "$tmp_cfg" "${PANEL_DIR}/config.toml"
}

install_panel() {
    check_dependencies
    mkdir -p "$PANEL_DIR" "$NFT_DIR"
    chmod 700 "$NFT_DIR"

    local tmp_bin
    tmp_bin="$(mktemp "${PANEL_DIR}/.nft_panel.new.XXXXXX")"
    RESOLVED_PANEL_VER="$panel_ver"
    if ! download_panel_release "$tmp_bin"; then
        rm -f -- "$tmp_bin"
        return 1
    fi
    mv -f "$tmp_bin" "$PANEL_BIN"

    local init_pass=""
    if [[ ! -f "${PANEL_DIR}/config.toml" ]]; then
        init_pass="$(gen_random_secret 16)"
        with_file_lock "${PANEL_DIR}/config.toml" _write_panel_config_locked "$init_pass"
    fi

    cat > "$PANEL_SERVICE" <<EOF
[Unit]
Description=nftables Forward Web Panel
After=network.target network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${PANEL_DIR}
ExecStart=${PANEL_BIN}
Restart=on-failure
RestartSec=5s
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    if systemd_reload_and_start nft-panel.service 5; then
        log_ok "面板 (${RESOLVED_PANEL_VER}) 安装并启动成功！"
        if [[ -n "$init_pass" ]]; then
            echo "================================================"
            printf '  %b初始面板密码（仅显示一次，请妥善保存）: %s%b\n' "$YELLOW" "$init_pass" "$PLAIN"
            echo "  默认地址: http://<服务器IP>:3456（建议尽快启用 HTTPS）"
            echo "================================================"
        fi
    else
        log_err "面板启动失败，请检查: journalctl -u nft-panel -n 30 --no-pager"
        return 1
    fi
}

uninstall_panel() {
    systemctl stop nft-panel 2>/dev/null || true
    systemctl disable nft-panel 2>/dev/null || true
    rm -f -- "$PANEL_SERVICE"
    systemctl daemon-reload
    rm -rf -- "$PANEL_DIR"
    [[ -d "/root/nft-forward" ]] && rmdir /root/nft-forward 2>/dev/null || true
    log_ok "面板已卸载"
}

update_panel() {
    if [[ ! -f "$PANEL_BIN" ]]; then
        log_err "面板未安装，请先安装"
        return 1
    fi

    local tmp_bin
    tmp_bin="$(mktemp "${PANEL_DIR}/.nft_panel.new.XXXXXX")"
    RESOLVED_PANEL_VER="$panel_ver"
    if ! download_panel_release "$tmp_bin"; then
        rm -f -- "$tmp_bin"
        return 1
    fi

    log_info "停止旧版面板并备份二进制..."
    systemctl stop nft-panel 2>/dev/null || true
    cp -p "$PANEL_BIN" "${PANEL_BIN}.bak"
    mv -f "$tmp_bin" "$PANEL_BIN"

    if systemd_reload_and_start nft-panel.service 5; then
        rm -f -- "${PANEL_BIN}.bak"
        log_ok "面板已更新到 ${RESOLVED_PANEL_VER} 并启动成功！"
    else
        log_err "新版面板启动失败，正在自动回滚..."
        mv -f "${PANEL_BIN}.bak" "$PANEL_BIN"
        systemctl start nft-panel 2>/dev/null || true
        log_warn "已回滚到旧版本，请查看日志: journalctl -u nft-panel -n 20 --no-pager"
        return 1
    fi
}

# --- 脚本原子自更新（更新实际路径 $SELF_PATH 而非 CWD） ---
Update_Shell() {
    local url="https://raw.githubusercontent.com/${GITHUB_REPO}/main/nft-forward.sh"
    local tmpdir
    tmpdir="$(make_temp_dir "self-update")"
    local new_file="${tmpdir}/nft-forward.sh"

    if ! fetch_url "$url" "$new_file" 60; then
        log_err "拉取远程脚本失败，请检查网络连接"
        return 1
    fi
    if ! bash -n "$new_file"; then
        log_err "下载的远程脚本语法检查失败，已中止更新"
        return 1
    fi

    local new_ver
    new_ver="$(awk -F'"' '/^sh_ver="/ {print $2; exit}' "$new_file")"
    if [[ -z "$new_ver" ]]; then
        log_err "无法解析远程脚本版本号"
        return 1
    fi
    if [[ "$new_ver" == "$sh_ver" ]]; then
        log_ok "当前已是最新版本 v${sh_ver}"
        return 0
    fi

    local yn=""
    read -r -p "发现新版本 v${new_ver}（当前 v${sh_ver}），是否更新? [y/N]: " yn
    if [[ "$yn" =~ ^[Yy]$ ]]; then
        # 同步更新 lib/common.sh（若存在本地 lib 目录）
        if [[ -d "${SCRIPT_DIR}/lib" ]]; then
            local new_lib="${tmpdir}/common.sh"
            if fetch_url "https://raw.githubusercontent.com/${GITHUB_REPO}/main/lib/common.sh" "$new_lib" 60 \
                && bash -n "$new_lib"; then
                install -m 644 "$new_lib" "${SCRIPT_DIR}/lib/common.sh"
            fi
        fi
        # 在目标同目录创建临时文件并原子替换 $SELF_PATH
        local target_dir
        target_dir="$(dirname "$SELF_PATH")"
        local staged
        staged="$(mktemp "${target_dir}/.nft-forward.sh.XXXXXX")"
        cp -p "$new_file" "$staged"
        chmod 755 "$staged"
        mv -f "$staged" "$SELF_PATH"
        log_ok "已更新到 v${new_ver} (${SELF_PATH})，请重新运行脚本。"
        exit 0
    fi
}

_init_realm_config_locked() {
    if [[ ! -f /etc/realm/config.toml ]]; then
        local tmp_realm
        tmp_realm="$(mktemp /etc/realm/.config.toml.XXXXXX)"
        cat > "$tmp_realm" <<'EOF'
[network]
no_tcp = false
use_udp = true
EOF
        chmod 644 "$tmp_realm"
        mv -f "$tmp_realm" /etc/realm/config.toml
    fi
}

# --- 安装 Realm 转发 ---
install_realm() {
    log_info "开始部署 Realm 转发服务..."
    mkdir -p /etc/realm
    chmod 755 /etc/realm

    local arch
    arch="$(detect_arch)"
    local r_file=""
    case "$arch" in
        amd64) r_file="realm-x86_64-unknown-linux-musl.tar.gz" ;;
        arm64) r_file="realm-aarch64-unknown-linux-musl.tar.gz" ;;
        *)
            log_err "Realm 暂不支持当前架构: ${arch}"
            return 1
            ;;
    esac

    local realm_ver="${REALM_VERSION:-}"
    if [[ -z "$realm_ver" ]]; then
        realm_ver="$(github_latest_tag "zhboner/realm")" || {
            log_err "无法获取 Realm 最新版本，请检查网络或设置 REALM_VERSION"
            return 1
        }
    fi
    log_ok "Realm 目标版本: ${realm_ver}"

    local tmpdir
    tmpdir="$(make_temp_dir "realm-install")"
    local base_url="https://github.com/zhboner/realm/releases/download/${realm_ver}"
    local archive_path="${tmpdir}/${r_file}"
    local sha_path="${tmpdir}/${r_file}.sha256"

    log_info "下载 Realm (${base_url}/${r_file})..."
    fetch_url "${base_url}/${r_file}" "$archive_path" 300

    if [[ -n "${REALM_SHA256:-}" ]]; then
        verify_sha256 "$archive_path" "$REALM_SHA256"
    elif fetch_url "${base_url}/${r_file}.sha256" "$sha_path" 30 2>/dev/null; then
        verify_sha256 "$archive_path" "$sha_path"
    else
        log_warn "Realm ${realm_ver} 未提供独立 .sha256，正在执行 ELF 与 --version 自检..."
    fi

    tar -xzf "$archive_path" -C "$tmpdir" --no-same-owner realm
    if [[ ! -f "${tmpdir}/realm" ]] || [[ "$(od -An -N4 -tx1 "${tmpdir}/realm" | tr -d ' \n')" != "7f454c46" ]]; then
        log_err "解压后的 realm 二进制无效"
        return 1
    fi

    install -m 755 "${tmpdir}/realm" /usr/local/bin/realm
    log_ok "Realm 版本: $(/usr/local/bin/realm --version 2>/dev/null || echo '未知')"

    with_file_lock /etc/realm/config.toml _init_realm_config_locked

    cat > /etc/systemd/system/realm.service <<'EOF'
[Unit]
Description=Realm Port Forwarding Service
After=network.target network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/realm -c /etc/realm/config.toml
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF

    if systemd_reload_and_start realm.service 5; then
        log_ok "Realm 部署完成，服务已启动！"
    else
        log_err "Realm 启动失败，请检查: journalctl -u realm -n 30 --no-pager"
        return 1
    fi
}

# --- 主菜单 ---
show_menu() {
    clear
    echo "################################################"
    echo "#    nftables & Realm 端口转发脚本 (v${sh_ver})  #"
    echo "################################################"
    printf ' nftables 状态: %b\n' "$(get_nft_status)"
    printf ' Realm 状态:    %b\n' "$(get_realm_status)"
    printf ' 面板 状态:     %b\n' "$(get_panel_status)"
    echo "------------------------------------------------"
    echo "  1. 安装 / 重置 nftables 转发"
    echo "  2. 安装 / 重置 Realm 转发"
    echo "  3. 卸载转发配置"
    echo "------------------------------------------------"
    echo "  4. 安装 Caddy HTTPS 代理"
    echo "  5. 安装 Xray Reality"
    echo "  6. 安装 Shadowsocks Rust"
    echo "  7. 查看当前转发配置"
    echo "  8. 查看已部署节点"
    echo "------------------------------------------------"
    echo "  9. 启动 nftables 转发"
    echo "  10. 停止 nftables 转发"
    echo "  11. 重载 nftables 转发"
    echo "------------------------------------------------"
    echo "  12. 更新脚本"
    echo "  13. 面板管理"
    echo "  0. 退出脚本"
    echo "################################################"
}

main() {
    require_root
    # 注意：进入菜单阶段不主动调用 init_env，避免只读查看或卸载时篡改宿主机配置

    while true; do
        show_menu
        local opt=""
        read -r -p "选择 [0-13]: " opt
        case "$opt" in
            1)  install_nftables || true ;;
            2)  install_realm || true ;;
            3)  uninstall_nftables || true ;;
            4)  run_proxy_script "https.sh" || true ;;
            5)  run_proxy_script "reality.sh" || true ;;
            6)  run_proxy_script "ss-rust.sh" || true ;;
            7)  view_rules || true ;;
            8)  view_nodes || true ;;
            9)  start_service || true ;;
            10) stop_service || true ;;
            11) restart_service || true ;;
            12) Update_Shell || true ;;
            13) panel_management || true ;;
            0)  exit 0 ;;
            *)  log_warn "无效选择" ;;
        esac
        [[ "$opt" != "0" ]] && read -r -p "按回车返回..." _
    done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
