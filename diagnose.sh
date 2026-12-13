#!/usr/bin/env bash
# ============================================================
#  nftables 端口转发诊断脚本（并发安全加固版）
#  用法: bash diagnose.sh [--trace]
#    --trace  可选开启 traceroute 路由跳数探测（默认关闭以避免慢速阻塞）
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

RULES_FILE="/root/.nft-forward/rules.json"
NFT_CONF="/etc/nftables.d/nft-forward.nft"
ENABLE_TRACE="false"

for arg in "$@"; do
    case "$arg" in
        --trace) ENABLE_TRACE="true" ;;
        -h|--help)
            echo "用法: bash diagnose.sh [--trace]"
            echo "  --trace  启用 traceroute 跳数检测（默认跳过以加速诊断）"
            exit 0
            ;;
        *)
            log_warn "忽略未知参数: $arg"
            ;;
    esac
done

pass() { printf '  %b✔ %s%b\n' "$GREEN" "$1" "$PLAIN"; }
fail() { printf '  %b✘ %s%b\n' "$RED" "$1" "$PLAIN"; }
warn() { printf '  %b⚠ %s%b\n' "$YELLOW" "$1" "$PLAIN"; }
info() { printf '  %bℹ %s%b\n' "$CYAN" "$1" "$PLAIN"; }

# 单个目标的安全探活函数（零 bash -c 字符串拼接，严格白名单校验）
probe_single_target() {
    local target="$1"
    local rport="$2"
    local lports="$3"
    local trace_flag="$4"

    printf '  %b--- 目标 %s:%s (本机端口: %s) ---%b\n' "$CYAN" "$target" "$rport" "$lports" "$PLAIN"

    local clean_addr="${target#[}"
    clean_addr="${clean_addr%]}"

    if ! validate_address "$clean_addr" || ! validate_port "$rport"; then
        fail "规则包含非法目标地址或端口（已拒绝执行探活）: '${clean_addr}:${rport}'"
        return 0
    fi

    # Ping 测试（按 IPv4/IPv6 选择对应标志）
    local ping_ok="false"
    if is_ipv6 "$clean_addr"; then
        if ping -6 -c 1 -W 2 -- "$clean_addr" >/dev/null 2>&1; then
            ping_ok="true"
        fi
    else
        if ping -c 1 -W 2 -- "$clean_addr" >/dev/null 2>&1; then
            ping_ok="true"
        fi
    fi
    if [[ "$ping_ok" == "true" ]]; then
        pass "Ping ${clean_addr} 成功"
    else
        warn "Ping ${clean_addr} 失败（可能禁 ping，不一定影响转发）"
    fi

    # TCP 连通性测试（数组参数调用 nc 或位置参数传递，杜绝命令注入）
    local tcp_ok="false"
    if command_exists nc; then
        if nc -z -w 3 -- "$clean_addr" "$rport" >/dev/null 2>&1; then
            tcp_ok="true"
        fi
    elif command_exists timeout; then
        if timeout 3 bash -c 'exec 3<>"/dev/tcp/$1/$2" && exec 3>&-' _ "$clean_addr" "$rport" >/dev/null 2>&1; then
            tcp_ok="true"
        fi
    else
        warn "系统缺少 nc 与 timeout，跳过 TCP 端口连通性测试"
        return 0
    fi

    if [[ "$tcp_ok" == "true" ]]; then
        pass "TCP 连接 ${clean_addr}:${rport} 成功"
    else
        fail "TCP 连接 ${clean_addr}:${rport} 失败 ← 落地机端口可能未开放或被防火墙拦截"
    fi

    # 可选 Traceroute（仅在 --trace 下开启，且单探针短超时）
    if [[ "$trace_flag" == "true" ]] && command_exists traceroute; then
        local -a tr_args=(-n -q 1 -m 15 -w 1)
        is_ipv6 "$clean_addr" && tr_args=(-6 "${tr_args[@]}")
        local hops
        hops="$(traceroute "${tr_args[@]}" -- "$clean_addr" 2>/dev/null | tail -n 1 | awk '{print $1}')"
        info "到 ${clean_addr} 的路由跳数: ${hops:-未知}"
    fi
}

echo ""
echo "================================================"
echo "   nftables 端口转发诊断工具"
echo "================================================"
echo ""

# ========== 1. 基础环境 ==========
printf '%b[1/7] 基础环境检测%b\n' "$CYAN" "$PLAIN"
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    pass "Root 权限"
else
    fail "未使用 Root 权限运行，部分检测可能不准确"
fi
if [[ -f /etc/os-release ]]; then
    # shellcheck source=/dev/null
    . /etc/os-release
    info "系统: ${PRETTY_NAME:-unknown}"
fi

# ========== 2. 内核转发与关键网络参数 ==========
echo ""
printf '%b[2/7] 内核转发与 Conntrack 检测%b\n' "$CYAN" "$PLAIN"

ipv4_fwd="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || true)"
ipv6_fwd="$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || true)"

if [[ "$ipv4_fwd" == "1" ]]; then
    pass "IPv4 转发已开启 (net.ipv4.ip_forward = 1)"
else
    fail "IPv4 转发未开启 (net.ipv4.ip_forward = ${ipv4_fwd:-未知})"
    printf '    %b修复: echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-nft-forward.conf && sysctl --system%b\n' "$YELLOW" "$PLAIN"
fi

if [[ "$ipv6_fwd" == "1" ]]; then
    pass "IPv6 转发已开启 (net.ipv6.conf.all.forwarding = 1)"
    # 检查默认 IPv6 出口网卡 accept_ra，防止 SLAAC 失联
    wan6_if="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
    if [[ -n "$wan6_if" ]]; then
        ra_val="$(sysctl -n "net.ipv6.conf.${wan6_if}.accept_ra" 2>/dev/null || true)"
        if [[ "$ra_val" == "2" ]]; then
            pass "IPv6 默认网卡 ${wan6_if} accept_ra = 2 (SLAAC 路由受保护)"
        else
            warn "IPv6 默认网卡 ${wan6_if} accept_ra = ${ra_val:-未知}（若使用 SLAAC 建议设为 2 防止开启转发后 IPv6 失联）"
        fi
    fi
else
    warn "IPv6 转发未开启（如无 IPv6 规则可忽略）"
fi

# Conntrack 表容量使用率检测
ct_count="$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || true)"
ct_max="$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || true)"
if [[ "$ct_count" =~ ^[0-9]+$ && "$ct_max" =~ ^[0-9]+$ ]] && (( ct_max > 0 )); then
    ct_pct=$(( ct_count * 100 / ct_max ))
    if (( ct_pct >= 80 )); then
        fail "Conntrack 表接近满载: ${ct_count} / ${ct_max} (${ct_pct}%) ← 高概率静默丢包！"
    elif (( ct_max < 131072 )); then
        warn "Conntrack 上限偏低: ${ct_count} / ${ct_max} (${ct_pct}%)，建议调大 nf_conntrack_max"
    else
        pass "Conntrack 状态正常: ${ct_count} / ${ct_max} (${ct_pct}%)"
    fi
else
    info "未读取到 nf_conntrack 统计（可能尚未加载 nf_conntrack 模块）"
fi

# ========== 3. nftables 表与链状态 ==========
echo ""
printf '%b[3/7] nftables 规则表与服务状态%b\n' "$CYAN" "$PLAIN"

if [[ -f "$NFT_CONF" ]]; then
    pass "独立配置文件存在: ${NFT_CONF}"
    if [[ -f /etc/nftables.conf ]] && grep -qE 'include\s+"/etc/nftables\.d/\*\.nft"' /etc/nftables.conf 2>/dev/null; then
        pass "/etc/nftables.conf 已正确引入 /etc/nftables.d/*.nft"
    else
        warn "/etc/nftables.conf 未检测到 include \"/etc/nftables.d/*.nft\"，重启系统后规则可能未自动加载"
    fi
else
    warn "独立配置文件不存在: ${NFT_CONF}（可能仍在使用旧版 /etc/nftables.conf）"
fi

if nft list table inet nft_forward >/dev/null 2>&1; then
    pass "inet nft_forward 表已加载"
    for ch in prerouting forward postrouting; do
        if nft list chain inet nft_forward "$ch" >/dev/null 2>&1; then
            pass "${ch} 链存在"
        else
            fail "${ch} 链不存在"
        fi
    done
else
    fail "inet nft_forward 表未加载，规则未生效"
    printf '    %b修复: nft -f %s%b\n' "$YELLOW" "$NFT_CONF" "$PLAIN"
fi

# ========== 4. 规则匹配检测 ==========
echo ""
printf '%b[4/7] 转发规则一致性检测%b\n' "$CYAN" "$PLAIN"

total_rules=0
enabled_rules=0
disabled_rules=0
if [[ -f "$RULES_FILE" ]]; then
    if command_exists jq; then
        total_rules="$(jq 'length' "$RULES_FILE" 2>/dev/null || echo 0)"
        enabled_rules="$(jq '[.[] | select(.enabled != false)] | length' "$RULES_FILE" 2>/dev/null || echo 0)"
        disabled_rules=$(( total_rules - enabled_rules ))
        if (( total_rules > 0 )); then
            pass "规则文件存在: 共 ${total_rules} 条（启用 ${enabled_rules}，禁用/封停 ${disabled_rules}）"
        else
            warn "规则文件存在但无规则"
        fi
    else
        warn "未安装 jq，无法解析 ${RULES_FILE}"
    fi
else
    fail "规则文件不存在: ${RULES_FILE}"
fi

nft_dnat_rules="$(nft list chain inet nft_forward prerouting 2>/dev/null | grep -c "dnat " || true)"
nft_fwd_counters="$(nft list chain inet nft_forward forward 2>/dev/null | grep -c 'comment "fwd_' || true)"
info "内核已加载 DNAT 规则: ${nft_dnat_rules} 条（每条启用规则对应 TCP+UDP 共 2 条）"
info "内核已加载 forward 计费规则: ${nft_fwd_counters} 条"

if (( enabled_rules > 0 && nft_dnat_rules == 0 )); then
    fail "存在 ${enabled_rules} 条启用规则但内核未加载任何 DNAT 规则"
    printf '    %b修复: nft -f %s%b\n' "$YELLOW" "$NFT_CONF" "$PLAIN"
fi
if (( enabled_rules > 0 && nft_fwd_counters == 0 )); then
    warn "forward 链缺少计费 counter 规则，流量统计可能不工作"
fi

# ========== 5. 本机端口占用检测（单次 ss TCP+UDP 快照） ==========
echo ""
printf '%b[5/7] 端口占用检测 (TCP + UDP)%b\n' "$CYAN" "$PLAIN"

if [[ -f "$RULES_FILE" ]] && command_exists jq; then
    ss_snapshot=""
    if command_exists ss; then
        ss_snapshot="$(ss -tulnpH 2>/dev/null || true)"
    fi

    while IFS= read -r lport; do
        [[ -z "$lport" ]] && continue
        occupied="$(printf '%s\n' "$ss_snapshot" | awk -v p=":${lport}" '$5 ~ (p "$") { print; exit }')"
        if [[ -n "$occupied" ]]; then
            # 零 grep -oP：用 sed 提取进程名
            proc_name="$(printf '%s\n' "$occupied" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')"
            proto="$(printf '%s\n' "$occupied" | awk '{print $1}')"
            fail "端口 ${lport} (${proto}) 被进程 [${proc_name:-未知}] 占用，可能导致转发冲突"
        else
            pass "端口 ${lport} 无本机进程占用（正常，NAT 转发无需监听）"
        fi
    done < <(jq -r '.[] | select(.enabled != false) | .local_port' "$RULES_FILE" 2>/dev/null || true)
fi

# ========== 6. 落地机并发连通性测试（去重 + 跳过禁用） ==========
echo ""
printf '%b[6/7] 落地机并发连通性测试%b\n' "$CYAN" "$PLAIN"

if [[ -f "$RULES_FILE" ]] && command_exists jq; then
    # 提醒域名规则缺少解析缓存
    while IFS=$'\x1f' read -r rid raddr; do
        [[ -z "$raddr" ]] && continue
        if ! validate_ipv4 "$raddr" && ! validate_ipv6 "$raddr"; then
            warn "规则 ${rid} 目标域名 '${raddr}' 尚无 last_resolved_ip 缓存，将直接测试域名连通性"
        fi
    done < <(jq -r '.[] | select(.enabled != false) | select((.last_resolved_ip // "") == "") | [.id, .remote_addr] | join("\u001f")' "$RULES_FILE" 2>/dev/null || true)

    # 按 (effective_target, remote_port) 去重并聚合关联的 local_port
    tmpdir="$(make_temp_dir "diag-probe")"
    idx=0
    pids=()
    max_jobs=16

    while IFS=$'\x1f' read -r eff_addr rport lports; do
        [[ -z "$eff_addr" || -z "$rport" ]] && continue
        idx=$((idx + 1))
        out_f="${tmpdir}/probe_${idx}.out"
        (
            probe_single_target "$eff_addr" "$rport" "$lports" "$ENABLE_TRACE" > "$out_f"
        ) &
        pids+=("$!")

        # 有界并发控制（最多 16 个并发探测）
        if (( ${#pids[@]} >= max_jobs )); then
            wait "${pids[0]}" || true
            pids=("${pids[@]:1}")
        fi
    done < <(
        jq -r '
            [.[] | select(.enabled != false) | {
                target: (if (.last_resolved_ip // "") != "" then .last_resolved_ip else .remote_addr end),
                rport: (.remote_port | tostring),
                lport: (.local_port | tostring)
            }]
            | group_by([.target, .rport])
            | .[]
            | [.[0].target, .[0].rport, ([.[].lport] | unique | join(","))]
            | join("\u001f")
        ' "$RULES_FILE" 2>/dev/null || true
    )

    # 等待所有剩余探测任务完成并按序输出结果
    for pid in "${pids[@]:-}"; do
        [[ -n "$pid" ]] && wait "$pid" || true
    done

    if (( idx == 0 )); then
        info "无启用的转发规则需要连通性探测"
    else
        for ((i = 1; i <= idx; i++)); do
            [[ -f "${tmpdir}/probe_${i}.out" ]] && cat "${tmpdir}/probe_${i}.out"
        done
    fi
else
    warn "无法读取规则文件，跳过连通性测试"
fi

# ========== 7. 防火墙与其他拦截检测 ==========
echo ""
printf '%b[7/7] 防火墙与其他拦截检测%b\n' "$CYAN" "$PLAIN"

# IPv4 iptables FORWARD 策略与放行检查
if command_exists iptables; then
    fw4_policy="$(iptables -L FORWARD -n 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="(policy"){gsub(/\)/,"",$(i+1)); print $(i+1); exit}}' || true)"
    if [[ "$fw4_policy" == "DROP" || "$fw4_policy" == "REJECT" ]]; then
        if iptables -C FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT 2>/dev/null \
            || iptables -C FORWARD -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null; then
            pass "IPv4 iptables FORWARD 默认策略为 ${fw4_policy}，但已配置本项目中转放行规则"
        else
            fail "IPv4 iptables FORWARD 默认策略为 ${fw4_policy} 且无放行规则（Docker 主机常见断流原因）"
            printf '    %b修复: iptables -I FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT%b\n' "$YELLOW" "$PLAIN"
        fi
    else
        pass "IPv4 iptables FORWARD 策略正常 (${fw4_policy:-ACCEPT})"
    fi
fi

# IPv6 ip6tables FORWARD 策略检查
if command_exists ip6tables; then
    fw6_policy="$(ip6tables -L FORWARD -n 2>/dev/null | awk 'NR==1 {for(i=1;i<=NF;i++) if($i=="(policy"){gsub(/\)/,"",$(i+1)); print $(i+1); exit}}' || true)"
    if [[ "$fw6_policy" == "DROP" || "$fw6_policy" == "REJECT" ]]; then
        if ip6tables -C FORWARD -m connmark --mark 0x00010000/0xffff0000 -j ACCEPT 2>/dev/null \
            || ip6tables -C FORWARD -m conntrack --ctstate DNAT -j ACCEPT 2>/dev/null; then
            pass "IPv6 ip6tables FORWARD 默认策略为 ${fw6_policy}，但已配置放行规则"
        else
            warn "IPv6 ip6tables FORWARD 默认策略为 ${fw6_policy} 且无放行规则（可能拦截 IPv6 转发）"
        fi
    else
        pass "IPv6 ip6tables FORWARD 策略正常 (${fw6_policy:-ACCEPT})"
    fi
fi

# 准确排除整个 table inet nft_forward { ... } 块后再检测其他 nftables 表的 drop/reject
other_drop="$(nft list ruleset 2>/dev/null | awk '
    /^table inet nft_forward \{/ { in_own = 1; depth = 1; next }
    in_own {
        for (i = 1; i <= length($0); i++) {
            ch = substr($0, i, 1)
            if (ch == "{") depth++
            else if (ch == "}") depth--
        }
        if (depth <= 0) in_own = 0
        next
    }
    tolower($0) ~ /(^|[[:space:]])(drop|reject|policy[[:space:]]+drop)([[:space:];]|$)/ && $0 !~ /^[[:space:]]*#/ { count++ }
    END { print count + 0 }
' || echo 0)"
if [[ "$other_drop" =~ ^[0-9]+$ ]] && (( other_drop > 0 )); then
    warn "其他 nftables 表中存在 ${other_drop} 条 drop/reject/policy drop 规则，请核对是否拦截转发流量"
else
    pass "其他 nftables 表未发现拦截规则"
fi

# firewalld
if command_exists systemctl && systemctl is-active --quiet firewalld 2>/dev/null; then
    warn "firewalld 正在运行，请确认其未拦截转发端口"
else
    pass "firewalld 未运行"
fi

# UFW（使用 ufw status 准确检测，避免 systemd RemainAfterExit=yes 误报）
if command_exists ufw && ufw status 2>/dev/null | grep -qi "Status: active"; then
    warn "ufw 处于激活状态，请确认 DEFAULT_FORWARD_POLICY 与目标端口已放行"
else
    pass "ufw 未激活"
fi

# ========== 汇总 ==========
echo ""
echo "================================================"
printf '%b诊断完成%b\n' "$CYAN" "$PLAIN"
echo "================================================"
echo ""
echo "常见问题排查优先级："
echo "  1. 内核转发 (ip_forward) 与 Conntrack 表是否满载"
echo "  2. 落地机端口是否开放（并发 TCP 测试）"
echo "  3. 中转机本机端口是否被其他进程占用 (TCP/UDP)"
echo "  4. iptables / ip6tables / firewalld / ufw 拦截策略"
echo "  5. 落地机防火墙与 IPv6 accept_ra 配置"
echo ""
