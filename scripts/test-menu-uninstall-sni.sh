#!/usr/bin/env bash
# ============================================================
#  隔离环境综合测试：nftables/Realm 独立卸载、双引擎菜单与状态、
#  双向端口冲突、REALITY SNI 选择与检测、配置一致性与节点回归。
#  全部运行在 mktemp -d + mock 命令 PATH 中，绝不触碰宿主机服务/防火墙。
# ============================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TMP_ROOT"' EXIT

PASS=0
FAIL=0

pass() { printf '[PASS] %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf '[FAIL] %s: %s\n' "$1" "$2" >&2; FAIL=$((FAIL + 1)); }

assert_eq() {
    local name="$1" expected="$2" actual="$3"
    if [[ "$expected" == "$actual" ]]; then
        pass "$name"
    else
        fail "$name" "expected=$(printf '%q' "$expected") actual=$(printf '%q' "$actual")"
    fi
}

assert_contains() {
    local name="$1" haystack="$2" needle="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        pass "$name"
    else
        fail "$name" "missing substring '$needle'"
    fi
}

assert_not_contains() {
    local name="$1" haystack="$2" needle="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        pass "$name"
    else
        fail "$name" "unexpected substring '$needle'"
    fi
}

assert_file_exists() {
    if [[ -f "$2" ]]; then pass "$1"; else fail "$1" "file missing: $2"; fi
}

assert_file_missing() {
    if [[ ! -f "$2" ]]; then pass "$1"; else fail "$1" "file should not exist: $2"; fi
}

# 创建轻量 mock 命令目录（不含真实 systemctl / nft / curl / openssl）
MOCK_BIN="${TMP_ROOT}/mock-bin"
MOCK_STATE="${TMP_ROOT}/mock-state"
MOCK_LOG="${MOCK_STATE}/cmd.log"
mkdir -p "$MOCK_BIN" "$MOCK_STATE"
: > "$MOCK_LOG"

# 如本机无 jq（如 Windows Git Bash），用 Python 3 提供最小测试适配（仅限本隔离测试临时 PATH）
if ! command -v jq >/dev/null 2>&1; then
    cat > "${MOCK_BIN}/jq" <<'PYJQ'
#!/usr/bin/env python3
import json, re, sys

args = sys.argv[1:]
raw = False
null_input = False
check_exit = False
slurpfiles = {}
vars_map = {}
vars_json = {}

i = 0
prog = None
files = []
while i < len(args):
    a = args[i]
    if a == "-r":
        raw = True
    elif a == "-rn":
        raw = True
        null_input = True
    elif a == "-n":
        null_input = True
    elif a == "-e":
        check_exit = True
    elif a == "--slurpfile":
        k, p = args[i + 1], args[i + 2]
        if p.startswith("/") and sys.platform == "win32":
            import subprocess
            p = subprocess.check_output(["cygpath", "-w", p], text=True).strip()
        with open(p, "r", encoding="utf-8") as f:
            slurpfiles[k] = [json.load(f)]
        i += 2
    elif a == "--arg":
        vars_map[args[i + 1]] = args[i + 2]
        i += 2
    elif a == "--argjson":
        vars_json[args[i + 1]] = json.loads(args[i + 2])
        i += 2
    elif prog is None:
        prog = a
    else:
        files.append(a)
    i += 1

def read_data():
    if null_input:
        return None
    if files:
        fp = files[0]
        if fp.startswith("/") and sys.platform == "win32":
            import subprocess
            fp = subprocess.check_output(["cygpath", "-w", fp], text=True).strip()
        with open(fp, "r", encoding="utf-8") as f:
            return json.load(f)
    return json.load(sys.stdin)

def emit(val):
    if isinstance(val, str):
        print(val if raw else json.dumps(val, ensure_ascii=False))
    elif isinstance(val, bool):
        print("true" if val else "false")
    elif val is None:
        print("null")
    else:
        print(json.dumps(val, ensure_ascii=False))

p = (prog or "").strip()

if p == 'type == "array"' or p == 'type=="array"':
    data = read_data()
    ok = isinstance(data, list)
    print("true" if ok else "false")
    if check_exit and not ok:
        raise SystemExit(1)
elif "select(.enabled != false)" in p:
    data = read_data()
    if isinstance(data, list):
        t = len(data)
        e = sum(1 for x in data if x.get("enabled", True) is not False)
        print(f"{t} {e} {t - e}")
    else:
        raise SystemExit(5)
elif "--slurpfile" in args and "index($p)" in p:
    def norm_port(v):
        s = str(v if v is not None else "")
        if s.isdigit():
            n = int(s)
            if 1 <= n <= 65535:
                return str(n)
        return None
    nft_arr = slurpfiles.get("nft", [[]])[0]
    rlm_arr = slurpfiles.get("realm", [[]])[0]
    nft_arr = nft_arr if isinstance(nft_arr, list) else []
    rlm_arr = rlm_arr if isinstance(rlm_arr, list) else []
    np = {norm_port(x.get("local_port")) for x in nft_arr} - {None}
    rp = {norm_port(x.get("listen_port")) for x in rlm_arr} - {None}
    for port in sorted(np & rp):
        print(port)
elif p == "length" or 'type=="array"thenlength' in p.replace(" ", ""):
    data = read_data()
    print(len(data) if isinstance(data, list) else 0)
elif p == ".":
    emit(read_data())
elif "serverNames[0]" in p:
    data = read_data()
    print(data["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"][0])
elif "join" in p and ".local_port" in p and ".group" in p:
    for x in read_data() or []:
        grp = str(x.get("group") or "").replace("\r", " ").replace("\n", " ").replace("\x1f", " ")
        note = str(x.get("note") or "").replace("\r", " ").replace("\n", " ").replace("\x1f", " ")
        sys.stdout.buffer.write(("\x1f".join([
            str(x.get("local_port", "")),
            str(x.get("remote_addr", "")),
            str(x.get("remote_port", "")),
            "false" if x.get("enabled") is False else "true",
            str(x.get("disabled_reason", "")),
            grp if grp else "-",
            note if note else "-",
        ]) + "\n").encode("utf-8"))
elif "join" in p and ".listen_port" in p and ".remote_addr" in p and ".note" not in p:
    for x in read_data() or []:
        sys.stdout.buffer.write(("\x1f".join([
            str(x.get("listen_port", "")),
            str(x.get("network") or "tcp+udp"),
            str(x.get("remote_addr", "")),
            str(x.get("remote_port", "")),
            "false" if x.get("enabled") is False else "true",
        ]) + "\n").encode("utf-8"))
elif "join" in p and ".listen_port" in p:
    for x in read_data() or []:
        note = str(x.get("note") or "").replace("\r", " ").replace("\n", " ").replace("\x1f", " ")
        sys.stdout.buffer.write(("\x1f".join([
            str(x.get("listen_port", "")),
            str(x.get("network") or "tcp+udp"),
            str(x.get("remote_addr", "")),
            str(x.get("remote_port", "")),
            "false" if x.get("enabled") is False else "true",
            note if note else "-",
        ]) + "\n").encode("utf-8"))
elif "join" in p and ".last_resolved_ip" in p and ".disabled_reason" in p:
    for x in read_data() or []:
        sys.stdout.buffer.write(("\x1f".join([
            str(x.get("local_port", "")),
            str(x.get("remote_addr", "")),
            "false" if x.get("enabled") is False else "true",
            str(x.get("disabled_reason", "")),
            str(x.get("last_resolved_ip", "")),
        ]) + "\n").encode("utf-8"))
elif "join" in p and ".last_resolved_ip" in p:
    for x in read_data() or []:
        note = str(x.get("note") or "").replace("\r", " ").replace("\n", " ").replace("\x1f", " ")
        sys.stdout.buffer.write(("\x1f".join([
            str(x.get("local_port", "")),
            str(x.get("remote_addr", "")),
            str(x.get("remote_port", "")),
            str(x.get("id", "")),
            note,
            "false" if x.get("enabled") is False else "true",
            str(x.get("last_resolved_ip", "")),
        ]) + "\n").encode("utf-8"))
elif "realitySettings" in p:
    obj = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": vars_json["port"],
            "protocol": "vless",
            "settings": {
                "clients": [{"id": vars_map["uuid"], "flow": "xtls-rprx-vision"}],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "show": False,
                    "dest": vars_map["dest"],
                    "xver": 0,
                    "serverNames": [vars_map["sni"]],
                    "privateKey": vars_map["priv"],
                    "minClientVer": "",
                    "maxClientVer": "",
                    "maxTimeDiff": 0,
                    "shortIds": [vars_map["sid"]],
                },
            },
        }],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "blocked"},
        ],
    }
    print(json.dumps(obj, ensure_ascii=False, indent=2))
elif '"配置参数"' in p and '"连接链接"' in p:
    obj = {
        "配置参数": {
            "代理模式": vars_map["mode"],
            "地址": vars_map["addr"],
            "端口": vars_json["port"],
            "UUID": vars_map["uuid"],
            "流控": vars_map["flow"],
            "传输协议": vars_map["network"],
            "公钥": vars_map["pbk"],
            "底层传输": vars_map["security"],
            "SNI": vars_map["sni"],
            "Short ID": vars_map["sid"],
            "指纹": vars_map["fp"],
            "spiderX": vars_map["spx"],
            "备注": vars_map.get("remark", ""),
        },
        "连接链接": vars_map["link"],
    }
    print(json.dumps(obj, ensure_ascii=False, indent=2))
elif "@uri" in p:
    import urllib.parse
    sys.stdout.write(urllib.parse.quote(vars_map.get("v", ""), safe=""))
elif "serverNames[0]" in p:
    data = read_data()
    print(data["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"][0])
elif "inbounds[0].port" in p:
    data = read_data()
    print(data["inbounds"][0]["port"])
elif "inbounds[0].settings.clients[0].id" in p:
    data = read_data()
    print(data["inbounds"][0]["settings"]["clients"][0]["id"])
elif '."连接链接"' in p:
    data = read_data()
    print(data.get("连接链接", ""))
elif '."配置参数"."公钥"' in p:
    data = read_data()
    print(data.get("配置参数", {}).get("公钥", ""))
elif '."配置参数"."地址"' in p:
    data = read_data()
    print(data.get("配置参数", {}).get("地址", ""))
elif '."配置参数"."备注"' in p:
    data = read_data()
    print(data.get("配置参数", {}).get("备注", ""))
elif ".remark // empty" in p:
    data = read_data()
    print(data.get("remark", ""))
elif ".server_port" in p:
    data = read_data()
    print(data.get("server_port", "N/A"))
elif ".password" in p:
    data = read_data()
    print(data.get("password", "N/A"))
elif ".method" in p:
    data = read_data()
    print(data.get("method", "N/A"))
elif ".domain" in p:
    data = read_data()
    print(data.get("domain", "N/A"))
elif ".username" in p:
    data = read_data()
    print(data.get("username", "N/A"))
elif ".client_line" in p:
    data = read_data()
    print(data.get("client_line", ""))
elif '{remark: $remark}' in p:
    print(json.dumps({"remark": vars_map["remark"]}, ensure_ascii=False))
else:
    raise SystemExit(f"mock jq unsupported query: {p}")
PYJQ
    chmod +x "${MOCK_BIN}/jq"
fi

# Mock flock（仅用于 Windows Git Bash 缺失 util-linux flock 时的隔离测试）
if ! command -v flock >/dev/null 2>&1; then
    cat > "${MOCK_BIN}/flock" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
    chmod +x "${MOCK_BIN}/flock"
fi

# Mock nft（通过 MOCK_STATE/nft_loaded 跟踪真实表加载/删除状态）
cat > "${MOCK_BIN}/nft" <<'EOF'
#!/usr/bin/env bash
printf 'nft %s\n' "$*" >> "$MOCK_LOG"
case "$1" in
    list)
        loaded="${MOCK_NFT_TABLE_LOADED:-0}"
        if [[ -f "${MOCK_STATE}/nft_loaded" ]]; then
            loaded="$(cat "${MOCK_STATE}/nft_loaded")"
        fi
        if [[ "$loaded" == "1" ]]; then
            echo "table inet nft_forward {}"
            exit 0
        fi
        exit 1
        ;;
    delete)
        if [[ "${MOCK_NFT_DELETE_FAIL:-0}" == "1" ]]; then
            echo "delete failed" >&2
            exit 1
        fi
        echo "0" > "${MOCK_STATE}/nft_loaded"
        exit 0
        ;;
    -c)
        exit 0
        ;;
    -f)
        if [[ "${MOCK_NFT_APPLY_FAIL:-0}" == "1" ]]; then
            echo "apply failed" >&2
            exit 1
        fi
        echo "1" > "${MOCK_STATE}/nft_loaded"
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
EOF
chmod +x "${MOCK_BIN}/nft"

# Mock systemctl（通过 MOCK_STATE/realm_active 跟踪 realm 真实启停状态）
cat > "${MOCK_BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "$MOCK_LOG"
action="${1:-}"
shift || true
case "$action" in
    is-active)
        [[ "${1:-}" == "--quiet" ]] && shift
        svc="${1:-}"
        svc="${svc%.service}"
        case "$svc" in
            realm)
                active="${MOCK_REALM_ACTIVE:-0}"
                if [[ -f "${MOCK_STATE}/realm_active" ]]; then
                    active="$(cat "${MOCK_STATE}/realm_active")"
                fi
                [[ "$active" == "1" ]] && exit 0 || exit 3
                ;;
            nft-panel) [[ "${MOCK_PANEL_ACTIVE:-0}" == "1" ]] && exit 0 || exit 3 ;;
            docker) [[ "${MOCK_DOCKER_ACTIVE:-0}" == "1" ]] && exit 0 || exit 3 ;;
            xray) [[ "${MOCK_XRAY_ACTIVE:-0}" == "1" ]] && exit 0 || exit 3 ;;
            *) exit 3 ;;
        esac
        ;;
    is-enabled)
        exit 0
        ;;
    stop)
        if [[ "${MOCK_SYSTEMCTL_STOP_FAIL:-0}" == "1" ]]; then
            exit 1
        fi
        svc="${1:-}"
        svc="${svc%.service}"
        if [[ "$svc" == "realm" ]]; then
            echo "0" > "${MOCK_STATE}/realm_active"
        fi
        exit 0
        ;;
    start|restart)
        svc="${1:-}"
        svc="${svc%.service}"
        if [[ "$svc" == "realm" ]]; then
            echo "1" > "${MOCK_STATE}/realm_active"
        fi
        exit 0
        ;;
    disable|enable|daemon-reload)
        exit 0
        ;;
    show)
        echo "nobody"
        exit 0
        ;;
    --version)
        echo "systemd 252"
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
EOF
chmod +x "${MOCK_BIN}/systemctl"

# Mock sha256sum（仅在 Windows Git Bash 缺失时用 Python 提供）
if ! command -v sha256sum >/dev/null 2>&1; then
    cat > "${MOCK_BIN}/sha256sum" <<'PYSHA'
#!/usr/bin/env python3
import hashlib, sys, subprocess
p = sys.argv[1]
if p.startswith("/") and sys.platform == "win32":
    p = subprocess.check_output(["cygpath", "-w", p], text=True).strip()
h = hashlib.sha256()
with open(p, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        h.update(chunk)
print(f"{h.hexdigest()}  {sys.argv[1]}")
PYSHA
    chmod +x "${MOCK_BIN}/sha256sum"
fi

# Mock od（确保 ELF 魔数检查稳定）
if ! command -v od >/dev/null 2>&1; then
    cat > "${MOCK_BIN}/od" <<'PYOD'
#!/usr/bin/env python3
import sys, subprocess
p = sys.argv[-1]
if p.startswith("/") and sys.platform == "win32":
    p = subprocess.check_output(["cygpath", "-w", p], text=True).strip()
with open(p, "rb") as f:
    b = f.read(4)
print(" ".join(f"{x:02x}" for x in b))
PYOD
    chmod +x "${MOCK_BIN}/od"
fi

# Mock sysctl / ip / iptables / ip6tables / getent / curl / openssl / xray
cat > "${MOCK_BIN}/sysctl" <<'EOF'
#!/usr/bin/env bash
printf 'sysctl %s\n' "$*" >> "$MOCK_LOG"
exit 0
EOF
cat > "${MOCK_BIN}/ip" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
cat > "${MOCK_BIN}/iptables" <<'EOF'
#!/usr/bin/env bash
printf 'iptables %s\n' "$*" >> "$MOCK_LOG"
exit 1
EOF
cat > "${MOCK_BIN}/ip6tables" <<'EOF'
#!/usr/bin/env bash
printf 'ip6tables %s\n' "$*" >> "$MOCK_LOG"
exit 1
EOF
cat > "${MOCK_BIN}/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_DNS_FAIL:-0}" == "1" ]]; then
    exit 2
fi
printf '203.0.113.10 STREAM %s\n' "${2:-}"
exit 0
EOF
cat > "${MOCK_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_CURL_MODE:-ok}" == "download_fail" ]]; then
    exit 22
elif [[ "${MOCK_CURL_MODE:-ok}" == "dns_fail" ]]; then
    exit 6
elif [[ "${MOCK_CURL_MODE:-ok}" == "timeout" ]]; then
    exit 28
elif [[ "${MOCK_CURL_MODE:-ok}" == "bad_cert" ]]; then
    printf '000|-|20|0||203.0.113.10\n'
    exit 60
elif [[ "${MOCK_CURL_MODE:-ok}" == "no_h2" ]]; then
    printf '200|1.1|0|0.055||203.0.113.10\n'
    exit 0
elif [[ "${MOCK_CURL_MODE:-ok}" == "split_conn" ]]; then
    # Strict --tlsv1.3 connection fails; fallback HTTP/2 succeeds (must NOT merge!)
    if [[ "$*" == *"--tlsv1.3"* ]]; then
        exit 35
    fi
    printf '200|2|0|0.060||203.0.113.10\n'
    exit 0
elif [[ "${MOCK_CURL_MODE:-ok}" == "no_tls13" ]]; then
    if [[ "$*" == *"--tlsv1.3"* ]]; then
        exit 35
    fi
    printf '200|1.1|0|0.120||203.0.113.10\n'
    exit 0
elif [[ "${MOCK_CURL_MODE:-ok}" == "redirect" ]]; then
    printf '301|2|0|0.085|https://www.example.com/intl|203.0.113.10\n'
    exit 0
else
    printf '200|2|0|0.042||203.0.113.10\n'
    exit 0
fi
EOF
cat > "${MOCK_BIN}/openssl" <<'EOF'
#!/usr/bin/env bash
if [[ "${MOCK_CURL_MODE:-ok}" == "no_tls13" ]]; then
    echo "Protocol  : TLSv1.2"
    echo "ALPN protocol: http/1.1"
    exit 0
fi
echo "Protocol  : TLSv1.3"
echo "ALPN protocol: h2"
exit 0
EOF
cat > "${MOCK_BIN}/xray" <<'EOF'
#!/usr/bin/env bash
printf 'xray %s\n' "$*" >> "$MOCK_LOG"
case "${1:-}" in
    run) exit 0 ;;
    version) echo "Xray 25.0.0-mock" ;;
    *) exit 0 ;;
esac
EOF
cat > "${MOCK_BIN}/clear" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "${MOCK_BIN}"/*

export PATH="${MOCK_BIN}:${PATH}"
export MOCK_STATE MOCK_LOG

# 创建隔离测试目录布局助手
setup_env() {
    local sub="$1"
    local base="${TMP_ROOT}/${sub}"
    rm -rf -- "$base"
    mkdir -p "$base/data" "$base/nftd" "$base/realm" "$base/systemd" "$base/bin" "$base/sysctl.d" "$base/panel"
    export NFT_DIR="${base}/data"
    export RULES_FILE="${NFT_DIR}/rules.json"
    export REALM_RULES_FILE="${NFT_DIR}/realm_rules.json"
    export NFT_UNINSTALLED_FLAG="${NFT_DIR}/.nft-uninstalled"
    export REALM_UNINSTALLED_FLAG="${NFT_DIR}/.realm-uninstalled"
    export NFT_CONF_DIR="${base}/nftd"
    export NFT_CONF="${NFT_CONF_DIR}/nft-forward.nft"
    export SYSTEM_NFT_CONF="${base}/nftables.conf"
    export SYSCTL_CONF="${base}/sysctl.conf"
    export SYSCTL_D_FILE="${base}/sysctl.d/99-nft-forward.conf"
    export REALM_BIN="${base}/bin/realm"
    export REALM_CONF_DIR="${base}/realm"
    export REALM_CONF="${REALM_CONF_DIR}/config.toml"
    export REALM_SERVICE="${base}/systemd/realm.service"
    export PANEL_DIR="${base}/panel"
    export PANEL_BIN="${PANEL_DIR}/nft_panel"
    export PANEL_SERVICE="${base}/systemd/nft-panel.service"
    : > "$MOCK_LOG"
    rm -f -- "${MOCK_STATE}/nft_loaded" "${MOCK_STATE}/realm_active"
    echo "base=$base" >/dev/null
}

# 载入 nft-forward.sh 函数（不会触发 main 或覆写 EXIT trap）
# shellcheck source=../nft-forward.sh
source "${REPO_ROOT}/nft-forward.sh"
trap 'cleanup_temp_dirs; rm -rf -- "$TMP_ROOT"' EXIT

# ============================================================
# 场景 1：两种引擎均未安装
# ============================================================
setup_env "case1_none"
export MOCK_NFT_TABLE_LOADED=0 MOCK_REALM_ACTIVE=0 MOCK_PANEL_ACTIVE=0
assert_contains "both uninstalled: nft status" "$(get_nft_status)" "未安装"
assert_contains "both uninstalled: realm status" "$(get_realm_status)" "未安装"
menu_out="$(show_menu)"
assert_contains "menu has 1. nftables 转发管理" "$menu_out" "1. nftables 转发管理"
assert_contains "menu has 2. Realm 转发管理" "$menu_out" "2. Realm 转发管理"
assert_contains "menu has 3. 查看全部转发配置" "$menu_out" "3. 查看全部转发配置"
assert_contains "menu has 4. 安装 Caddy HTTPS 代理" "$menu_out" "4. 安装 Caddy HTTPS 代理"
assert_contains "menu has 5. 安装 Xray REALITY" "$menu_out" "5. 安装 Xray REALITY"
assert_contains "menu has 6. 安装 Shadowsocks Rust" "$menu_out" "6. 安装 Shadowsocks Rust"
assert_contains "menu has 7. 查看已部署节点" "$menu_out" "7. 查看已部署节点"
assert_contains "menu has 8. Web 面板管理" "$menu_out" "8. Web 面板管理"
assert_contains "menu has 9. 更新脚本" "$menu_out" "9. 更新脚本"
assert_contains "menu has 0. 退出脚本" "$menu_out" "0. 退出脚本"

if start_nft_service >/dev/null 2>&1; then fail "uninstalled start_nft blocked" "should return non-zero"; else pass "uninstalled start_nft blocked"; fi
if start_realm_service >/dev/null 2>&1; then fail "uninstalled start_realm blocked" "should return non-zero"; else pass "uninstalled start_realm blocked"; fi
if restart_realm_service >/dev/null 2>&1; then fail "uninstalled restart_realm blocked" "should return non-zero"; else pass "uninstalled restart_realm blocked"; fi

# ============================================================
# 场景 2：仅安装 nftables + 启动/停止/重载
# ============================================================
setup_env "case2_nft_only"
export MOCK_NFT_TABLE_LOADED=1 MOCK_REALM_ACTIVE=0
printf '[{"id":"n1","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"group":"HK","note":"v4"},{"id":"n2","local_port":"2223","remote_addr":"5.6.7.8","remote_port":"443","enabled":false,"disabled_reason":"manual","note":"paused"}]\n' > "$RULES_FILE"
printf 'table inet nft_forward {}\n' > "$NFT_CONF"
nft_st="$(get_nft_status)"
assert_contains "nft only running" "$nft_st" "运行中"
assert_contains "nft only counts enabled/disabled" "$nft_st" "1启用/1禁用"
assert_contains "realm still uninstalled" "$(get_realm_status)" "未安装"

reload_nft_service >/dev/null 2>&1
assert_file_exists "nft reload rendered NFT_CONF" "$NFT_CONF"
assert_contains "nft reload renders paused_2223 drop" "$(cat "$NFT_CONF")" 'paused_2223'
assert_contains "nft reload renders fwd_2222:up" "$(cat "$NFT_CONF")" 'fwd_2222:up'
assert_contains "nft reload renders fwd_2222:down" "$(cat "$NFT_CONF")" 'fwd_2222:down'
assert_not_contains "nft reload never calls systemctl restart nftables" "$(cat "$MOCK_LOG")" "systemctl restart nftables"
assert_not_contains "nft reload never calls systemctl stop nftables" "$(cat "$MOCK_LOG")" "systemctl stop nftables"
stop_nft_service >/dev/null 2>&1
assert_contains "nft temp stop only deletes project table" "$(cat "$MOCK_LOG")" "nft delete table inet nft_forward"
assert_file_missing "temp stop does NOT write uninstalled marker" "$NFT_UNINSTALLED_FLAG"

# ============================================================
# 场景 3：仅安装 Realm + 启动/停止/重启（不支持 reload）
# ============================================================
setup_env "case3_realm_only"
export MOCK_NFT_TABLE_LOADED=0 MOCK_REALM_ACTIVE=1
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"
chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
printf '[network]\nno_tcp = false\n' > "$REALM_CONF"
printf '[{"id":"r1","listen_port":"3333","network":"tcp+udp","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"note":"relay"}]\n' > "$REALM_RULES_FILE"
rlm_st="$(get_realm_status)"
assert_contains "realm only running" "$rlm_st" "运行中"
assert_contains "realm only counts rules" "$rlm_st" "1启用/0禁用"
assert_contains "nft still uninstalled" "$(get_nft_status)" "未安装"
rst_out="$(restart_realm_service 2>&1)"
assert_contains "realm restart states no reload support" "$rst_out" "不支持 reload"
assert_contains "realm restart runs systemctl restart realm" "$(cat "$MOCK_LOG")" "systemctl restart realm"

# ============================================================
# 场景 4：双引擎共存 + 查看全部配置 + 跨引擎端口冲突检测
# ============================================================
setup_env "case4_both"
export MOCK_NFT_TABLE_LOADED=1 MOCK_REALM_ACTIVE=1 MOCK_DOCKER_ACTIVE=1
printf 'table inet nft_forward {}\n' > "$NFT_CONF"
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
printf '[network]\nno_tcp = false\n' > "$REALM_CONF"
printf '[{"id":"n1","local_port":"8080","remote_addr":"1.2.3.4","remote_port":"443","enabled":true,"group":"G1","note":"nft-ok"},{"id":"n2","local_port":"8082","remote_addr":"1.2.3.4","remote_port":"443","enabled":false,"disabled_reason":"manual","note":"nft-paused"}]\n' > "$RULES_FILE"
printf '[{"id":"r1","listen_port":"8080","network":"tcp","remote_addr":"5.6.7.8","remote_port":"443","enabled":true,"note":"conflict-port"}]\n' > "$REALM_RULES_FILE"
printf '{}\n' > "${NFT_DIR}/counter_snap.json"
printf '[]\n' > "${NFT_DIR}/traffic_hourly.json"
printf 'net.ipv4.ip_forward=1\n' > "$SYSCTL_CONF"
touch "${NFT_DIR}/.state-sysctl-ipv4"
touch "${NFT_DIR}/.state-systemd-enabled"
touch "$PANEL_BIN"

conflicts="$(check_cross_engine_port_conflicts)"
assert_eq "cross-engine conflict detects 8080" "8080" "$conflicts"
all_out="$(view_all_rules 2>&1)"
assert_contains "view_all shows nftables section" "$all_out" "[nftables 转发]"
assert_contains "view_all shows Realm section" "$all_out" "[Realm 转发]"
assert_contains "view_all distinguishes 手动暂停" "$all_out" "手动暂停"
assert_contains "view_all distinguishes 已启用" "$all_out" "已启用"
assert_contains "view_all warns conflict port" "$all_out" "8080"

# ============================================================
# 场景 5：卸载取消 & 单独卸载 nftables（保留 Realm 与共享目录，二次确认）
# ============================================================
printf 'n\n' | uninstall_nftables >/dev/null 2>&1
assert_file_exists "cancel nft uninstall keeps NFT_CONF" "$NFT_CONF"
assert_file_missing "cancel nft uninstall writes no marker" "$NFT_UNINSTALLED_FLAG"

# 卸载 nftables，默认保留规则数据 (y -> n)
printf 'y\nn\n' | uninstall_nftables >/dev/null 2>&1
assert_file_missing "nft uninstall removes NFT_CONF" "$NFT_CONF"
assert_file_exists "nft uninstall writes .nft-uninstalled" "$NFT_UNINSTALLED_FLAG"
assert_file_exists "nft uninstall keeps rules.json by default" "$RULES_FILE"
assert_file_exists "nft uninstall preserves realm_rules.json" "$REALM_RULES_FILE"
assert_file_exists "nft uninstall preserves realm config.toml" "$REALM_CONF"
assert_file_exists "nft uninstall preserves realm binary" "$REALM_BIN"
assert_file_exists "nft uninstall preserves realm service" "$REALM_SERVICE"
assert_file_exists "nft uninstall preserves panel binary" "$PANEL_BIN"
assert_contains "docker active protects sysctl ip_forward=1" "$(cat "$SYSCTL_CONF")" "ip_forward=1"
assert_not_contains "nft uninstall never calls systemctl stop nftables" "$(cat "$MOCK_LOG")" "systemctl stop nftables"

# 模拟重新创建 nft_conf，测试二次确认输错保留数据 vs 输入 DELETE 仅删 nft 数据
printf 'table inet nft_forward {}\n' > "$NFT_CONF"
rm -f -- "$NFT_UNINSTALLED_FLAG"
printf 'y\ny\nNOPE\n' | uninstall_nftables >/dev/null 2>&1
assert_file_exists "wrong 2nd confirm keeps rules.json" "$RULES_FILE"
assert_file_exists "wrong 2nd confirm keeps realm_rules.json" "$REALM_RULES_FILE"

printf 'table inet nft_forward {}\n' > "$NFT_CONF"
rm -f -- "$NFT_UNINSTALLED_FLAG"
printf 'y\ny\nDELETE\n' | uninstall_nftables >/dev/null 2>&1
assert_file_missing "DELETE removes rules.json" "$RULES_FILE"
assert_file_missing "DELETE removes counter_snap.json" "${NFT_DIR}/counter_snap.json"
assert_file_missing "DELETE removes traffic_hourly.json" "${NFT_DIR}/traffic_hourly.json"
assert_file_exists "DELETE keeps shared NFT_DIR" "$NFT_UNINSTALLED_FLAG"
assert_file_exists "DELETE preserves realm_rules.json" "$REALM_RULES_FILE"
assert_file_exists "DELETE preserves realm config.toml" "$REALM_CONF"
assert_file_exists "DELETE preserves realm binary" "$REALM_BIN"

# ============================================================
# 场景 6：单独卸载 Realm（保留 nftables 与共享目录，二次确认）
# ============================================================
setup_env "case6_uninstall_realm"
export MOCK_NFT_TABLE_LOADED=1 MOCK_REALM_ACTIVE=1
printf 'table inet nft_forward {}\n' > "$NFT_CONF"
printf '[{"id":"n1","local_port":"2222","remote_addr":"1.2.3.4","remote_port":"443","enabled":true}]\n' > "$RULES_FILE"
printf '[{"id":"r1","listen_port":"3333","network":"tcp","remote_addr":"5.6.7.8","remote_port":"443","enabled":true}]\n' > "$REALM_RULES_FILE"
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
printf '[network]\nno_tcp = false\n' > "$REALM_CONF"

printf 'n\n' | uninstall_realm >/dev/null 2>&1
assert_file_exists "cancel realm uninstall keeps binary" "$REALM_BIN"

printf 'y\ny\nWRONG\n' | uninstall_realm >/dev/null 2>&1
assert_file_missing "realm uninstall removes binary" "$REALM_BIN"
assert_file_missing "realm uninstall removes service" "$REALM_SERVICE"
assert_file_exists "realm uninstall writes .realm-uninstalled" "$REALM_UNINSTALLED_FLAG"
assert_file_exists "realm wrong 2nd confirm keeps realm_rules.json" "$REALM_RULES_FILE"
assert_file_exists "realm uninstall preserves nft rules.json" "$RULES_FILE"
assert_file_exists "realm uninstall preserves nft-forward.nft" "$NFT_CONF"

# 再测输入 DELETE 仅删 Realm 规则
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
rm -f -- "$REALM_UNINSTALLED_FLAG"
printf 'y\ny\nDELETE\n' | uninstall_realm >/dev/null 2>&1
assert_file_missing "realm DELETE removes realm_rules.json" "$REALM_RULES_FILE"
assert_file_exists "realm DELETE preserves nft rules.json" "$RULES_FILE"
assert_file_exists "realm DELETE preserves nft-forward.nft" "$NFT_CONF"
assert_file_exists "realm DELETE keeps shared dir marker" "$REALM_UNINSTALLED_FLAG"

# ============================================================
# 场景 7：REALITY SNI 选择、兼容性检测、超时与配置一致性（全隔离日志路径）
# ============================================================
(
    export LOG_FILE="${TMP_ROOT}/reality_test.log"
    export BACKUP_ROOT="${TMP_ROOT}/reality_backup"
    export XRAY_BIN="${MOCK_BIN}/xray"
    export XRAY_CONF="${TMP_ROOT}/xray-isolated/config.json"
    export XRAY_CLIENT_CONF="${TMP_ROOT}/xray-isolated/reclient.json"
    export SNI_INPUT_TIMEOUT=1 SNI_PROBE_TIMEOUT=2
    # shellcheck source=../reality.sh
    source "${REPO_ROOT}/reality.sh"
    [[ "$LOG_FILE" == "${TMP_ROOT}/"* ]] || { echo "FAIL LOG_FILE escaped TMP_ROOT: $LOG_FILE" >&2; exit 1; }

    # 7.1 回车与 EOF 默认 www.amazon.com
    printf '\n' | { select_reality_sni >/dev/null; [[ "$SERVER_SNI" == "www.amazon.com" ]]; } \
        || { echo "FAIL sni enter default" >&2; exit 1; }
    { select_reality_sni >/dev/null; [[ "$SERVER_SNI" == "www.amazon.com" ]]; } < /dev/null \
        || { echo "FAIL sni eof default" >&2; exit 1; }

    # 7.2 等待超时默认 www.amazon.com
    { sleep 2 | { select_reality_sni >/dev/null; [[ "$SERVER_SNI" == "www.amazon.com" ]]; }; } \
        || { echo "FAIL sni timeout default" >&2; exit 1; }

    # 7.3 编号选择（5 -> www.samsung.com，跳过检测）
    printf '5\nn\n' | { select_reality_sni >/dev/null; [[ "$SERVER_SNI" == "www.samsung.com" ]]; } \
        || { echo "FAIL sni index 5" >&2; exit 1; }

    # 7.4 自定义合法域名
    printf 'www.cloudflare.com\nn\n' | { select_reality_sni >/dev/null; [[ "$SERVER_SNI" == "www.cloudflare.com" ]]; } \
        || { echo "FAIL sni custom" >&2; exit 1; }

    # 7.5 无效编号、纯 IPv4/IPv6 与无效域名 -> 允许重新选择（最终选 2 -> aws.amazon.com）
    out_retry="$(printf '99\n203.0.113.10\n2001:db8::1\nbad domain!\n2\nn\n' | { select_reality_sni 2>&1; echo "CHOSEN=$SERVER_SNI"; })"
    [[ "$out_retry" == *"超出范围"* && "$out_retry" == *"无效"* && "$out_retry" == *"CHOSEN=aws.amazon.com"* ]] \
        || { echo "FAIL sni retry: $out_retry" >&2; exit 1; }

    # 7.6 兼容性检测：同连接通过场景（含免责提示）
    out_ok="$(MOCK_CURL_MODE=ok check_sni_compatibility "www.amazon.com" 2>&1)"
    [[ "$out_ok" == *"TLS 1.3"* && "$out_ok" == *"HTTP/2"* && "$out_ok" == *"有效"* && "$out_ok" == *"ms"* && "$out_ok" == *"不等同于 REALITY"* ]] \
        || { echo "FAIL sni probe ok: $out_ok" >&2; exit 1; }

    # 7.6b 跳转场景（显示 301 与跳转目标）
    out_redir="$(MOCK_CURL_MODE=redirect check_sni_compatibility "www.ebay.com" 2>&1)"
    [[ "$out_redir" == *"存在跳转"* && "$out_redir" == *"https://www.example.com/intl"* ]] \
        || { echo "FAIL sni probe redirect: $out_redir" >&2; exit 1; }

    # 7.7 兼容性检测：DNS 失败 / 超时 / 证书无效 / 非 TLS 1.3 / 缺 HTTP/2 / 拆分连接（严禁合并）/ 纯 IP
    for mode in dns_fail timeout bad_cert no_tls13 no_h2 split_conn; do
        if MOCK_CURL_MODE="$mode" MOCK_DNS_FAIL=$([[ "$mode" == "dns_fail" ]] && echo 1 || echo 0) check_sni_compatibility "www.ebay.com" >/dev/null 2>&1; then
            echo "FAIL sni probe mode $mode should fail" >&2
            exit 1
        fi
    done
    out_split="$(MOCK_CURL_MODE=split_conn check_sni_compatibility "www.ebay.com" 2>&1 || true)"
    [[ "$out_split" == *"不合并不同探测连接结果"* ]] || { echo "FAIL split_conn explanation missing: $out_split" >&2; exit 1; }
    for bad_ip in "203.0.113.10" "2001:db8::1" "999.999.999.999"; do
        if check_sni_compatibility "$bad_ip" >/dev/null 2>&1; then
            echo "FAIL pure IP $bad_ip should be rejected" >&2
            exit 1
        fi
    done

    # 7.8 检测失败后重新选择成功（选 3 -> 检测失败 -> Y 重选 -> 选 9 -> 跳过检测）
    out_reselect="$(printf '3\ny\nY\n9\nn\n' | MOCK_CURL_MODE=timeout LOG_FILE="${TMP_ROOT}/reality_test.log" SNI_INPUT_TIMEOUT=1 SNI_PROBE_TIMEOUT=2 bash -c 'source "$1"; select_reality_sni 2>&1; echo "CHOSEN=$SERVER_SNI"' _ "${REPO_ROOT}/reality.sh")"
    [[ "$out_reselect" == *"检测未通过"* && "$out_reselect" == *"CHOSEN=www.bing.com"* ]] \
        || { echo "FAIL sni reselect: $out_reselect" >&2; exit 1; }

    # 7.9 校验 9 个候选域名齐全
    [[ "${#REALITY_SNI_CANDIDATES[@]}" -eq 9 ]] || { echo "FAIL candidate count" >&2; exit 1; }
    for expected_sni in www.amazon.com aws.amazon.com www.ebay.com www.paypal.com www.samsung.com www.nvidia.com www.amd.com www.intel.com www.bing.com; do
        found=0
        for c in "${REALITY_SNI_CANDIDATES[@]}"; do [[ "$c" == "$expected_sni" ]] && found=1; done
        [[ "$found" -eq 1 ]] || { echo "FAIL missing candidate $expected_sni" >&2; exit 1; }
    done

    # 7.10 调用真实 configure_xray 与 generate_client_config（全部模拟值），验证 dest/serverNames/SNI/分享链接一致
    export MOCK_XRAY_ACTIVE=1
    # shellcheck disable=SC2034
    SERVER_IP="203.0.113.55"
    # shellcheck disable=SC2034
    PORT_NUMBER="443"
    # shellcheck disable=SC2034
    SERVER_SNI="www.nvidia.com"
    # shellcheck disable=SC2034
    UUID="00000000-0000-4000-8000-000000000001"
    # shellcheck disable=SC2034
    SHORT_ID="01020304"
    # shellcheck disable=SC2034
    RE_PRIVATE_KEY="TEST_PRIV_KEY_000000000000000000000000000000"
    # shellcheck disable=SC2034
    RE_PUBLIC_KEY="TEST_PUB_KEY_0000000000000000000000000000000"
    configure_xray >/dev/null 2>&1
    generate_client_config >/dev/null 2>&1
    [[ -f "$XRAY_CONF" && -f "$XRAY_CLIENT_CONF" ]] || { echo "FAIL xray/client configs missing" >&2; exit 1; }
    sni_in_srv="$(jq -r '.inbounds[0].streamSettings.realitySettings.serverNames[0]' "$XRAY_CONF")"
    [[ "$sni_in_srv" == "www.nvidia.com" ]] || { echo "FAIL server sni mismatch: $sni_in_srv" >&2; exit 1; }
    grep -q '"dest": "www.nvidia.com:443"' "$XRAY_CONF" || { echo "FAIL server dest mismatch" >&2; exit 1; }
    grep -q '"SNI": "www.nvidia.com"' "$XRAY_CLIENT_CONF" || { echo "FAIL client JSON SNI mismatch" >&2; exit 1; }
    link_val="$(jq -r '."连接链接" // empty' "$XRAY_CLIENT_CONF")"
    [[ "$link_val" == *"sni=www.nvidia.com"* ]] || { echo "FAIL share link sni mismatch: $link_val" >&2; exit 1; }
)
if [[ $? -eq 0 ]]; then
    pass "reality SNI defaults, EOF, timeout, index, custom, pure-IP reject, retry, single-conn probe (incl. no_h2/split_conn), 9 candidates & real configure_xray/generate_client_config consistency"
else
    fail "reality SNI suite" "subshell failed"
fi

# ============================================================
# 场景 8：代理菜单映射与 view_nodes 回归检查
# ============================================================
assert_contains "view_nodes hints menu 4/5/6" "$(type view_nodes)" "菜单 4/5/6"
assert_contains "view_nodes shows Xray Reality" "$(type view_nodes)" "[Xray Reality]"
assert_contains "view_nodes shows Shadowsocks Rust" "$(type view_nodes)" "[Shadowsocks Rust]"
assert_contains "view_nodes shows Caddy HTTPS" "$(type view_nodes)" "[Caddy HTTPS]"

# ============================================================
# 场景 9：Realm 安装负向测试（错误 SHA256、损坏包、非 ELF、下载失败）
# ============================================================
make_fake_realm_tar() {
    local out_tar="$1"
    local mode="$2"
    local stage="${TMP_ROOT}/realm-pkg-${mode}"
    rm -rf -- "$stage"
    mkdir -p "$stage"
    if [[ "$mode" == "valid_elf" ]]; then
        python3 - "$stage/realm" <<'PYELF'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"\x7fELF\x02\x01\x01\x00" + b"MOCK_REALM_BIN")
PYELF
    else
        printf '#!/bin/sh\necho not-elf\n' > "$stage/realm"
    fi
    chmod +x "$stage/realm"
    if [[ "$mode" == "corrupt_tar" ]]; then
        printf 'corrupted-not-a-tar' > "$out_tar"
    else
        tar -czf "$out_tar" -C "$stage" realm
    fi
}

setup_env "case9_realm_neg"
export MOCK_REALM_ACTIVE=0
printf 'uninstalled\n' > "$REALM_UNINSTALLED_FLAG"
printf 'EXISTING_REALM_SENTINEL\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
valid_tar="${TMP_ROOT}/realm-valid.tar.gz"
corrupt_tar="${TMP_ROOT}/realm-corrupt.tar.gz"
nonelf_tar="${TMP_ROOT}/realm-nonelf.tar.gz"
make_fake_realm_tar "$valid_tar" "valid_elf"
make_fake_realm_tar "$corrupt_tar" "corrupt_tar"
make_fake_realm_tar "$nonelf_tar" "non_elf"

# 9.1 错误 SHA256（含 || true 调用上下文，不依赖 set -e）
bad_sha="0000000000000000000000000000000000000000000000000000000000000000"
rc_badsha=0
REALM_FORCE_REINSTALL=1 REALM_ARCHIVE="$valid_tar" REALM_SHA256="$bad_sha" install_realm >/dev/null 2>&1 || rc_badsha=$?
assert_eq "realm bad sha256 returns non-zero" "1" "$([[ "$rc_badsha" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "realm bad sha256 keeps existing binary" "EXISTING_REALM_SENTINEL" "$(cat "$REALM_BIN")"
assert_file_exists "realm bad sha256 keeps uninstalled marker" "$REALM_UNINSTALLED_FLAG"
assert_not_contains "realm bad sha256 never starts service" "$(cat "$MOCK_LOG")" "systemctl restart realm"

# 9.2 损坏包
: > "$MOCK_LOG"
rc_corrupt=0
REALM_FORCE_REINSTALL=1 REALM_ARCHIVE="$corrupt_tar" install_realm >/dev/null 2>&1 || rc_corrupt=$?
assert_eq "realm corrupt tar returns non-zero" "1" "$([[ "$rc_corrupt" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "realm corrupt tar keeps existing binary" "EXISTING_REALM_SENTINEL" "$(cat "$REALM_BIN")"
assert_file_exists "realm corrupt tar keeps uninstalled marker" "$REALM_UNINSTALLED_FLAG"

# 9.3 非 ELF 二进制
rc_nonelf=0
REALM_FORCE_REINSTALL=1 REALM_ARCHIVE="$nonelf_tar" install_realm >/dev/null 2>&1 || rc_nonelf=$?
assert_eq "realm non-elf returns non-zero" "1" "$([[ "$rc_nonelf" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "realm non-elf keeps existing binary" "EXISTING_REALM_SENTINEL" "$(cat "$REALM_BIN")"
assert_file_exists "realm non-elf keeps uninstalled marker" "$REALM_UNINSTALLED_FLAG"

# 9.4 下载失败
rc_dl=0
MOCK_CURL_MODE=download_fail REALM_FORCE_REINSTALL=1 REALM_VERSION="v2.7.0" install_realm >/dev/null 2>&1 || rc_dl=$?
assert_eq "realm download fail returns non-zero" "1" "$([[ "$rc_dl" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "realm download fail keeps existing binary" "EXISTING_REALM_SENTINEL" "$(cat "$REALM_BIN")"
assert_file_exists "realm download fail keeps uninstalled marker" "$REALM_UNINSTALLED_FLAG"

# ============================================================
# 场景 10：Realm 卸载-保留-重装-恢复完整生命周期 & 手工 TOML 保护
# ============================================================
setup_env "case10_realm_lifecycle"
export MOCK_REALM_ACTIVE=1
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
printf '# Realm Configuration generated by nft-panel\n\n[network]\nno_tcp = false\nuse_udp = true\n' > "$REALM_CONF"
printf '[{"id":"r1","listen_port":"3333","network":"tcp+udp","remote_addr":"1.2.3.4","remote_port":"443","enabled":true},{"id":"r2","listen_port":"03334","network":"tcp","remote_addr":"2001:db8::2","remote_port":"8443","enabled":true},{"id":"r3","listen_port":"3335","network":"udp","remote_addr":"5.6.7.8","remote_port":"53","enabled":true},{"id":"r4","listen_port":"3336","network":"tcp","remote_addr":"9.9.9.9","remote_port":"443","enabled":false}]\n' > "$REALM_RULES_FILE"

printf 'y\nn\n' | uninstall_realm >/dev/null 2>&1
assert_file_exists "realm lifecycle uninstall writes marker" "$REALM_UNINSTALLED_FLAG"
assert_file_exists "realm lifecycle preserves realm_rules.json" "$REALM_RULES_FILE"
assert_file_missing "realm lifecycle removes managed config.toml" "$REALM_CONF"

good_sha="$(sha256sum "$valid_tar" | awk '{print $1}')"
REALM_ARCHIVE="$valid_tar" REALM_SHA256="$good_sha" install_realm >/dev/null 2>&1
assert_file_missing "realm reinstall clears uninstalled marker after start" "$REALM_UNINSTALLED_FLAG"
realm_toml="$(cat "$REALM_CONF")"
assert_contains "realm restore includes v4 endpoint 3333" "$realm_toml" 'listen = "0.0.0.0:3333"'
assert_contains "realm restore normalizes v6 port 3334" "$realm_toml" 'listen = "[::]:3334"'
assert_contains "realm restore brackets v6 remote" "$realm_toml" 'remote = "[2001:db8::2]:8443"'
assert_contains "realm restore marks tcp use_udp = false" "$realm_toml" 'use_udp = false'
assert_contains "realm restore marks udp no_tcp = true" "$realm_toml" 'no_tcp = true'
assert_not_contains "realm restore skips disabled rule 3336" "$realm_toml" '3336'

# 手工维护 TOML 保护（Windows Git Bash 下 [[ -x ]] 仅识别 PE/shebang，重新放置可执行 mock 二进制以验证后续 start/restart/uninstall）
printf '#!/bin/sh\necho realm 2.7.0\n' > "$REALM_BIN"
chmod 755 "$REALM_BIN"
manual_toml=$'# Custom manual Realm config\n[network]\nno_tcp = false\nuse_udp = true\n[[endpoints]]\nlisten = "0.0.0.0:9999"\nremote = "198.51.100.9:443"'
printf '%s\n' "$manual_toml" > "$REALM_CONF"
start_realm_service >/dev/null 2>&1
assert_eq "start_realm preserves manual TOML" "$manual_toml" "$(cat "$REALM_CONF")"
restart_realm_service >/dev/null 2>&1
assert_eq "restart_realm preserves manual TOML" "$manual_toml" "$(cat "$REALM_CONF")"
printf 'y\nn\n' | uninstall_realm >/dev/null 2>&1
assert_file_exists "uninstall_realm keeps manual TOML" "$REALM_CONF"
assert_eq "uninstall_realm keeps manual TOML content" "$manual_toml" "$(cat "$REALM_CONF")"

# ============================================================
# 场景 11：安装/卸载失败保护、损坏 JSON/缺 jq 保护、端口规范化冲突与状态区分
# ============================================================
setup_env "case11_guards"
export MOCK_NFT_TABLE_LOADED=0 MOCK_REALM_ACTIVE=0
printf 'uninstalled\n' > "$NFT_UNINSTALLED_FLAG"
printf '[{"id":"n1","local_port":"08080","remote_addr":"1.2.3.4","remote_port":"443","enabled":true}]\n' > "$RULES_FILE"
printf '[{"id":"r1","listen_port":"8080","network":"tcp","remote_addr":"5.6.7.8","remote_port":"443","enabled":true}]\n' > "$REALM_RULES_FILE"
assert_eq "cross-engine conflict normalizes 08080 vs 8080" "8080" "$(check_cross_engine_port_conflicts)"

# nft -f 失败时 install_nftables 必须保持 .nft-uninstalled
rc_nft_inst=0
MOCK_NFT_APPLY_FAIL=1 install_nftables >/dev/null 2>&1 || rc_nft_inst=$?
assert_eq "install_nftables fails when nft -f fails" "1" "$([[ "$rc_nft_inst" -ne 0 ]] && echo 1 || echo 0)"
assert_file_exists "install_nftables failure keeps uninstalled marker" "$NFT_UNINSTALLED_FLAG"

# nft delete 失败时 stop/uninstall 不得误报成功或写卸载标记
rm -f -- "$NFT_UNINSTALLED_FLAG"
printf 'table inet nft_forward {}\n' > "$NFT_CONF"
export MOCK_NFT_TABLE_LOADED=1
rc_stop_nft=0
MOCK_NFT_DELETE_FAIL=1 stop_nft_service >/dev/null 2>&1 || rc_stop_nft=$?
assert_eq "stop_nft_service fails when delete fails" "1" "$([[ "$rc_stop_nft" -ne 0 ]] && echo 1 || echo 0)"
rc_un_nft=0
printf 'y\nn\n' | MOCK_NFT_DELETE_FAIL=1 uninstall_nftables >/dev/null 2>&1 || rc_un_nft=$?
assert_eq "uninstall_nftables fails when delete fails" "1" "$([[ "$rc_un_nft" -ne 0 ]] && echo 1 || echo 0)"
assert_file_missing "uninstall_nftables failure writes no marker" "$NFT_UNINSTALLED_FLAG"

# realm stop 失败时 stop/uninstall 必须报错返回非零
export MOCK_REALM_ACTIVE=1
printf '#!/bin/sh\necho realm\n' > "$REALM_BIN"; chmod +x "$REALM_BIN"
printf '[Unit]\nDescription=Realm\n' > "$REALM_SERVICE"
rc_stop_rlm=0
MOCK_SYSTEMCTL_STOP_FAIL=1 stop_realm_service >/dev/null 2>&1 || rc_stop_rlm=$?
assert_eq "stop_realm_service fails when systemctl stop fails" "1" "$([[ "$rc_stop_rlm" -ne 0 ]] && echo 1 || echo 0)"
rc_un_rlm=0
printf 'y\nn\n' | MOCK_SYSTEMCTL_STOP_FAIL=1 uninstall_realm >/dev/null 2>&1 || rc_un_rlm=$?
assert_eq "uninstall_realm fails when systemctl stop fails" "1" "$([[ "$rc_un_rlm" -ne 0 ]] && echo 1 || echo 0)"
assert_file_missing "uninstall_realm failure writes no marker" "$REALM_UNINSTALLED_FLAG"

# 损坏 rules.json / realm_rules.json 不得覆盖现有有效配置
printf 'VALID_NFT_CONF_SENTINEL\n' > "$NFT_CONF"
printf '{broken json\n' > "$RULES_FILE"
rc_bad_nft_json=0
reload_nft_service >/dev/null 2>&1 || rc_bad_nft_json=$?
assert_eq "corrupt rules.json blocks reload" "1" "$([[ "$rc_bad_nft_json" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "corrupt rules.json keeps existing NFT_CONF" "VALID_NFT_CONF_SENTINEL" "$(cat "$NFT_CONF")"
assert_contains "status flags corrupt rules file" "$(get_nft_status)" "规则文件异常"

printf '# Realm Configuration generated by nft-forward.sh\n[network]\nno_tcp = false\nuse_udp = true\n' > "$REALM_CONF"
printf '{broken json\n' > "$REALM_RULES_FILE"
rc_bad_rlm_json=0
sync_realm_config_from_rules >/dev/null 2>&1 || rc_bad_rlm_json=$?
assert_eq "corrupt realm_rules.json blocks sync" "1" "$([[ "$rc_bad_rlm_json" -ne 0 ]] && echo 1 || echo 0)"
assert_contains "status flags corrupt realm rules file" "$(get_realm_status)" "规则文件异常"

# 未安装但运行中(残留)状态区分
printf 'uninstalled\n' > "$NFT_UNINSTALLED_FLAG"
printf '[]\n' > "$RULES_FILE"
rm -f -- "${MOCK_STATE}/nft_loaded"
export MOCK_NFT_TABLE_LOADED=1
assert_contains "residual running nft status distinguished" "$(get_nft_status)" "未安装/运行中(残留)"

# 缺少 jq 时拒绝覆盖有效 NFT_CONF（在子 shell 覆写 command_exists 屏蔽系统 /usr/bin/jq）
rm -f -- "$NFT_UNINSTALLED_FLAG"
printf 'VALID_NFT_NO_JQ\n' > "$NFT_CONF"
rc_nojq=0
(
    command_exists() {
        [[ "$1" == "jq" ]] && return 1
        command -v "$1" >/dev/null 2>&1
    }
    generate_and_apply_nft >/dev/null 2>&1
) || rc_nojq=$?
assert_eq "missing jq blocks nft apply" "1" "$([[ "$rc_nojq" -ne 0 ]] && echo 1 || echo 0)"
assert_eq "missing jq keeps existing NFT_CONF" "VALID_NFT_NO_JQ" "$(cat "$NFT_CONF")"

echo "----------------------------------------"
printf 'Isolated suite results: PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
