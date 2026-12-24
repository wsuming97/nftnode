#!/usr/bin/env bash
# ==============================================================================
#  隔离 Linux NetNS 真实发包验证脚本：
#  1) 启用态：建立持久 TCP 会话 + 绑定固定端口的持久 UDP socket 连续通信，
#     断言 fwd_<port>:up / :down > 0
#  2) 手动暂停态：重载 paused_<port> drop 规则（不清理 conntrack），断言：
#     - 已建立 TCP 长连接断流
#     - 同一个未关闭的持久 UDP socket 连续发包超时/无回包
#     - 新建 TCP 连接与新建 UDP socket 均失败
#     - forward 链仅含 paused_<port> drop、无计数器偷跑
#  3) 恢复启用态：
#     - 3a: 同一个持久 UDP socket 率先恢复连续收发并断言 fwd_<port>:up / :down > 0
#     - 3b: 新建 TCP 连接与新建 UDP socket 恢复成功，且计数值进一步增长
#
#  全程运行在 3 个临时网络命名空间内，绝不修改宿主机防火墙或路由表。
#  用法：sudo bash scripts/verify-netns-pause.sh
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

NS_CLIENT="nft-v-client-$$"
NS_ROUTER="nft-v-router-$$"
NS_TARGET="nft-v-target-$$"
WORK="$(mktemp -d)"
ECHO_PID=""

cleanup() {
    if [[ -n "$ECHO_PID" ]]; then
        kill "$ECHO_PID" 2>/dev/null || true
        wait "$ECHO_PID" 2>/dev/null || true
    fi
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip netns del "$NS_ROUTER" 2>/dev/null || true
    ip netns del "$NS_TARGET" 2>/dev/null || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT

for cmd in ip nft jq python3; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "缺少依赖命令: $cmd" >&2
        exit 1
    }
done

# 1. 创建隔离拓扑: client(10.200.1.2) <-> router(10.200.1.1 / 10.200.2.1) <-> target(10.200.2.2)
ip netns add "$NS_CLIENT"
ip netns add "$NS_ROUTER"
ip netns add "$NS_TARGET"

ip link add "vc$$" type veth peer name "vr1$$"
ip link add "vr2$$" type veth peer name "vt$$"

ip link set "vc$$" netns "$NS_CLIENT"
ip link set "vr1$$" netns "$NS_ROUTER"
ip link set "vr2$$" netns "$NS_ROUTER"
ip link set "vt$$" netns "$NS_TARGET"

ip netns exec "$NS_CLIENT" ip addr add 10.200.1.2/24 dev "vc$$"
ip netns exec "$NS_CLIENT" ip link set lo up
ip netns exec "$NS_CLIENT" ip link set "vc$$" up
ip netns exec "$NS_CLIENT" ip route add default via 10.200.1.1

ip netns exec "$NS_ROUTER" ip addr add 10.200.1.1/24 dev "vr1$$"
ip netns exec "$NS_ROUTER" ip addr add 10.200.2.1/24 dev "vr2$$"
ip netns exec "$NS_ROUTER" ip link set lo up
ip netns exec "$NS_ROUTER" ip link set "vr1$$" up
ip netns exec "$NS_ROUTER" ip link set "vr2$$" up
ip netns exec "$NS_ROUTER" sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip netns exec "$NS_TARGET" ip addr add 10.200.2.2/24 dev "vt$$"
ip netns exec "$NS_TARGET" ip link set lo up
ip netns exec "$NS_TARGET" ip link set "vt$$" up
ip netns exec "$NS_TARGET" ip route add default via 10.200.2.1

# 2. 在 target netns 启动 TCP/UDP echo 服务（监听 18080）
ip netns exec "$NS_TARGET" python3 - <<'PY' &
import socket, threading

def handle_tcp(conn):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()

def tcp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 18080))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle_tcp, args=(c,), daemon=True).start()

def udp_srv():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 18080))
    while True:
        data, addr = s.recvfrom(4096)
        s.sendto(data, addr)

threading.Thread(target=tcp_srv, daemon=True).start()
udp_srv()
PY
ECHO_PID=$!
sleep 0.3

# 3. 控制器脚本：复用 nft-forward.sh 在 router netns 渲染并原子加载，验证三阶段真实发包
cat > "$WORK/run_test.py" <<'PY'
import json, os, socket, subprocess, sys

work, repo_root, ns_client, ns_router = sys.argv[1:5]

def apply_rules(rules):
    rules_path = os.path.join(work, "rules.json")
    with open(rules_path, "w", encoding="utf-8") as f:
        json.dump(rules, f)
    script = f'''
set -euo pipefail
cd "{repo_root}"
source ./lib/common.sh
nft() {{ ip netns exec "{ns_router}" nft "$@"; }}
export -f nft
source ./nft-forward.sh
NFT_DIR="{work}"
RULES_FILE="{work}/rules.json"
REALM_RULES_FILE="{work}/realm_rules.json"
NFT_CONF_DIR="{work}/nftables.d"
NFT_CONF="$NFT_CONF_DIR/nft-forward.nft"
mkdir -p "$NFT_CONF_DIR"
generate_and_apply_nft
'''
    subprocess.run(["bash", "-c", script], check=True)

def get_forward_json():
    out = subprocess.check_output(
        ["ip", "netns", "exec", ns_router, "nft", "-j", "list", "chain", "inet", "nft_forward", "forward"]
    )
    return json.loads(out.decode("utf-8"))

def parse_dir(doc, port):
    up = down = 0
    comments = []
    for item in doc.get("nftables", []):
        r = item.get("rule")
        if not r or r.get("chain") != "forward":
            continue
        cmt = r.get("comment", "")
        comments.append(cmt)
        for ex in r.get("expr", []):
            c = ex.get("counter")
            if c:
                if cmt == f"fwd_{port}:up":
                    up += int(c.get("bytes", 0))
                elif cmt == f"fwd_{port}:down":
                    down += int(c.get("bytes", 0))
    return up, down, comments

def udp_send_recv(sock, msg, timeout=1.0):
    sock.settimeout(timeout)
    try:
        sock.sendto(msg, ("10.200.1.1", 2222))
        data, _ = sock.recvfrom(4096)
        return data == msg
    except (socket.timeout, OSError):
        return False

def client_udp_new(msg, timeout=1.0):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return udp_send_recv(u, msg, timeout=timeout)
    finally:
        u.close()

def client_tcp_new(msg, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(("10.200.1.1", 2222))
        s.sendall(msg)
        return s.recv(4096) == msg
    except (socket.timeout, OSError):
        return False
    finally:
        s.close()

if os.environ.get("MODE") == "client":
    ctl_in = sys.stdin

    # 全程保持同一条 TCP 连接与同一个绑定固定端口的 UDP socket（三阶段不关闭 UDP socket）
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.settimeout(2.0)
    tcp_sock.connect(("10.200.1.1", 2222))
    tcp_sock.sendall(b"tcp-active-1")
    assert tcp_sock.recv(4096) == b"tcp-active-1", "active tcp echo failed"

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("0.0.0.0", 40001))
    assert udp_send_recv(udp_sock, b"udp-stream-1", timeout=2.0), "active persistent udp #1 failed"
    assert udp_send_recv(udp_sock, b"udp-stream-2", timeout=2.0), "active persistent udp #2 failed"
    print("PHASE1_OK", flush=True)

    assert ctl_in.readline().strip() == "CHECK_PAUSED"
    # 已建立的 TCP 会话继续发包必须超时/失败（无回包）
    tcp_sock.settimeout(1.0)
    est_tcp_blocked = False
    try:
        tcp_sock.sendall(b"tcp-during-pause")
        data = tcp_sock.recv(4096)
        est_tcp_blocked = (data == b"")
    except (socket.timeout, OSError):
        est_tcp_blocked = True
    assert est_tcp_blocked, "established TCP session leaked during manual pause!"

    # 同一个持久 UDP socket 继续连续发包必须全部超时（无回包）
    assert not udp_send_recv(udp_sock, b"udp-paused-1", timeout=0.8), "persistent UDP #1 leaked during manual pause!"
    assert not udp_send_recv(udp_sock, b"udp-paused-2", timeout=0.8), "persistent UDP #2 leaked during manual pause!"

    # 新建 TCP/UDP 也必须全部失败
    assert not client_tcp_new(b"tcp-new-paused", timeout=0.8), "new TCP succeeded during manual pause!"
    assert not client_udp_new(b"udp-new-paused", timeout=0.8), "new UDP succeeded during manual pause!"
    tcp_sock.close()
    print("PHASE2_OK", flush=True)

    # 阶段 3a：先仅通过同一个未关闭的持久 UDP socket 连续通信，验证原 socket 恢复与计费
    assert ctl_in.readline().strip() == "CHECK_RESUMED_UDP"
    for idx in (1, 2, 3):
        msg = f"udp-resumed-stream-{idx}".encode("ascii")
        assert udp_send_recv(udp_sock, msg, timeout=2.0), f"persistent UDP resume #{idx} failed!"
    udp_sock.close()
    print("PHASE3_UDP_OK", flush=True)

    # 阶段 3b：新建 TCP 连接与新建 UDP socket 恢复成功
    assert ctl_in.readline().strip() == "CHECK_RESUMED_ALL"
    assert client_tcp_new(b"tcp-resumed-1", timeout=2.0), "TCP did not recover after resume!"
    assert client_udp_new(b"udp-resumed-new-1", timeout=2.0), "new UDP did not recover after resume!"
    print("PHASE3_OK", flush=True)
    sys.exit(0)

# 阶段 1：启用并启动持久 TCP + 持久 UDP 客户端
print("=== 阶段 1: 启用态 — 持久 TCP/UDP 转发与上下行计数器验证 ===")
apply_rules([{"id":"r1","local_port":"2222","remote_addr":"10.200.2.2","remote_port":"18080","enabled":True,"disabled_reason":"","used_bytes":0,"quota_gb":0,"schema_version":2}])
client = subprocess.Popen(
    ["ip", "netns", "exec", ns_client, "env", "MODE=client", "python3", __file__, work, repo_root, ns_client, ns_router],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1
)
line = client.stdout.readline().strip()
assert line == "PHASE1_OK", f"unexpected phase1 output: {line!r}"
up1, down1, c1 = parse_dir(get_forward_json(), "2222")
print(f"[phase1] up={up1} down={down1} comments={c1}")
assert up1 > 0 and down1 > 0, f"expected directional counters > 0, got up={up1}, down={down1}"

# 阶段 2：手动暂停并原子重载（不清理 conntrack），验证已建立 TCP/UDP 流及新连接均被 paused_2222 阻断
print("=== 阶段 2: 手动暂停态 — 已建立 TCP 会话、同一持久 UDP socket 与新连接阻断验证 ===")
apply_rules([{"id":"r1","local_port":"2222","remote_addr":"10.200.2.2","remote_port":"18080","enabled":False,"disabled_reason":"manual","used_bytes":up1+down1,"quota_gb":0,"schema_version":2}])
up2, down2, c2 = parse_dir(get_forward_json(), "2222")
print(f"[phase2-before] up={up2} down={down2} comments={c2}")
assert "paused_2222" in c2, f"missing paused_2222 drop rule: {c2}"
assert "fwd_2222:up" not in c2 and "fwd_2222:down" not in c2 and "blocked_2222" not in c2, f"unexpected rules in paused state: {c2}"

client.stdin.write("CHECK_PAUSED\n")
client.stdin.flush()
line = client.stdout.readline().strip()
assert line == "PHASE2_OK", f"unexpected phase2 output: {line!r}"
up2_after, down2_after, _ = parse_dir(get_forward_json(), "2222")
print(f"[phase2-after] up={up2_after} down={down2_after}")
assert up2_after == 0 and down2_after == 0, "unexpected counter activity during manual pause"

# 阶段 3a：恢复启用后先验证同一个持久 UDP socket 恢复与精确计费
print("=== 阶段 3: 恢复启用态 — 同一持久 UDP socket 与新建连接恢复及计费验证 ===")
apply_rules([{"id":"r1","local_port":"2222","remote_addr":"10.200.2.2","remote_port":"18080","enabled":True,"disabled_reason":"","used_bytes":up1+down1,"quota_gb":0,"schema_version":2}])
client.stdin.write("CHECK_RESUMED_UDP\n")
client.stdin.flush()
line = client.stdout.readline().strip()
assert line == "PHASE3_UDP_OK", f"unexpected phase3a output: {line!r}"
up3_udp, down3_udp, c3 = parse_dir(get_forward_json(), "2222")
print(f"[phase3-udp] up={up3_udp} down={down3_udp} comments={c3}")
assert up3_udp > 0 and down3_udp > 0, f"expected resumed persistent UDP counters > 0, got up={up3_udp}, down={down3_udp}"

# 阶段 3b：新建 TCP/UDP 恢复成功且计数进一步增长
client.stdin.write("CHECK_RESUMED_ALL\n")
client.stdin.flush()
line = client.stdout.readline().strip()
assert line == "PHASE3_OK", f"unexpected phase3b output: {line!r}"
client.wait(timeout=5)
assert client.returncode == 0
up3_all, down3_all, _ = parse_dir(get_forward_json(), "2222")
print(f"[phase3-all] up={up3_all} down={down3_all}")
assert up3_all > up3_udp and down3_all > down3_udp, (
    f"expected resumed new TCP/UDP counters to grow: before=({up3_udp},{down3_udp}) after=({up3_all},{down3_all})"
)
print("NETNS_PAUSE_VERIFY_PASSED")
PY

python3 "$WORK/run_test.py" "$WORK" "$REPO_ROOT" "$NS_CLIENT" "$NS_ROUTER"
