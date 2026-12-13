# nftables 一键端口转发脚本 & 可视化管理面板

基于 **nftables** 的一键端口转发解决方案，支持 IPv4/IPv6 双栈，适用于 Debian 12+ / Ubuntu 22.04+ 等使用 nftables 的 Linux 发行版。

## ✨ 功能特点

- 🚀 **内核级转发** — 使用 nftables `inet` 表 NAT，零额外用户态进程，原子无断流重载
- 🌐 **IPv4/IPv6 双栈** — 带显式 `meta nfproto ipv4/ipv6` 护卫（注：IPv6↔IPv4 跨协议族转发请使用 Realm）
- 🌍 **域名转发** — 支持以域名作为落地地址，面板自动解析为 IP 写入内核；后台每 60 秒动态刷新，DNS 故障时沿用 `last_resolved_ip` 缓存兜底
- 🖥️ **可视化面板** — 现代浅色主题 Web 管理界面，单二进制部署（`go:embed`）
- 📦 **批量操作** — 支持批量导入转发规则
- 📊 **精准流量监控** — 基于 `ct mark`（`0x00010000 + local_port`）的 `forward` 链实时流量统计与超额主动断流，支持配额限制与账期自动重置（不启用 `flowtable` 以保障计费精确）
- 🌏 **中英双语** — 面板 UI 一键切换中文 / English，语言偏好自动记忆
- 🔒 **安全认证** — 安装自动生成 16 位随机初始密码（首次运行自动转 bcrypt 哈希）+ 随机 Session Secret + 登录限流 + CSRF 防护 + HTTPS 支持
- 🛡️ **真正防火墙隔离** — 规则独立写入 `/etc/nftables.d/nft-forward.nft`，仅在 `/etc/nftables.conf` 末尾追加 `include`，**绝不覆写宿主机原有配置、绝不调用 `systemctl restart/stop nftables` 触发全表清空**；`postrouting` 按 `ct mark & 0xffff0000 == 0x00010000 masquerade`，绝不污染 Docker 容器真实客户端 IP
- 🧹 **安全卸载** — state 标记文件 + 运行时 Docker/WireGuard 活跃检测，卸载绝不误改其他服务的网络转发设置
- ✨ **GFW 封锁检测** — 混合模式自动检测服务器 IP 是否被墙，支持双栈与防抖告警
- 🛡️ **Realm 转发** — 面板内置 Realm 规则管理（统一路径 `/root/.nft-forward/realm_rules.json`），支持 TCP/UDP/TCP+UDP
- 📨 **Telegram 推送** — 支持自定义时间的每日流量报告、配额告警、GFW 封锁告警
- 🔗 **多节点主控** — 主控端可监控汇总多个被控端节点的流量与转发规则，并支持安全远程改配

## 📋 流量走向

```
客户端 --> A服务器(中转) --> B/C 服务器(落地) --> 目标网站 --> 返回客户端
```

## 🔧 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/wsuming97/nftnode/main/nft-forward.sh -o nft-forward.sh && chmod +x nft-forward.sh && ./nft-forward.sh
```

> 💡 完整克隆仓库使用（自带本地 `lib/common.sh` 与子脚本）同样支持；单文件运行时脚本会自动安全拉取并校验 `lib/common.sh`。

## 📖 使用说明

### 脚本界面

```
################################################
#    nftables & Realm 端口转发脚本 (v2.0.0)  #
################################################
 nftables 状态: 运行中
 Realm 状态:    未安装
 面板 状态:     未安装
------------------------------------------------
  1. 安装 / 重置 nftables 转发
  2. 安装 / 重置 Realm 转发
  3. 卸载转发配置
------------------------------------------------
  4. 安装 Caddy HTTPS 代理
  5. 安装 Xray Reality
  6. 安装 Shadowsocks Rust
  7. 查看当前转发配置
  8. 查看已部署节点
------------------------------------------------
  9. 启动 nftables 转发
  10. 停止 nftables 转发
  11. 重载 nftables 转发
------------------------------------------------
  12. 更新脚本
  13. 面板管理
  0. 退出脚本
################################################
```

### 转发规则示例

| 中转端口 | 目标地址 | 目标端口 | 说明 |
|---|---|---|---|
| 2222 | 6.6.6.6 | 6666 | IPv4 转发 |
| 3333 | [2001:db8::1] | 7777 | IPv6 转发 |
| 4444 | example.com | 8888 | 域名转发（自动解析，支持 DDNS）|

> 💡 **关于目标域名的动态 DNS 解析机制**：
> - **优先 IPv4**：目标地址若配置为域名，系统解析时会优先选择其 IPv4 地址，当且仅当无 A 记录时才回退至 IPv6。
> - **排序去抖**：针对 CDN 等具有多条 A 记录的域名，解析结果会进行排序并锁定首个 IP，避免因 IP 轮询导致频繁重载 `nftables`。
> - **超时与兜底**：DNS 解析带有超时控制；若临时解析失败，自动沿用上一次成功解析并持久化至 `rules.json` 的 `last_resolved_ip` 缓存，绝不影响整表其他转发规则加载。

### Web 面板

面板默认运行在 `http://服务器IP:3456`，首次安装会自动生成 **16 位随机初始密码**（仅在终端显示一次），请登录后及时修改密码并启用 HTTPS。

配置文件路径：`/root/nft-forward/web/config.toml`（权限 `chmod 600`）

```toml
[auth]
# 安装时由脚本随机生成 16 位初始密码；首次运行后会自动加密为 bcrypt 哈希并清空 password 字段
password = "<随机生成的16位初始密码>"
password_hash = ""

[server]
port = 3456

[https]
enabled = false
cert_file = "./certificate/cert.pem"
key_file = "./certificate/private.key"

[nftables]
config_path = "/etc/nftables.d/nft-forward.nft"
rules_path = "/root/.nft-forward/rules.json"

[realm]
config_path = "/etc/realm/config.toml"
rules_path = "/root/.nft-forward/realm_rules.json"

[session]
# 首次运行会自动生成 64 位随机安全密钥
secret = ""

[metrics]
# 首次运行会自动生成随机 Bearer Token
token = ""
```

### 多节点主控

在 `config.toml` 中配置被控节点：

```toml
[[nodes]]
name = "东京中转"
url = "https://1.2.3.4:3456"
token = "被控端的 Metrics Token"
```

主控面板将自动轮询各节点的转发规则与流量数据，统一展示在「节点总览」大盘中。

在「节点管理」中还可远程修改被控端的 Xray Reality（SNI、Dest、端口、Short ID、Fingerprint、SpiderX）与 Shadowsocks（端口、密码、加密方式）配置，主控端会代理转发到对应被控端，被控端校验参数、备份原配置、重启服务并在启动失败时自动回滚。

> **传输安全**：主控与被控之间的调用复用被控端的 Metrics Token 鉴权，且**不接受自签名证书**。请确保被控端 `url` 使用有效证书的 HTTPS，或主控与被控处于可信内网直连环境。远程改配置属于写操作，切勿在不受信任的网络上以明文暴露该 Token。

## 🔐 安全建议

1. **保存并修改随机初始密码** — 首次登录后建议启用强口令
2. **启用 HTTPS** — 配置有效 SSL 证书后开启 HTTPS
3. **限制访问** — 建议通过防火墙限制面板端口的访问来源

## 📁 文件结构

```
nftables-forward/
├── lib/
│   └── common.sh               # 公共函数库（日志/权限/架构/包管理/安全下载校验/并行IP探测/systemd）
├── nft-forward.sh              # 一键管理脚本（独立 /etc/nftables.d/ 隔离与安全卸载）
├── reality.sh                  # Xray Reality 安全安装脚本
├── ss-rust.sh                  # Shadowsocks Rust 安全安装脚本（musl 静态包 + 官方 SHA256 校验）
├── https.sh                    # Caddy HTTPS 正向代理安装脚本（非特权 caddy 用户 + 伪装根目录隔离）
├── diagnose.sh                 # 7 步并发转发诊断工具（支持 --trace）
├── replace_ip.bat              # Windows v2rayN 节点 IP 替换入口（调用 replace_ip.py）
├── replace_ip.py               # SQLite 参数化精确 IP 替换工具（时间戳备份 + 完整性校验回滚）
├── README.md                   # 项目说明
├── LICENSE                     # MIT 许可证
└── web/                        # Web 可视化面板源码（二进制通过 GitHub Releases 分发）
    ├── config.toml.example     # 面板配置模板
    ├── go.mod / go.sum         # Go 依赖
    ├── main.go                 # Go 后端入口
    ├── internal/               # 模块化后端包
    ├── templates/              # 管理页与登录页模板
    └── static/                 # 前端静态资源
```

> 💡 编译好的 Linux 二进制文件（`nft-panel-linux-amd64.tar.gz` / `nft-panel-linux-arm64.tar.gz` 及 `SHA256SUMS`）通过 [GitHub Releases](https://github.com/wsuming97/nftnode/releases) 分发，不提交到代码仓库。

## 📝 生成的 nftables 配置

脚本会自动生成独立配置文件 `/etc/nftables.d/nft-forward.nft`（仅管理 `inet nft_forward` 表，并在 `/etc/nftables.conf` 末尾幂等引入 `include "/etc/nftables.d/*.nft"`）：

```nft
#!/usr/sbin/nft -f

table inet nft_forward
delete table inet nft_forward

table inet nft_forward {

    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        # Rule abc12345
        meta nfproto ipv4 tcp dport 2222 ct mark set 0x000108ae dnat ip to 6.6.6.6:6666 comment "fwd_2222:Tokyo"
        meta nfproto ipv4 udp dport 2222 ct mark set 0x000108ae dnat ip to 6.6.6.6:6666 comment "fwd_2222:Tokyo"
    }

    chain forward {
        type filter hook forward priority 0; policy accept;
        ct mark 0x000108ae counter comment "fwd_2222"
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ct mark & 0xffff0000 == 0x00010000 masquerade
    }
}
```

## 🧹 安全卸载机制

卸载时通过 state 标记文件（`$NFT_DIR/.state-*`）叠加运行时 Docker / WireGuard 活跃检测精确还原配置：

| 标记文件 | 作用 |
|---|---|
| `.state-sysctl-ipv4` | 本项目修改了 `/etc/sysctl.conf` 中的 `ip_forward`（卸载时若检测到 Docker/WireGuard 活跃则跳过还原） |
| `.state-sysctl-ipv6` | 本项目修改了 `/etc/sysctl.conf` 中的 `ipv6.conf.all.forwarding`（同上安全保护） |
| `.state-systemd-enabled` | 本项目执行了 `systemctl enable nftables`（卸载仅 `disable`，绝不 `stop` 触发全表清空） |
| `.state-iptables-dnat` | 本项目添加了 IPv4 `iptables` 放行规则（优先 `connmark` 精准匹配） |
| `.state-ip6tables-dnat` | 本项目添加了 IPv6 `ip6tables` 放行规则 |
| `.state-nft-include` | 本项目在 `/etc/nftables.conf` 末尾追加了 `include "/etc/nftables.d/*.nft"` |

## ⚙️ 系统要求

- Linux (Debian 12+ / Ubuntu 22.04+ / RHEL 8+ / Rocky / Alma)
- root 权限
- nftables (`apt install nftables`)

## 📜 许可证

MIT License
