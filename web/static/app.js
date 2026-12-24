// ============================================================
//  nftables Forward Panel - 前端逻辑
//  安全转义 · CSRF 保护 · 暗/浅/系统主题 · 中英双语 · 优雅降级
// ============================================================

document.addEventListener('DOMContentLoaded', () => {
    // ------------------------------------------------------------
    //  基础工具：HTML 转义、Cookie、CSRF、统一 apiFetch
    // ------------------------------------------------------------
    function escapeHtml(val) {
        if (val === null || val === undefined) return '';
        return String(val)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function getCookie(name) {
        const prefix = name + '=';
        const parts = document.cookie ? document.cookie.split(';') : [];
        for (let i = 0; i < parts.length; i++) {
            const c = parts[i].trim();
            if (c.startsWith(prefix)) {
                return decodeURIComponent(c.substring(prefix.length));
            }
        }
        return '';
    }

    async function apiFetch(url, opts = {}) {
        const method = (opts.method || 'GET').toUpperCase();
        const headers = Object.assign({}, opts.headers || {});
        if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
            const csrf = getCookie('nft_csrf');
            if (csrf) headers['X-CSRF-Token'] = csrf;
        }
        if (opts.body && !headers['Content-Type']) {
            headers['Content-Type'] = 'application/json';
        }
        const res = await fetch(url, Object.assign({}, opts, { headers }));
        if (res.status === 401) {
            window.location.href = '/login';
            throw new Error(t('err.sessionExpired'));
        }
        let data = {};
        const ct = res.headers.get('content-type') || '';
        if (ct.includes('application/json')) {
            try { data = await res.json(); } catch {}
        }
        if (!res.ok) {
            const err = new Error(data.error || `HTTP ${res.status}`);
            err.status = res.status;
            err.data = data;
            throw err;
        }
        return data;
    }

    function formatBytes(bytes) {
        if (!bytes || bytes <= 0 || !Number.isFinite(bytes)) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        const k = 1024;
        const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        const val = bytes / Math.pow(k, i);
        return (i === 0 ? Math.round(val) : val.toFixed(2)) + ' ' + units[i];
    }

    function formatBytesCompact(bytes) {
        if (!bytes || bytes <= 0 || !Number.isFinite(bytes)) return '0';
        const units = ['B', 'K', 'M', 'G', 'T'];
        const k = 1024;
        const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        const val = bytes / Math.pow(k, i);
        return (val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)) + units[i];
    }

    function formatRate(bps) {
        if (bps === null || bps === undefined || !Number.isFinite(bps)) return '--';
        return formatBytes(bps) + '/s';
    }

    function formatUptime(sec) {
        if (!sec || sec <= 0) return '--';
        const d = Math.floor(sec / 86400);
        const h = Math.floor((sec % 86400) / 3600);
        const m = Math.floor((sec % 3600) / 60);
        if (currentLang === 'en') {
            if (d > 0) return `${d}d ${h}h`;
            if (h > 0) return `${h}h ${m}m`;
            return `${m}m`;
        }
        if (d > 0) return `${d}天 ${h}小时`;
        if (h > 0) return `${h}小时 ${m}分`;
        return `${m}分钟`;
    }

    function formatHourLabel(iso) {
        if (!iso) return '';
        const d = new Date(iso);
        if (Number.isNaN(d.getTime())) {
            const m = String(iso).match(/T(\d{2}:\d{2})/);
            return m ? m[1] : String(iso).slice(0, 5);
        }
        return String(d.getHours()).padStart(2, '0') + ':00';
    }

    function isIPv6(addr) {
        return Boolean(addr && addr.includes(':') && !/^\d+\.\d+\.\d+\.\d+$/.test(addr));
    }

    function ruleDisplayName(rule) {
        const note = (rule.note || '').trim();
        return note || `:${rule.local_port}`;
    }

    function ruleStatusInfo(rule) {
        const reason = rule.disabled_reason || '';
        if (rule.enabled === false) {
            if (reason === 'quota') {
                return { key: 'quota', dot: 'bad', tag: 'bad keep', label: t('status.exceeded') };
            }
            return { key: 'manual', dot: 'off', tag: 'warn keep', label: t('status.paused') };
        }
        if (state.gfwBlocked) {
            return { key: 'gfw', dot: 'bad', tag: 'bad keep', label: t('gfw.statusBlocked') };
        }
        if (rule.reachable === false) {
            return { key: 'unreachable', dot: 'bad', tag: 'bad', label: t('status.unreachable') };
        }
        if (rule.reachable === true) {
            return { key: 'active', dot: 'ok', tag: 'ok', label: t('status.active') };
        }
        return { key: 'active', dot: 'ok', tag: '', label: t('status.active') };
    }

    // ------------------------------------------------------------
    //  i18n 中英双语词典
    // ------------------------------------------------------------
    const I18N = {
        zh: {
            'nav.overview': '概览', 'nav.groupForward': '线路与转发', 'nav.rules': '转发规则',
            'nav.realm': 'Realm 隧道', 'nav.groupInfra': '基础设施', 'nav.nodes': '节点与监控',
            'nav.groupSystem': '系统', 'nav.system': '系统与推送',
            'nav.password': '修改密码', 'nav.logout': '退出登录',
            'tab.overview': '概览', 'tab.rules': '转发', 'tab.realm': 'Realm', 'tab.nodes': '节点', 'tab.more': '更多',
            'view.overview': '概览', 'view.rules': '转发规则', 'view.realm': 'Realm 隧道',
            'view.nodes': '节点与监控', 'view.more': '系统与推送',
            'sub.overview': 'NFTABLES TELEMETRY · 每 30 秒自动刷新',
            'sub.rules': 'DUAL-STACK PORT FORWARDING · TCP + UDP',
            'sub.realm': 'REALM TUNNEL ENDPOINTS',
            'sub.nodes': 'HOST METRICS & MANAGED CLUSTER',
            'sub.more': 'SERVICE CONTROL · TELEGRAM · PREFERENCES',
            'btn.refresh': '刷新', 'btn.all': '全部', 'btn.cancel': '取消', 'btn.save': '保存更改',
            'btn.newRule': '新建规则', 'btn.batchImport': '批量导入', 'btn.addRealm': '添加 Realm', 'btn.addNode': '添加节点',
            'common.loading': '加载中...', 'common.noData': '暂无数据', 'common.ungrouped': '未分组',
            'kpi.rules': '转发规则', 'kpi.realm': 'Realm 隧道', 'kpi.nodes': '监控节点',
            'kpi.allNormal': '全部正常', 'kpi.onlineRate': '{pct}% 在线', 'kpi.activeRate': '{pct}% 运行中',
            'kpi.emptyRules': '暂无规则', 'kpi.realmReady': '已配置 {n} 条',
            'ov.nodesTitle': '节点状态', 'ov.rulesTitle': '转发规则', 'ov.trafficTitle': '流量统计',
            'ov.trafficTag': 'TELEMETRY:', 'ov.totalTraffic': '转发累计流量',
            'ov.last24h': '近 24 小时', 'ov.peak': '峰值 {val} ({hour})', 'ov.hourlyEmpty': '暂无 24h 逐小时数据',
            'ov.rankEmpty': '暂无规则流量记录', 'ov.localHost': '本机节点',
            'filter.all': '全部', 'filter.active': '运行中', 'filter.manual': '手动暂停',
            'filter.quota': '超额断流', 'filter.unreachable': '目标不通', 'filter.allGroups': '全部分组',
            'viewMode.group': '分组', 'viewMode.table': '表格', 'viewMode.card': '卡片',
            'tbl.name': '名称 / 分组', 'tbl.route': '转发路由', 'tbl.proto': '类型',
            'tbl.traffic': '流量 / 配额', 'tbl.status': '状态', 'tbl.switch': '开关', 'tbl.actions': '操作',
            'rules.targetAddr': '目标地址', 'rules.empty': '暂无匹配的转发规则', 'rules.fetchFail': '获取规则失败',
            'rules.edit': '编辑', 'rules.delete': '删除', 'rules.reset': '重置流量',
            'rules.count': '共 {n} 条', 'rules.groupCount': '{n} 条规则',
            'page.perPage': '每页', 'page.prev': '上一页', 'page.next': '下一页',
            'add.modalTitle': '新建转发规则', 'add.tabSingle': '单条添加', 'add.tabBatch': '批量导入',
            'add.ipv6Notice': 'IPv6 目标将自动补全方括号，由 nftables inet 表双栈转发。',
            'add.localPort': '本机端口', 'add.targetPort': '目标端口', 'add.note': '名称 / 备注（可选）',
            'add.group': '分组（可选，≤32字符）', 'add.quota': '月配额 GB（0=不限）',
            'add.resetDay': '账期重置日 (1-31)', 'add.submit': '添加规则',
            'batch.group': '统一分组（可选）', 'batch.lines': '每行一条规则',
            'batch.hint': 'IPv4: 本机端口:目标IP:目标端口 | IPv6: 本机端口:[IPv6]:目标端口',
            'batch.submit': '开始批量导入',
            'edit.title': '编辑转发规则',
            'proto.v4Label': '目标 IPv4 / 域名', 'proto.v4Ph': '如: 6.6.6.6 或 example.com',
            'proto.v6Label': '目标 IPv6 地址', 'proto.v6Ph': '如: 2001:db8::1 (自动加方括号)',
            'drawer.routeLocal': '本机入口', 'drawer.routeTarget': '转发目标', 'drawer.routeProto': '协议栈',
            'drawer.usedTotal': '累计已用', 'drawer.upDown': '上行 / 下行',
            'drawer.up': '上行', 'drawer.down': '下行', 'drawer.legacyNote': '仅含历史总量，尚无上下行拆分数据',
            'drawer.quotaTitle': '配额与账期', 'drawer.resetDay': '账期重置日', 'drawer.resetDayVal': '每月 {d} 号',
            'drawer.noReset': '不自动重置', 'drawer.lastReset': '上次重置', 'drawer.group': '所属分组',
            'drawer.pauseReason': '状态说明', 'drawer.reasonManual': '手动暂停（账期重置不会自动恢复）',
            'drawer.reasonQuota': '流量超额断流（重置流量或调高配额后可启用）', 'drawer.reasonNormal': '正常转发中',
            'drawer.enableToggle': '规则开关',
            'realm.title': 'Realm 转发规则', 'realm.addTitle': '添加 Realm 规则',
            'realm.listenPort': '监听端口', 'realm.network': '协议', 'realm.target': '目标地址', 'realm.note': '备注',
            'realm.empty': '暂无 Realm 规则', 'realm.fetchFail': '获取 Realm 规则失败',
            'realm.added': 'Realm 规则已添加', 'realm.deleted': 'Realm 规则已删除', 'realm.confirmDelete': '确定删除此 Realm 规则？',
            'overview.node': '节点', 'overview.online': '在线', 'overview.offline': '离线',
            'overview.rules': '规则数', 'overview.used': '流量 / 配额', 'overview.lastUpdate': '速率 / 更新',
            'nodes.deployedTitle': '本地已部署代理节点', 'nodes.emptyDeployed': '暂无已部署节点（可通过脚本安装 Xray Reality 或 Shadowsocks）',
            'nodes.fetchFail': '获取节点信息失败', 'nodes.copyHint': '点击复制连接链接',
            'nodes.localTag': '本机', 'nodes.remoteTag': '受控节点', 'nodes.noHostStats': '非 Linux 或暂未采集到主机指标',
            'nodes.viewRules': '展开规则', 'nodes.hideRules': '收起规则', 'nodes.noRules': '该节点暂无规则',
            'nodeManage.addTitle': '添加监控节点', 'nodeManage.name': '节点名称', 'nodeManage.url': '节点地址',
            'nodeManage.token': 'Metrics Token', 'nodeManage.add': '添加节点',
            'remote.protoType': '协议类型', 'remote.port': '端口', 'remote.method': '加密方式',
            'remote.password': '新密码（留空不修改）', 'remote.hint': '留空的字段不会被修改，提交后将重启对应服务。',
            'remote.submit': '保存并重启', 'remote.editBtn': '远程配置',
            'sys.serviceTitle': 'nftables 服务控制', 'sys.serviceControls': 'SERVICE OPERATIONS:',
            'sys.gfwLabel': 'GFW 连通性', 'sys.gfwOk': '正常', 'sys.osLabel': '系统环境',
            'sys.uptimeLabel': '运行时长', 'sys.verLabel': '面板版本',
            'sys.prefsTitle': '界面与账户', 'sys.prefsTag': 'PREFERENCES:',
            'sys.themeLabel': '外观主题', 'sys.themeHint': '默认暗色，支持浅色与跟随系统',
            'sys.langLabel': '显示语言', 'sys.langHint': '中英双语即时切换',
            'theme.dark': '暗色', 'theme.light': '浅色', 'theme.system': '跟随系统',
            'theme.short.dark': 'DARK', 'theme.short.light': 'LIGHT', 'theme.short.system': 'AUTO',
            'svc.start': '启动', 'svc.stop': '停止', 'svc.restart': '重启重载',
            'tg.title': 'Telegram 推送配置', 'tg.reportTime': '每日报告时间',
            'tg.enabled': '启用 Telegram 推送', 'tg.dailyReport': '每日流量报告',
            'tg.alertQuota': '配额用尽告警', 'tg.alertGfw': 'GFW 封锁告警',
            'tg.saveBtn': '保存配置', 'tg.testBtn': '测试发送',
            'tg.saved': 'TG 配置已保存', 'tg.tested': '测试消息已发送',
            'pwd.title': '修改密码', 'pwd.old': '当前密码', 'pwd.new': '新密码（至少 8 位）',
            'pwd.confirmLabel': '确认新密码', 'pwd.confirm': '确认修改', 'pwd.changing': '修改中...',
            'status.running': '运行中', 'status.stopped': '已停止', 'status.unknown': '未知',
            'status.active': '正常', 'status.paused': '已暂停', 'status.exceeded': '已超额',
            'status.unreachable': '目标不通',
            'traffic.unlimited': '不限额',
            'gfw.blocked': '检测到服务器 IP 可能被墙（无法连接国内网络），所有中转链路已中断',
            'gfw.statusBlocked': '入口被墙',
            'err.sessionExpired': '登录已过期，正在跳转登录页',
            'err.notSupported': '当前后端暂不支持此接口',
            'toast.addOk': '{proto} 规则已添加', 'toast.editOk': '规则已更新',
            'toast.deleteOk': '规则已删除', 'toast.resetOk': '流量已重置',
            'toast.enabledOk': '规则已启用', 'toast.disabledOk': '规则已暂停',
            'toast.batchOk': '成功添加 {n} 条规则', 'toast.batchPartial': '成功添加 {n} 条，{f} 条失败',
            'toast.startOk': '服务已启动', 'toast.stopOk': '服务已停止', 'toast.restartOk': '服务已重启',
            'toast.pwdOk': '密码修改成功', 'toast.pwdMismatch': '两次输入的新密码不一致',
            'toast.pwdShort': '新密码至少 8 个字符', 'toast.pwdEmpty': '请填写所有密码字段',
            'toast.editEmpty': '本机端口、目标地址和端口不能为空', 'toast.addEmpty': '请填写所有必填字段',
            'toast.batchEmpty': '请输入规则', 'toast.batchFormat': '格式错误: {line}', 'toast.batchNone': '未解析到有效规则',
            'toast.copied': '连接链接已复制', 'toast.nodeAdded': '监控节点已添加', 'toast.nodeDeleted': '监控节点已删除',
            'toast.nodeEmpty': '节点名称、地址和 Token 不能为空',
            'toast.confirmDelete': '确定删除此转发规则？',
            'toast.confirmReset': '确定清零该规则已用流量并尝试恢复转发？',
            'toast.confirmDeleteNode': '确定删除此监控节点？',
            'toast.noRemoteChanges': '未填写任何修改项', 'toast.remoteUpdated': '远程配置已更新',
            'search.rulesPh': '搜索名称、端口、目标地址或分组...',
            'search.nodesPh': '搜索节点名称或地址...'
        },
        en: {
            'nav.overview': 'Overview', 'nav.groupForward': 'Forwarding', 'nav.rules': 'Rules',
            'nav.realm': 'Realm Tunnels', 'nav.groupInfra': 'Infrastructure', 'nav.nodes': 'Nodes',
            'nav.groupSystem': 'System', 'nav.system': 'System & Bot',
            'nav.password': 'Password', 'nav.logout': 'Logout',
            'tab.overview': 'Home', 'tab.rules': 'Rules', 'tab.realm': 'Realm', 'tab.nodes': 'Nodes', 'tab.more': 'More',
            'view.overview': 'Overview', 'view.rules': 'Forward Rules', 'view.realm': 'Realm Tunnels',
            'view.nodes': 'Nodes & Monitor', 'view.more': 'System & Settings',
            'sub.overview': 'NFTABLES TELEMETRY · AUTO REFRESH 30S',
            'sub.rules': 'DUAL-STACK PORT FORWARDING · TCP + UDP',
            'sub.realm': 'REALM TUNNEL ENDPOINTS',
            'sub.nodes': 'HOST METRICS & MANAGED CLUSTER',
            'sub.more': 'SERVICE CONTROL · TELEGRAM · PREFERENCES',
            'btn.refresh': 'Refresh', 'btn.all': 'All', 'btn.cancel': 'Cancel', 'btn.save': 'Save Changes',
            'btn.newRule': 'New Rule', 'btn.batchImport': 'Batch Import', 'btn.addRealm': 'Add Realm', 'btn.addNode': 'Add Node',
            'common.loading': 'Loading...', 'common.noData': 'No data', 'common.ungrouped': 'Ungrouped',
            'kpi.rules': 'Forward Rules', 'kpi.realm': 'Realm Tunnels', 'kpi.nodes': 'Nodes',
            'kpi.allNormal': 'All healthy', 'kpi.onlineRate': '{pct}% online', 'kpi.activeRate': '{pct}% active',
            'kpi.emptyRules': 'No rules', 'kpi.realmReady': '{n} configured',
            'ov.nodesTitle': 'Nodes', 'ov.rulesTitle': 'Forward Rules', 'ov.trafficTitle': 'Traffic Telemetry',
            'ov.trafficTag': 'TELEMETRY:', 'ov.totalTraffic': 'Cumulative Traffic',
            'ov.last24h': 'Last 24h', 'ov.peak': 'Peak {val} ({hour})', 'ov.hourlyEmpty': 'No 24h hourly telemetry yet',
            'ov.rankEmpty': 'No rule traffic recorded', 'ov.localHost': 'Local Host',
            'filter.all': 'All', 'filter.active': 'Active', 'filter.manual': 'Paused',
            'filter.quota': 'Quota Exceeded', 'filter.unreachable': 'Unreachable', 'filter.allGroups': 'All Groups',
            'viewMode.group': 'Grouped', 'viewMode.table': 'Table', 'viewMode.card': 'Cards',
            'tbl.name': 'Name / Group', 'tbl.route': 'Route', 'tbl.proto': 'Type',
            'tbl.traffic': 'Traffic / Quota', 'tbl.status': 'Status', 'tbl.switch': 'Enabled', 'tbl.actions': 'Actions',
            'rules.targetAddr': 'Target Address', 'rules.empty': 'No matching forward rules', 'rules.fetchFail': 'Failed to load rules',
            'rules.edit': 'Edit', 'rules.delete': 'Delete', 'rules.reset': 'Reset',
            'rules.count': '{n} rules', 'rules.groupCount': '{n} rules',
            'page.perPage': 'Per page', 'page.prev': 'Prev', 'page.next': 'Next',
            'add.modalTitle': 'New Forward Rule', 'add.tabSingle': 'Single', 'add.tabBatch': 'Batch Import',
            'add.ipv6Notice': 'IPv6 targets will be bracketed automatically and forwarded via inet dual-stack table.',
            'add.localPort': 'Local Port', 'add.targetPort': 'Target Port', 'add.note': 'Name / Note (optional)',
            'add.group': 'Group (optional, ≤32 chars)', 'add.quota': 'Monthly Quota GB (0=unlimited)',
            'add.resetDay': 'Billing Reset Day (1-31)', 'add.submit': 'Add Rule',
            'batch.group': 'Group for Batch (optional)', 'batch.lines': 'One rule per line',
            'batch.hint': 'IPv4: local:ip:port | IPv6: local:[ipv6]:port',
            'batch.submit': 'Import Rules',
            'edit.title': 'Edit Forward Rule',
            'proto.v4Label': 'Target IPv4 / Domain', 'proto.v4Ph': 'e.g. 6.6.6.6 or example.com',
            'proto.v6Label': 'Target IPv6 Address', 'proto.v6Ph': 'e.g. 2001:db8::1',
            'drawer.routeLocal': 'Inbound Port', 'drawer.routeTarget': 'Target Endpoint', 'drawer.routeProto': 'Stack',
            'drawer.usedTotal': 'Total Used', 'drawer.upDown': 'Upload / Download',
            'drawer.up': 'Up', 'drawer.down': 'Down', 'drawer.legacyNote': 'Legacy total only; up/down breakdown pending',
            'drawer.quotaTitle': 'Quota & Billing Cycle', 'drawer.resetDay': 'Reset Day', 'drawer.resetDayVal': 'Day {d} monthly',
            'drawer.noReset': 'Disabled', 'drawer.lastReset': 'Last Reset', 'drawer.group': 'Group',
            'drawer.pauseReason': 'State Info', 'drawer.reasonManual': 'Manually paused (preserved across billing reset)',
            'drawer.reasonQuota': 'Stopped by quota limit (reset traffic or raise quota to resume)', 'drawer.reasonNormal': 'Forwarding active',
            'drawer.enableToggle': 'Rule Enabled',
            'realm.title': 'Realm Rules', 'realm.addTitle': 'Add Realm Rule',
            'realm.listenPort': 'Listen Port', 'realm.network': 'Network', 'realm.target': 'Target', 'realm.note': 'Note',
            'realm.empty': 'No Realm rules', 'realm.fetchFail': 'Failed to load Realm rules',
            'realm.added': 'Realm rule added', 'realm.deleted': 'Realm rule deleted', 'realm.confirmDelete': 'Delete this Realm rule?',
            'overview.node': 'Node', 'overview.online': 'Online', 'overview.offline': 'Offline',
            'overview.rules': 'Rules', 'overview.used': 'Traffic / Quota', 'overview.lastUpdate': 'Rate / Updated',
            'nodes.deployedTitle': 'Local Deployed Nodes', 'nodes.emptyDeployed': 'No deployed proxy nodes found on this host',
            'nodes.fetchFail': 'Failed to load node info', 'nodes.copyHint': 'Click to copy connection URI',
            'nodes.localTag': 'LOCAL', 'nodes.remoteTag': 'REMOTE', 'nodes.noHostStats': 'Host telemetry unavailable on this OS',
            'nodes.viewRules': 'Show Rules', 'nodes.hideRules': 'Hide Rules', 'nodes.noRules': 'No rules on this node',
            'nodeManage.addTitle': 'Add Monitor Node', 'nodeManage.name': 'Node Name', 'nodeManage.url': 'Node URL',
            'nodeManage.token': 'Metrics Token', 'nodeManage.add': 'Add Node',
            'remote.protoType': 'Protocol', 'remote.port': 'Port', 'remote.method': 'Cipher Method',
            'remote.password': 'New Password (blank to keep)', 'remote.hint': 'Blank fields stay unchanged. Service restarts on save.',
            'remote.submit': 'Save & Restart', 'remote.editBtn': 'Remote Config',
            'sys.serviceTitle': 'nftables Service Control', 'sys.serviceControls': 'SERVICE OPERATIONS:',
            'sys.gfwLabel': 'GFW Status', 'sys.gfwOk': 'Normal', 'sys.osLabel': 'OS / Arch',
            'sys.uptimeLabel': 'Host Uptime', 'sys.verLabel': 'Panel Version',
            'sys.prefsTitle': 'Appearance & Account', 'sys.prefsTag': 'PREFERENCES:',
            'sys.themeLabel': 'Color Theme', 'sys.themeHint': 'Dark default with Light and System modes',
            'sys.langLabel': 'Language', 'sys.langHint': 'Switch between Chinese and English',
            'theme.dark': 'Dark', 'theme.light': 'Light', 'theme.system': 'System',
            'theme.short.dark': 'DARK', 'theme.short.light': 'LIGHT', 'theme.short.system': 'AUTO',
            'svc.start': 'Start', 'svc.stop': 'Stop', 'svc.restart': 'Restart',
            'tg.title': 'Telegram Notifications', 'tg.reportTime': 'Daily Report Time',
            'tg.enabled': 'Enable Telegram Bot', 'tg.dailyReport': 'Daily Traffic Report',
            'tg.alertQuota': 'Quota Exceeded Alert', 'tg.alertGfw': 'GFW Block Alert',
            'tg.saveBtn': 'Save Config', 'tg.testBtn': 'Send Test',
            'tg.saved': 'Telegram config saved', 'tg.tested': 'Test message sent',
            'pwd.title': 'Change Password', 'pwd.old': 'Current Password', 'pwd.new': 'New Password (min 8 chars)',
            'pwd.confirmLabel': 'Confirm New Password', 'pwd.confirm': 'Update Password', 'pwd.changing': 'Saving...',
            'status.running': 'Running', 'status.stopped': 'Stopped', 'status.unknown': 'Unknown',
            'status.active': 'Active', 'status.paused': 'Paused', 'status.exceeded': 'Exceeded',
            'status.unreachable': 'Unreachable',
            'traffic.unlimited': 'Unlimited',
            'gfw.blocked': 'Server IP may be blocked by GFW (domestic network unreachable)',
            'gfw.statusBlocked': 'GFW Blocked',
            'err.sessionExpired': 'Session expired, redirecting...',
            'err.notSupported': 'Endpoint not available on current backend',
            'toast.addOk': '{proto} rule added', 'toast.editOk': 'Rule updated',
            'toast.deleteOk': 'Rule deleted', 'toast.resetOk': 'Traffic reset',
            'toast.enabledOk': 'Rule enabled', 'toast.disabledOk': 'Rule paused',
            'toast.batchOk': '{n} rules imported', 'toast.batchPartial': '{n} imported, {f} failed',
            'toast.startOk': 'Service started', 'toast.stopOk': 'Service stopped', 'toast.restartOk': 'Service restarted',
            'toast.pwdOk': 'Password updated', 'toast.pwdMismatch': 'Passwords do not match',
            'toast.pwdShort': 'Password must be at least 8 characters', 'toast.pwdEmpty': 'Please fill in all fields',
            'toast.editEmpty': 'Local port, target address and port are required', 'toast.addEmpty': 'Please fill in required fields',
            'toast.batchEmpty': 'Please enter rules', 'toast.batchFormat': 'Invalid format: {line}', 'toast.batchNone': 'No valid rules found',
            'toast.copied': 'Link copied to clipboard', 'toast.nodeAdded': 'Monitor node added', 'toast.nodeDeleted': 'Monitor node deleted',
            'toast.nodeEmpty': 'Name, URL and Token are required',
            'toast.confirmDelete': 'Delete this forward rule?',
            'toast.confirmReset': 'Reset traffic counter and resume if quota-limited?',
            'toast.confirmDeleteNode': 'Delete this monitor node?',
            'toast.noRemoteChanges': 'No fields modified', 'toast.remoteUpdated': 'Remote config updated',
            'search.rulesPh': 'Search name, port, target or group...',
            'search.nodesPh': 'Search node name or URL...'
        }
    };

    let currentLang = localStorage.getItem('nft_lang') || 'zh';
    let themePref = localStorage.getItem('nft_theme') || 'dark';
    const themeOrder = ['dark', 'light', 'system'];

    function t(key, vars) {
        let text = (I18N[currentLang] && I18N[currentLang][key]) || I18N.zh[key] || key;
        if (vars) {
            Object.keys(vars).forEach(k => {
                text = text.replace('{' + k + '}', vars[k]);
            });
        }
        return text;
    }

    // ------------------------------------------------------------
    //  应用状态
    // ------------------------------------------------------------
    const state = {
        activeView: 'overview',
        rules: [],
        totalRules: 0,
        page: 1,
        pageSize: 50,
        ruleSearch: '',
        ruleStatusFilter: 'all',
        ruleGroupFilter: 'all',
        rulesViewMode: localStorage.getItem('nft_rules_mode') || 'group',
        collapsedGroups: new Set(),
        drawerRuleId: null,
        addTab: 'single',
        addProto: 'ipv4',

        serviceStatus: null,
        gfwBlocked: false,
        systemStats: null,
        systemStatsSupported: true,
        hourlyData: null,
        hourlySupported: true,

        realmRules: [],
        realmLoaded: false,

        overviewNodes: [],
        manageNodes: [],
        deployedNodes: [],
        nodesLoaded: false,
        nodeSearch: '',
        nodeFilter: 'all',
        nodesViewMode: localStorage.getItem('nft_nodes_mode') || 'card',
        expandedNodeIds: new Set(),

        tgLoaded: false
    };

    // ------------------------------------------------------------
    //  主题与语言
    // ------------------------------------------------------------
    function applyTheme() {
        const isLight = themePref === 'light' ||
            (themePref === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches);
        document.documentElement.setAttribute('data-theme', isLight ? 'light' : 'dark');
        const label = t('theme.short.' + themePref);
        const sideBtn = document.getElementById('sideThemeBtn');
        const mBtn = document.getElementById('mThemeBtn');
        if (sideBtn) sideBtn.textContent = label;
        if (mBtn) mBtn.textContent = label;
        document.querySelectorAll('#themePill button').forEach(b => {
            b.classList.toggle('on', b.dataset.themeVal === themePref);
        });
    }

    function setTheme(pref) {
        themePref = pref;
        localStorage.setItem('nft_theme', pref);
        applyTheme();
    }

    function cycleTheme() {
        const next = themeOrder[(themeOrder.indexOf(themePref) + 1) % themeOrder.length];
        setTheme(next);
    }

    if (window.matchMedia) {
        window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => {
            if (themePref === 'system') applyTheme();
        });
    }

    function applyI18n() {
        document.querySelectorAll('[data-i18n]').forEach(el => {
            const key = el.getAttribute('data-i18n');
            const val = t(key);
            if (val !== key) el.textContent = val;
        });
        const langLabel = currentLang === 'zh' ? 'EN' : '中文';
        const sLang = document.getElementById('sideLangBtn');
        const mLang = document.getElementById('mLangBtn');
        if (sLang) sLang.textContent = langLabel;
        if (mLang) mLang.textContent = langLabel;
        document.querySelectorAll('#langPill button').forEach(b => {
            b.classList.toggle('on', b.dataset.langVal === currentLang);
        });
        const rs = document.getElementById('ruleSearchInput');
        if (rs) rs.placeholder = t('search.rulesPh');
        const ns = document.getElementById('nodeSearchInput');
        if (ns) ns.placeholder = t('search.nodesPh');
        updateTopbar();
        applyProtocolUI();
        applyTheme();
        renderAll();
    }

    function setLang(lang) {
        currentLang = lang;
        localStorage.setItem('nft_lang', lang);
        applyI18n();
    }

    function showToast(message, type = 'info') {
        const prev = document.querySelector('.toast');
        if (prev) prev.remove();
        const el = document.createElement('div');
        el.className = `toast ${type}`;
        el.textContent = message;
        document.body.appendChild(el);
        setTimeout(() => el.remove(), 3500);
    }

    // ------------------------------------------------------------
    //  弹窗与抽屉通用控制
    // ------------------------------------------------------------
    function openModal(id) {
        const el = document.getElementById(id);
        if (el) el.classList.add('show');
    }

    function closeModal(id) {
        const el = document.getElementById(id);
        if (el) el.classList.remove('show');
    }

    document.querySelectorAll('[data-close]').forEach(btn => {
        btn.addEventListener('click', () => closeModal(btn.dataset.close));
    });
    document.querySelectorAll('.overlay').forEach(ov => {
        ov.addEventListener('click', (e) => {
            if (e.target === ov) ov.classList.remove('show');
        });
    });

    function closeRuleDrawer() {
        state.drawerRuleId = null;
        document.getElementById('ruleDrawerOverlay').classList.remove('show');
        const dr = document.getElementById('ruleDrawer');
        dr.classList.remove('show');
        dr.setAttribute('aria-hidden', 'true');
    }

    document.getElementById('closeDrawerBtn').addEventListener('click', closeRuleDrawer);
    document.getElementById('ruleDrawerOverlay').addEventListener('click', closeRuleDrawer);

    document.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
            closeRuleDrawer();
            document.querySelectorAll('.overlay.show').forEach(ov => ov.classList.remove('show'));
        }
    });

    // ------------------------------------------------------------
    //  顶栏与导航视图切换
    // ------------------------------------------------------------
    function updateTopbar() {
        const title = document.getElementById('pageTitle');
        const sub = document.getElementById('pageSub');
        const pBtn = document.getElementById('topPrimaryBtn');
        const pLbl = document.getElementById('topPrimaryLabel');

        if (title) title.textContent = t('view.' + state.activeView);
        if (sub) sub.textContent = t('sub.' + state.activeView);

        if (pBtn && pLbl) {
            if (state.activeView === 'overview' || state.activeView === 'rules') {
                pBtn.hidden = false;
                pLbl.textContent = t('btn.newRule');
            } else if (state.activeView === 'realm') {
                pBtn.hidden = false;
                pLbl.textContent = t('btn.addRealm');
            } else if (state.activeView === 'nodes') {
                pBtn.hidden = false;
                pLbl.textContent = t('btn.addNode');
            } else {
                pBtn.hidden = true;
            }
        }
    }

    function switchView(viewId) {
        if (!document.getElementById('view-' + viewId)) return;
        state.activeView = viewId;
        document.querySelectorAll('.sidebar .nav-item[data-view], .tabbar button[data-view]').forEach(el => {
            el.classList.toggle('active', el.dataset.view === viewId);
        });
        document.querySelectorAll('.view').forEach(v => {
            v.classList.toggle('active', v.id === 'view-' + viewId);
        });
        updateTopbar();

        if (viewId === 'overview') {
            fetchRules();
            fetchHourlyTraffic();
            fetchSystemStats();
            fetchNodesAll();
            if (!state.realmLoaded) fetchRealmRules();
        } else if (viewId === 'rules') {
            fetchRules();
        } else if (viewId === 'realm') {
            fetchRealmRules();
        } else if (viewId === 'nodes') {
            fetchSystemStats();
            fetchNodesAll();
        } else if (viewId === 'more') {
            fetchServiceStatus();
            fetchSystemStats();
            loadTgConfig();
        }
    }

    document.querySelectorAll('.sidebar .nav-item[data-view], .tabbar button[data-view]').forEach(el => {
        el.addEventListener('click', () => switchView(el.dataset.view));
    });
    document.querySelectorAll('[data-jump]').forEach(el => {
        el.addEventListener('click', () => switchView(el.dataset.jump));
    });

    document.getElementById('topPrimaryBtn').addEventListener('click', () => {
        if (state.activeView === 'overview' || state.activeView === 'rules') {
            openAddRuleModal('single');
        } else if (state.activeView === 'realm') {
            openModal('addRealmModal');
        } else if (state.activeView === 'nodes') {
            openModal('addNodeModal');
        }
    });

    document.getElementById('topRefreshBtn').addEventListener('click', () => {
        fetchServiceStatus();
        if (state.activeView === 'overview') {
            fetchRules();
            fetchHourlyTraffic();
            fetchSystemStats();
            fetchNodesAll();
            fetchRealmRules();
        } else if (state.activeView === 'rules') {
            fetchRules();
        } else if (state.activeView === 'realm') {
            fetchRealmRules();
        } else if (state.activeView === 'nodes') {
            fetchSystemStats();
            fetchNodesAll();
        } else if (state.activeView === 'more') {
            fetchSystemStats();
            loadTgConfig();
        }
    });

    // ------------------------------------------------------------
    //  数据请求层（支持优雅降级）
    // ------------------------------------------------------------
    async function fetchServiceStatus() {
        try {
            const data = await apiFetch('/api/service/status');
            state.serviceStatus = data.status || null;
            if (data.gfw_blocked !== undefined) {
                state.gfwBlocked = data.gfw_blocked === true;
            }
        } catch {
            state.serviceStatus = null;
        }
        renderStatus();
        renderOverview();
        if (state.activeView === 'rules') renderRules();
    }

    async function fetchSystemStats() {
        if (!state.systemStatsSupported) return;
        try {
            const data = await apiFetch('/api/system/stats');
            state.systemStats = data;
            if (data && data.nftables && data.nftables.status) {
                state.serviceStatus = data.nftables.status;
            }
            renderStatus();
            renderOverview();
            renderNodes();
            renderSystemInfo();
        } catch (err) {
            if (err && err.status === 404) {
                state.systemStatsSupported = false;
            }
            state.systemStats = null;
            renderNodes();
            renderSystemInfo();
        }
    }

    async function fetchHourlyTraffic() {
        if (!state.hourlySupported) return;
        try {
            const data = await apiFetch('/api/traffic/hourly');
            state.hourlyData = data;
            renderHourlyChart();
        } catch (err) {
            if (err && err.status === 404) {
                state.hourlySupported = false;
            }
            state.hourlyData = null;
            renderHourlyChart();
        }
    }

    async function fetchRules() {
        try {
            const data = await apiFetch(`/api/rules?page=${state.page}&size=${state.pageSize}`, {
                headers: { 'Cache-Control': 'no-cache' }
            });
            state.totalRules = data.total || 0;
            state.rules = Array.isArray(data.rules) ? data.rules : [];
            if (data.gfw_blocked !== undefined) {
                state.gfwBlocked = data.gfw_blocked === true;
            }
            renderStatus();
            updateGroupOptions();
            renderOverview();
            renderRules();
            if (state.drawerRuleId) {
                const fresh = state.rules.find(r => r.id === state.drawerRuleId);
                if (fresh) renderRuleDrawer(fresh);
                else closeRuleDrawer();
            }
        } catch {
            document.getElementById('rulesGroupedWrap').innerHTML =
                `<div class="panel"><div class="empty">${escapeHtml(t('rules.fetchFail'))}</div></div>`;
        }
    }

    async function fetchRealmRules() {
        try {
            const data = await apiFetch('/api/realm/rules');
            state.realmRules = Array.isArray(data.rules) ? data.rules : [];
            state.realmLoaded = true;
            renderRealm();
            renderOverview();
        } catch {
            state.realmRules = [];
            renderRealm(true);
        }
    }

    async function fetchNodesAll() {
        const [ovRes, mgRes, depRes] = await Promise.allSettled([
            apiFetch('/api/nodes/overview'),
            apiFetch('/api/nodes/manage'),
            apiFetch('/api/nodes')
        ]);
        if (ovRes.status === 'fulfilled') {
            state.overviewNodes = Array.isArray(ovRes.value.nodes) ? ovRes.value.nodes : [];
        }
        if (mgRes.status === 'fulfilled') {
            state.manageNodes = Array.isArray(mgRes.value.nodes) ? mgRes.value.nodes : [];
        }
        if (depRes.status === 'fulfilled') {
            state.deployedNodes = Array.isArray(depRes.value.nodes) ? depRes.value.nodes : [];
        }
        state.nodesLoaded = true;
        renderOverview();
        renderNodes();
        renderDeployedNodes();
    }

    async function loadTgConfig() {
        try {
            const cfg = await apiFetch('/api/tg/config');
            state.tgLoaded = true;
            const setVal = (id, v) => { const e = document.getElementById(id); if (e) e.value = v; };
            const setChk = (id, v) => { const e = document.getElementById(id); if (e) e.checked = Boolean(v); };
            setVal('tgBotToken', cfg.bot_token || '');
            setVal('tgChatID', cfg.chat_id || '');
            setVal('tgReportTime', cfg.report_time || '08:00');
            setChk('tgEnabled', cfg.enabled);
            setChk('tgDailyReport', cfg.daily_report);
            setChk('tgAlertQuota', cfg.alert_quota);
            setChk('tgAlertGFW', cfg.alert_gfw);
        } catch {}
    }

    // ------------------------------------------------------------
    //  渲染：全局状态、GFW、系统信息
    // ------------------------------------------------------------
    function renderStatus() {
        const dot = document.getElementById('svcStatusDot');
        const txt = document.getElementById('svcStatusText');
        const sysTag = document.getElementById('sysSvcTag');
        const gfwBanner = document.getElementById('gfwBanner');
        const gfwText = document.getElementById('gfwBannerText');

        const isRunning = state.serviceStatus === '运行中';
        const isStopped = state.serviceStatus === '已停止';
        if (dot) dot.className = 'dot ' + (isRunning ? 'ok' : isStopped ? 'bad' : 'warn');
        const statusStr = isRunning ? t('status.running') : isStopped ? t('status.stopped') : t('status.unknown');
        if (txt) txt.textContent = 'NFT · ' + statusStr;
        if (sysTag) {
            sysTag.className = 'tag ' + (isRunning ? 'ok' : isStopped ? 'bad' : '');
            sysTag.textContent = statusStr;
        }
        if (gfwBanner && gfwText) {
            gfwBanner.hidden = !state.gfwBlocked;
            gfwText.textContent = t('gfw.blocked');
        }
        renderSystemInfo();
    }

    function renderSystemInfo() {
        const st = state.systemStats;
        const ver = (st && st.version) ? st.version : 'v--';
        const pv = document.getElementById('panelVersion');
        if (pv) pv.textContent = ver;
        const sv = document.getElementById('sysVersion');
        if (sv) sv.textContent = ver;
        const osEl = document.getElementById('sysOsInfo');
        if (osEl) osEl.textContent = st && st.os ? `${st.os}${st.num_cpu ? ' · ' + st.num_cpu + ' CPU' : ''}` : '--';
        const upEl = document.getElementById('sysUptime');
        if (upEl) upEl.textContent = st && st.uptime_seconds ? formatUptime(st.uptime_seconds) : '--';
        const gfwEl = document.getElementById('sysGfwStatus');
        if (gfwEl) {
            gfwEl.textContent = state.gfwBlocked ? t('gfw.statusBlocked') : t('sys.gfwOk');
            gfwEl.style.color = state.gfwBlocked ? 'var(--danger)' : 'var(--ok)';
        }
    }

    // ------------------------------------------------------------
    //  渲染：概览页
    // ------------------------------------------------------------
    function getMergedClusterNodes() {
        // 将本机节点 + 远端监控节点合并成统一列表，供概览与节点页共享
        const list = [];
        const st = state.systemStats;
        const localRunning = state.serviceStatus !== '已停止';
        const localUsed = state.rules.reduce((s, r) => s + (r.used_bytes || 0), 0);
        const localQuota = state.rules.reduce((s, r) => s + (r.quota_gb || 0), 0);
        list.push({
            id: '__local__',
            isLocal: true,
            name: t('ov.localHost'),
            url: (st && st.os ? st.os : 'localhost') + (st && st.version ? ' · ' + st.version : ''),
            online: localRunning,
            rulesCount: state.totalRules || state.rules.length,
            usedBytes: localUsed,
            quotaGB: localQuota,
            stats: st,
            rules: state.rules
        });

        const ovMap = new Map();
        state.overviewNodes.forEach(n => {
            ovMap.set(String(n.id || n.url), n);
        });

        const seen = new Set();
        state.manageNodes.forEach(m => {
            const key = String(m.id || m.url);
            seen.add(key);
            const ov = ovMap.get(key) || ovMap.get(String(m.url));
            const rules = (ov && Array.isArray(ov.rules)) ? ov.rules : [];
            list.push({
                id: m.id || key,
                isLocal: false,
                name: m.name || (ov && (ov.name || ov.hostname)) || m.url,
                url: m.url || (ov && ov.url) || '',
                tokenMasked: m.token_masked || '',
                online: ov ? Boolean(ov.online) : false,
                lastSeen: ov && ov.last_seen ? ov.last_seen : '',
                rulesCount: rules.length,
                usedBytes: rules.reduce((s, r) => s + (r.used_bytes || 0), 0),
                quotaGB: rules.reduce((s, r) => s + (r.quota_gb || 0), 0),
                rules
            });
        });

        state.overviewNodes.forEach(ov => {
            const key = String(ov.id || ov.url);
            if (seen.has(key)) return;
            const rules = Array.isArray(ov.rules) ? ov.rules : [];
            list.push({
                id: ov.id || key,
                isLocal: false,
                name: ov.name || ov.hostname || ov.url,
                url: ov.url || '',
                online: Boolean(ov.online),
                lastSeen: ov.last_seen || '',
                rulesCount: rules.length,
                usedBytes: rules.reduce((s, r) => s + (r.used_bytes || 0), 0),
                quotaGB: rules.reduce((s, r) => s + (r.quota_gb || 0), 0),
                rules
            });
        });

        return list;
    }

    function renderOverview() {
        const rules = state.rules;
        const totalRules = state.totalRules || rules.length;
        const activeRules = rules.filter(r => r.enabled !== false && r.reachable !== false).length;
        const nodes = getMergedClusterNodes();
        const onlineNodes = nodes.filter(n => n.online).length;
        const realmTotal = state.realmRules.length;

        // 侧边栏计数
        const nc1 = document.getElementById('navRulesCount');
        const nc2 = document.getElementById('navRealmCount');
        const nc3 = document.getElementById('navNodesCount');
        if (nc1) nc1.textContent = String(totalRules);
        if (nc2) nc2.textContent = String(realmTotal);
        if (nc3) nc3.textContent = String(nodes.length);

        // 顶部 3 格 KPI
        const kpiRulesVal = document.getElementById('kpiRulesVal');
        const kpiRulesDot = document.getElementById('kpiRulesDot');
        const kpiRulesFoot = document.getElementById('kpiRulesFoot');
        if (kpiRulesVal) {
            kpiRulesVal.innerHTML = `${escapeHtml(activeRules)}<small>/${escapeHtml(totalRules)}</small>`;
            const pct = totalRules > 0 ? Math.round((activeRules / totalRules) * 100) : 0;
            kpiRulesDot.className = 'dot ' + (totalRules === 0 ? 'off' : activeRules === totalRules ? 'ok' : 'warn');
            kpiRulesFoot.textContent = totalRules === 0
                ? t('kpi.emptyRules')
                : activeRules === totalRules ? t('kpi.allNormal') : t('kpi.activeRate', { pct });
        }

        const kpiRealmVal = document.getElementById('kpiRealmVal');
        const kpiRealmDot = document.getElementById('kpiRealmDot');
        const kpiRealmFoot = document.getElementById('kpiRealmFoot');
        if (kpiRealmVal) {
            kpiRealmVal.textContent = String(realmTotal);
            kpiRealmDot.className = 'dot ' + (realmTotal > 0 ? 'ok' : 'off');
            kpiRealmFoot.textContent = realmTotal > 0 ? t('kpi.realmReady', { n: realmTotal }) : t('kpi.emptyRules');
        }

        const kpiNodesVal = document.getElementById('kpiNodesVal');
        const kpiNodesDot = document.getElementById('kpiNodesDot');
        const kpiNodesFoot = document.getElementById('kpiNodesFoot');
        if (kpiNodesVal) {
            kpiNodesVal.innerHTML = `${escapeHtml(onlineNodes)}<small>/${escapeHtml(nodes.length)}</small>`;
            const pct = nodes.length > 0 ? Math.round((onlineNodes / nodes.length) * 100) : 0;
            kpiNodesDot.className = 'dot ' + (onlineNodes === nodes.length ? 'ok' : onlineNodes > 0 ? 'warn' : 'bad');
            kpiNodesFoot.textContent = t('kpi.onlineRate', { pct });
        }

        // 节点简表
        const ovNodesCount = document.getElementById('ovNodesCount');
        const ovNodesList = document.getElementById('ovNodesList');
        if (ovNodesCount) ovNodesCount.textContent = `${onlineNodes}/${nodes.length}`;
        if (ovNodesList) {
            ovNodesList.innerHTML = nodes.slice(0, 6).map(n => {
                const sub = n.isLocal && n.stats && (n.stats.cpu_percent || n.stats.mem_percent)
                    ? `CPU ${n.stats.cpu_percent.toFixed(0)}% · MEM ${n.stats.mem_percent.toFixed(0)}%`
                    : (n.url || 'localhost');
                return `<div class="nm">
                    <span class="dot ${n.online ? 'ok' : 'bad'}"></span>
                    <div>
                        <div class="nm-name">${escapeHtml(n.name)}</div>
                        <div class="nm-sub">${escapeHtml(sub)}</div>
                    </div>
                    <div class="nm-right">${escapeHtml(t('rules.count', { n: n.rulesCount }))}</div>
                </div>`;
            }).join('');
        }

        // 转发规则简表
        const ovRulesCount = document.getElementById('ovRulesCount');
        const ovRulesList = document.getElementById('ovRulesList');
        if (ovRulesCount) ovRulesCount.textContent = `${activeRules}/${totalRules}`;
        if (ovRulesList) {
            if (rules.length === 0) {
                ovRulesList.innerHTML = `<li class="empty" style="display:block;cursor:default">${escapeHtml(t('rules.empty'))}</li>`;
            } else {
                ovRulesList.innerHTML = rules.slice(0, 6).map(r => {
                    const st = ruleStatusInfo(r);
                    const name = ruleDisplayName(r);
                    const target = `${r.remote_addr}:${r.remote_port}`;
                    return `<li data-open-rule="${escapeHtml(r.id)}">
                        <div class="rn"><span class="dot ${st.dot}"></span><span>${escapeHtml(name)}</span></div>
                        <div class="ra">:${escapeHtml(r.local_port)} &rarr; ${escapeHtml(target)}</div>
                        <div class="rt">${escapeHtml(formatBytes(r.used_bytes || 0))}</div>
                    </li>`;
                }).join('');
            }
        }

        // 累计流量与上下行
        const totalBytes = rules.reduce((s, r) => s + (r.used_bytes || 0), 0);
        const totalUp = rules.reduce((s, r) => s + (r.bytes_up || 0), 0);
        const totalDown = rules.reduce((s, r) => s + (r.bytes_down || 0), 0);
        const totalEl = document.getElementById('ovTotalTraffic');
        const upEl = document.getElementById('ovUpTraffic');
        const dnEl = document.getElementById('ovDownTraffic');
        if (totalEl) totalEl.textContent = formatBytes(totalBytes);
        if (upEl) upEl.textContent = formatBytes(totalUp);
        if (dnEl) dnEl.textContent = formatBytes(totalDown);

        // 按规则流量进度条排行
        const rankList = document.getElementById('ovRankList');
        if (rankList) {
            const sorted = [...rules].sort((a, b) => (b.used_bytes || 0) - (a.used_bytes || 0)).slice(0, 6);
            const maxUsed = sorted.length > 0 ? Math.max(1, sorted[0].used_bytes || 0) : 1;
            if (sorted.length === 0) {
                rankList.innerHTML = `<li class="empty" style="cursor:default">${escapeHtml(t('ov.rankEmpty'))}</li>`;
            } else {
                rankList.innerHTML = sorted.map((r, i) => {
                    const used = r.used_bytes || 0;
                    const pct = used > 0 ? Math.max(2, (used / maxUsed) * 100) : 0;
                    const grp = (r.group || '').trim();
                    return `<li data-open-rule="${escapeHtml(r.id)}">
                        <div class="rk-row">
                            <span><strong>${escapeHtml(ruleDisplayName(r))}</strong>${grp ? `<span class="grp">${escapeHtml(grp)}</span>` : ''}</span>
                            <span class="mono">${escapeHtml(formatBytes(used))}</span>
                        </div>
                        <div class="bar ${i === 0 && used > 0 ? 'accent' : ''}"><i style="width:${pct.toFixed(1)}%"></i></div>
                    </li>`;
                }).join('');
            }
        }

        renderHourlyChart();
    }

    function renderHourlyChart() {
        const wrap = document.getElementById('hourlyChartWrap');
        const emptyEl = document.getElementById('hourlyChartEmpty');
        const total24 = document.getElementById('ov24hTotal');
        const peakEl = document.getElementById('ov24hPeak');
        const chartY = document.getElementById('chartY');
        const chartBars = document.getElementById('chartBars');
        const chartX = document.getElementById('chartX');

        const data = state.hourlyData;
        if (!data || !Array.isArray(data.hours) || data.hours.length === 0) {
            if (wrap) wrap.hidden = true;
            if (emptyEl) emptyEl.hidden = false;
            if (total24) total24.textContent = '--';
            if (peakEl) peakEl.textContent = t('common.noData');
            return;
        }

        if (wrap) wrap.hidden = false;
        if (emptyEl) emptyEl.hidden = true;

        const hours = data.hours;
        const maxVal = Math.max(...hours.map(h => h.bytes || 0), 0);
        const peakHour = (data.peak && data.peak.hour) ? data.peak.hour : '';
        const peakBytes = (data.peak && data.peak.bytes) ? data.peak.bytes : maxVal;

        if (total24) total24.textContent = formatBytes(data.total_bytes || 0);
        if (peakEl) {
            peakEl.textContent = peakBytes > 0 && peakHour
                ? t('ov.peak', { val: formatBytes(peakBytes), hour: formatHourLabel(peakHour) })
                : t('common.noData');
        }

        if (chartY) {
            const top = maxVal > 0 ? formatBytesCompact(maxVal) : '0';
            const mid = maxVal > 0 ? formatBytesCompact(maxVal / 2) : '0';
            chartY.innerHTML = `<span>${escapeHtml(top)}</span><span>${escapeHtml(mid)}</span><span>0</span>`;
        }

        if (chartBars) {
            chartBars.innerHTML = hours.map((h, idx) => {
                const b = h.bytes || 0;
                const pct = maxVal > 0 ? Math.max(b > 0 ? 3 : 1, (b / maxVal) * 100) : 1;
                const isPeak = peakBytes > 0 && (peakHour ? h.hour === peakHour : b === maxVal);
                const lbl = formatHourLabel(h.hour);
                return `<div class="b${isPeak ? ' peak' : ''}" tabindex="0" style="height:${pct.toFixed(1)}%"
                    data-hour="${escapeHtml(lbl)}" data-bytes="${escapeHtml(formatBytes(b))}" data-idx="${idx}"></div>`;
            }).join('');
        }

        if (chartX) {
            const picks = [0, Math.floor(hours.length / 3), Math.floor((hours.length * 2) / 3), hours.length - 1];
            const uniq = [...new Set(picks.filter(i => i >= 0 && i < hours.length))];
            chartX.innerHTML = uniq.map(i => `<span>${escapeHtml(formatHourLabel(hours[i].hour))}</span>`).join('');
        }
    }

    // 柱状图悬停与键盘聚焦提示
    const chartBarsEl = document.getElementById('chartBars');
    const chartTipEl = document.getElementById('chartTip');
    function showBarTip(bar) {
        if (!bar || !chartTipEl) return;
        const rect = bar.getBoundingClientRect();
        chartTipEl.textContent = `${bar.dataset.hour} · ${bar.dataset.bytes}`;
        chartTipEl.style.left = `${rect.left + rect.width / 2}px`;
        chartTipEl.style.top = `${rect.top}px`;
        chartTipEl.hidden = false;
    }
    function hideBarTip() {
        if (chartTipEl) chartTipEl.hidden = true;
    }
    if (chartBarsEl) {
        chartBarsEl.addEventListener('mouseover', (e) => {
            const b = e.target.closest('.b');
            if (b) showBarTip(b);
        });
        chartBarsEl.addEventListener('mouseout', (e) => {
            if (!e.relatedTarget || !e.relatedTarget.closest || !e.relatedTarget.closest('#chartBars')) {
                hideBarTip();
            }
        });
        chartBarsEl.addEventListener('focusin', (e) => {
            const b = e.target.closest('.b');
            if (b) showBarTip(b);
        });
        chartBarsEl.addEventListener('focusout', hideBarTip);
        chartBarsEl.addEventListener('click', (e) => {
            const b = e.target.closest('.b');
            if (b) showBarTip(b);
        });
    }

    // ------------------------------------------------------------
    //  渲染：转发规则页（分组视图 + 表格视图 + 搜索筛选 + 开关）
    // ------------------------------------------------------------
    function updateGroupOptions() {
        const groups = [...new Set(state.rules.map(r => (r.group || '').trim()).filter(Boolean))].sort();
        const select = document.getElementById('ruleGroupFilter');
        const dl = document.getElementById('groupSuggestions');
        if (select) {
            const prev = state.ruleGroupFilter;
            select.innerHTML = `<option value="all">${escapeHtml(t('filter.allGroups'))}</option>` +
                groups.map(g => `<option value="${escapeHtml(g)}">${escapeHtml(g)}</option>`).join('') +
                `<option value="__none__">${escapeHtml(t('common.ungrouped'))}</option>`;
            if ([...select.options].some(o => o.value === prev)) {
                select.value = prev;
            } else {
                select.value = 'all';
                state.ruleGroupFilter = 'all';
            }
        }
        if (dl) {
            dl.innerHTML = groups.map(g => `<option value="${escapeHtml(g)}"></option>`).join('');
        }
    }

    function getFilteredRules() {
        const q = state.ruleSearch.trim().toLowerCase();
        const sf = state.ruleStatusFilter;
        const gf = state.ruleGroupFilter;
        return state.rules.filter(r => {
            if (q) {
                const hay = [r.note, r.local_port, r.remote_addr, r.remote_port, r.group]
                    .filter(Boolean).join(' ').toLowerCase();
                if (!hay.includes(q)) return false;
            }
            if (sf !== 'all') {
                const st = ruleStatusInfo(r);
                if (sf === 'ipv4' && isIPv6(r.remote_addr)) return false;
                if (sf === 'ipv6' && !isIPv6(r.remote_addr)) return false;
                if (sf === 'active' && st.key !== 'active') return false;
                if (sf === 'manual' && st.key !== 'manual') return false;
                if (sf === 'quota' && st.key !== 'quota') return false;
                if (sf === 'unreachable' && st.key !== 'unreachable') return false;
            }
            if (gf !== 'all') {
                const grp = (r.group || '').trim();
                if (gf === '__none__' && grp !== '') return false;
                if (gf !== '__none__' && grp !== gf) return false;
            }
            return true;
        });
    }

    function renderRules() {
        const filtered = getFilteredRules();
        const badge = document.getElementById('ruleTotalBadge');
        if (badge) badge.textContent = t('rules.count', { n: filtered.length });

        const groupedWrap = document.getElementById('rulesGroupedWrap');
        const tableWrap = document.getElementById('rulesTableWrap');
        const tableBody = document.getElementById('rulesTableBody');

        document.querySelectorAll('#rulesViewSeg button').forEach(b => {
            b.classList.toggle('on', b.dataset.mode === state.rulesViewMode);
        });

        groupedWrap.hidden = state.rulesViewMode !== 'group';
        tableWrap.hidden = state.rulesViewMode !== 'table';

        if (state.rulesViewMode === 'group') {
            if (filtered.length === 0) {
                groupedWrap.innerHTML = `<div class="panel"><div class="empty">${escapeHtml(t('rules.empty'))}</div></div>`;
            } else {
                const buckets = new Map();
                filtered.forEach(r => {
                    const g = (r.group || '').trim() || '__ungrouped__';
                    if (!buckets.has(g)) buckets.set(g, []);
                    buckets.get(g).push(r);
                });
                const keys = [...buckets.keys()].sort((a, b) => {
                    if (a === '__ungrouped__') return 1;
                    if (b === '__ungrouped__') return -1;
                    return a.localeCompare(b);
                });

                groupedWrap.innerHTML = keys.map(gk => {
                    const list = buckets.get(gk);
                    const gLabel = gk === '__ungrouped__' ? t('common.ungrouped') : gk;
                    const gBytes = list.reduce((s, r) => s + (r.used_bytes || 0), 0);
                    const collapsed = state.collapsedGroups.has(gk);
                    const rowsHtml = collapsed ? '' : list.map(r => buildRuleRowHtml(r)).join('');
                    return `<div class="panel group-block">
                        <button class="group-head${collapsed ? ' collapsed' : ''}" data-toggle-group="${escapeHtml(gk)}" type="button">
                            <svg class="ic sm chev" viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"></polyline></svg>
                            <span class="sq"></span>
                            <span class="gname">${escapeHtml(gLabel)}</span>
                            <span class="gcount">${escapeHtml(t('rules.groupCount', { n: list.length }))}</span>
                            <span class="gsum">${escapeHtml(formatBytes(gBytes))}</span>
                        </button>
                        <div>${rowsHtml}</div>
                    </div>`;
                }).join('');
            }
        } else {
            if (filtered.length === 0) {
                tableBody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(t('rules.empty'))}</td></tr>`;
            } else {
                tableBody.innerHTML = filtered.map((r, idx) => {
                    const st = ruleStatusInfo(r);
                    const v6 = isIPv6(r.remote_addr);
                    const used = r.used_bytes || 0;
                    const quota = r.quota_gb || 0;
                    const pct = quota > 0 ? Math.min(100, (used / (quota * 1024 * 1024 * 1024)) * 100) : 0;
                    const barCls = pct >= 100 ? 'bad' : pct >= 80 ? 'warn' : 'accent';
                    const grp = (r.group || '').trim();
                    const checked = r.enabled !== false ? 'checked' : '';
                    return `<tr class="clickable" data-open-rule="${escapeHtml(r.id)}">
                        <td class="mono muted">${(state.page - 1) * state.pageSize + idx + 1}</td>
                        <td>
                            <div style="font-weight:600">${escapeHtml(ruleDisplayName(r))}</div>
                            ${grp ? `<div class="mono muted" style="font-size:11px">${escapeHtml(grp)}</div>` : ''}
                        </td>
                        <td class="mono">:${escapeHtml(r.local_port)} <span style="color:var(--accent)">&rarr;</span> ${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</td>
                        <td><span class="tag">${v6 ? 'IPv6' : 'IPv4'}</span></td>
                        <td style="min-width:130px">
                            <div class="mono">${escapeHtml(formatBytes(used))}${quota > 0 ? ` / ${escapeHtml(quota)} GB` : ''}</div>
                            ${quota > 0 ? `<div class="bar" style="margin-top:5px"><i class="${barCls}" style="width:${pct.toFixed(1)}%"></i></div>` : ''}
                        </td>
                        <td><span class="tag ${st.tag}"><span class="dot ${st.dot}"></span>${escapeHtml(st.label)}</span></td>
                        <td data-stop-row>
                            <label class="switch" aria-label="Toggle rule">
                                <input type="checkbox" data-toggle-rule="${escapeHtml(r.id)}" ${checked}>
                                <span class="track"></span>
                            </label>
                        </td>
                        <td data-stop-row style="white-space:nowrap">
                            <button class="btn btn-ghost btn-sm" data-rule-action="edit" data-id="${escapeHtml(r.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.edit'))}</span></button>
                            ${quota > 0 ? `<button class="btn btn-ghost btn-sm" data-rule-action="reset" data-id="${escapeHtml(r.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.reset'))}</span></button>` : ''}
                            <button class="btn btn-danger btn-sm" data-rule-action="delete" data-id="${escapeHtml(r.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.delete'))}</span></button>
                        </td>
                    </tr>`;
                }).join('');
            }
        }

        // 分页更新
        const totalPages = Math.max(1, Math.ceil(state.totalRules / state.pageSize));
        document.getElementById('pageTotalText').textContent = t('rules.count', { n: state.totalRules });
        document.getElementById('pageInfo').textContent = `${state.page} / ${totalPages}`;
        document.getElementById('prevPage').disabled = state.page <= 1;
        document.getElementById('nextPage').disabled = state.page >= totalPages;
        document.getElementById('rulesPagerPanel').hidden = state.totalRules <= 20;
    }

    function buildRuleRowHtml(r) {
        const st = ruleStatusInfo(r);
        const v6 = isIPv6(r.remote_addr);
        const used = r.used_bytes || 0;
        const quota = r.quota_gb || 0;
        const pct = quota > 0 ? Math.min(100, (used / (quota * 1024 * 1024 * 1024)) * 100) : 0;
        const barCls = pct >= 100 ? 'bad' : pct >= 80 ? 'warn' : 'accent';
        const checked = r.enabled !== false ? 'checked' : '';
        const pausedClass = r.enabled === false ? ' paused' : '';

        let tagsHtml = '';
        if (v6) tagsHtml += '<span class="tag">IPv6</span>';
        if (st.key !== 'active') {
            tagsHtml += `<span class="tag ${st.tag}">${escapeHtml(st.label)}</span>`;
        }

        return `<div class="rrow${pausedClass}" data-open-rule="${escapeHtml(r.id)}">
            <div class="r-name">
                <span class="dot ${st.dot}"></span>
                <span class="t">${escapeHtml(ruleDisplayName(r))}</span>
                ${tagsHtml ? `<span class="tags">${tagsHtml}</span>` : ''}
            </div>
            <div class="r-addr">:${escapeHtml(r.local_port)}<span class="ar">&rarr;</span>${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</div>
            <div class="r-traffic">
                <div>${escapeHtml(formatBytes(used))}</div>
                ${quota > 0
                    ? `<div class="q">/ ${escapeHtml(quota)} GB</div><div class="bar"><i class="${barCls}" style="width:${pct.toFixed(1)}%"></i></div>`
                    : `<div class="q">${escapeHtml(t('traffic.unlimited'))}</div>`}
            </div>
            <label class="switch" data-stop-row aria-label="Toggle rule">
                <input type="checkbox" data-toggle-rule="${escapeHtml(r.id)}" ${checked}>
                <span class="track"></span>
            </label>
        </div>`;
    }

    // ------------------------------------------------------------
    //  渲染：规则详情抽屉（桌面右抽屉 / 移动端底部弹层）
    // ------------------------------------------------------------
    function openRuleDrawer(ruleId) {
        const rule = state.rules.find(r => r.id === ruleId);
        if (!rule) return;
        state.drawerRuleId = ruleId;
        renderRuleDrawer(rule);
        document.getElementById('ruleDrawerOverlay').classList.add('show');
        const dr = document.getElementById('ruleDrawer');
        dr.classList.add('show');
        dr.setAttribute('aria-hidden', 'false');
    }

    function renderRuleDrawer(r) {
        const st = ruleStatusInfo(r);
        const v6 = isIPv6(r.remote_addr);
        const used = r.used_bytes || 0;
        const up = r.bytes_up || 0;
        const dn = r.bytes_down || 0;
        const upDnSum = up + dn;
        const upPct = upDnSum > 0 ? (up / upDnSum) * 100 : 50;
        const dnPct = upDnSum > 0 ? 100 - upPct : 50;

        const quota = r.quota_gb || 0;
        const quotaBytes = quota * 1024 * 1024 * 1024;
        const qPct = quota > 0 ? Math.min(100, (used / quotaBytes) * 100) : 0;
        const qBarCls = qPct >= 100 ? 'bad' : qPct >= 80 ? 'warn' : 'accent';
        const grp = (r.group || '').trim();
        const reason = r.disabled_reason || '';
        const reasonText = reason === 'manual'
            ? t('drawer.reasonManual')
            : reason === 'quota' ? t('drawer.reasonQuota') : t('drawer.reasonNormal');

        document.getElementById('drawerTitle').textContent = ruleDisplayName(r);
        document.getElementById('drawerTags').innerHTML =
            `<span class="tag ${st.tag}"><span class="dot ${st.dot}"></span>${escapeHtml(st.label)}</span>` +
            `<span class="tag">${v6 ? 'IPv6' : 'IPv4'} · TCP+UDP</span>` +
            (grp ? `<span class="tag accent">${escapeHtml(grp)}</span>` : '');

        document.getElementById('drawerBody').innerHTML = `
            <div class="route-box">
                <div class="rl"><span>${escapeHtml(t('drawer.routeLocal'))}</span><span>:${escapeHtml(r.local_port)}</span></div>
                <div class="rl"><span>${escapeHtml(t('drawer.routeTarget'))}</span><span>${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</span></div>
                <div class="rl" style="align-items:center"><span>${escapeHtml(t('drawer.enableToggle'))}</span>
                    <label class="switch">
                        <input type="checkbox" data-toggle-rule="${escapeHtml(r.id)}" ${r.enabled !== false ? 'checked' : ''}>
                        <span class="track"></span>
                    </label>
                </div>
            </div>

            <div class="grid-panel kpi2">
                <div>
                    <div class="eyebrow dim">${escapeHtml(t('drawer.usedTotal'))}</div>
                    <div class="v mono">${escapeHtml(formatBytes(used))}</div>
                </div>
                <div>
                    <div class="eyebrow dim">${escapeHtml(t('drawer.upDown'))}</div>
                    <div class="v mono" style="font-size:14px;line-height:1.5;margin-top:6px">
                        &uarr; ${escapeHtml(formatBytes(up))}<br>
                        &darr; ${escapeHtml(formatBytes(dn))}
                    </div>
                </div>
            </div>

            <div class="quota-box">
                <div class="eyebrow" style="margin-bottom:8px">${escapeHtml(t('drawer.upDown'))}:</div>
                ${upDnSum > 0
                    ? `<div class="split-bar"><div class="up" style="width:${upPct.toFixed(1)}%"></div><div class="dn" style="width:${dnPct.toFixed(1)}%"></div></div>
                       <div class="split-legend"><span>${escapeHtml(t('drawer.up'))} <b>${upPct.toFixed(1)}%</b></span><span>${escapeHtml(t('drawer.down'))} <b>${dnPct.toFixed(1)}%</b></span></div>`
                    : `<div class="hint">${escapeHtml(used > 0 ? t('drawer.legacyNote') : t('common.noData'))}</div>`}
            </div>

            <div class="quota-box">
                <div class="eyebrow" style="margin-bottom:8px">${escapeHtml(t('drawer.quotaTitle'))}:</div>
                <div class="qrow">
                    <b class="mono">${escapeHtml(formatBytes(used))}</b>
                    <span class="mono muted">${quota > 0 ? `/ ${escapeHtml(quota)} GB (${qPct.toFixed(1)}%)` : escapeHtml(t('traffic.unlimited'))}</span>
                </div>
                ${quota > 0 ? `<div class="bar thick"><i class="${qBarCls}" style="width:${qPct.toFixed(1)}%"></i></div>` : ''}
                <ul class="dl" style="margin-top:12px">
                    <li><span><span class="sq"></span>${escapeHtml(t('drawer.resetDay'))}</span><span class="mono">${escapeHtml(r.reset_day > 0 ? t('drawer.resetDayVal', { d: r.reset_day }) : t('drawer.noReset'))}</span></li>
                    <li><span><span class="sq"></span>${escapeHtml(t('drawer.lastReset'))}</span><span class="mono">${escapeHtml(r.last_reset_time || '--')}</span></li>
                    <li><span><span class="sq"></span>${escapeHtml(t('drawer.group'))}</span><span>${escapeHtml(grp || t('common.ungrouped'))}</span></li>
                    <li><span><span class="sq"></span>${escapeHtml(t('drawer.pauseReason'))}</span><span>${escapeHtml(reasonText)}</span></li>
                </ul>
            </div>
        `;

        document.getElementById('drawerFoot').innerHTML = `
            <button class="btn" data-rule-action="edit" data-id="${escapeHtml(r.id)}" type="button">
                <span class="lbl">${escapeHtml(t('rules.edit'))}</span><span class="arr">&rarr;</span>
            </button>
            <button class="btn btn-ghost" data-rule-action="reset" data-id="${escapeHtml(r.id)}" type="button">
                <span class="lbl">${escapeHtml(t('rules.reset'))}</span>
            </button>
            <button class="btn btn-danger" data-rule-action="delete" data-id="${escapeHtml(r.id)}" type="button">
                <span class="lbl">${escapeHtml(t('rules.delete'))}</span>
            </button>
        `;
    }

    // ------------------------------------------------------------
    //  规则操作：启用/暂停、新建、批量、编辑、重置、删除
    // ------------------------------------------------------------
    async function toggleRuleEnabled(ruleId, checkbox) {
        const nextEnabled = checkbox.checked;
        checkbox.disabled = true;
        try {
            const res = await apiFetch(`/api/rules/${encodeURIComponent(ruleId)}/enabled`, {
                method: 'PUT',
                body: JSON.stringify({ enabled: nextEnabled })
            });
            showToast(nextEnabled ? t('toast.enabledOk') : t('toast.disabledOk'), 'success');
            if (res && res.rule) {
                const idx = state.rules.findIndex(r => r.id === ruleId);
                if (idx !== -1) state.rules[idx] = res.rule;
                renderOverview();
                renderRules();
                if (state.drawerRuleId === ruleId) renderRuleDrawer(res.rule);
            } else {
                await fetchRules();
            }
        } catch (err) {
            checkbox.checked = !nextEnabled;
            if (err && err.status === 404) {
                showToast(t('err.notSupported'), 'error');
            } else {
                showToast(err.message || 'Error', 'error');
            }
        } finally {
            checkbox.disabled = false;
        }
    }

    async function handleRuleAction(action, id) {
        const rule = state.rules.find(r => r.id === id);
        if (action === 'edit' && rule) {
            document.getElementById('editRuleId').value = rule.id;
            document.getElementById('editLocalPort').value = rule.local_port || '';
            document.getElementById('editRemoteAddr').value = rule.remote_addr || '';
            document.getElementById('editRemotePort').value = rule.remote_port || '';
            document.getElementById('editRuleNote').value = rule.note || '';
            document.getElementById('editRuleGroup').value = rule.group || '';
            document.getElementById('editQuotaGB').value = rule.quota_gb || 0;
            document.getElementById('editResetDay').value = rule.reset_day || 0;
            openModal('editRuleModal');
        } else if (action === 'reset') {
            if (!confirm(t('toast.confirmReset'))) return;
            try {
                await apiFetch(`/api/rules/${encodeURIComponent(id)}/reset`, { method: 'POST' });
                showToast(t('toast.resetOk'), 'success');
                await fetchRules();
            } catch (err) {
                showToast(err.message, 'error');
            }
        } else if (action === 'delete') {
            if (!confirm(t('toast.confirmDelete'))) return;
            try {
                await apiFetch(`/api/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
                showToast(t('toast.deleteOk'), 'success');
                if (state.drawerRuleId === id) closeRuleDrawer();
                await fetchRules();
                await fetchServiceStatus();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }
    }

    // 委托监听：点击规则行打开抽屉、开关切换、按钮操作
    document.addEventListener('change', (e) => {
        const cb = e.target.closest('input[data-toggle-rule]');
        if (cb) {
            toggleRuleEnabled(cb.dataset.toggleRule, cb);
        }
    });

    document.addEventListener('click', (e) => {
        const actionBtn = e.target.closest('[data-rule-action]');
        if (actionBtn) {
            e.stopPropagation();
            handleRuleAction(actionBtn.dataset.ruleAction, actionBtn.dataset.id);
            return;
        }
        const groupBtn = e.target.closest('[data-toggle-group]');
        if (groupBtn) {
            const gk = groupBtn.dataset.toggleGroup;
            if (state.collapsedGroups.has(gk)) state.collapsedGroups.delete(gk);
            else state.collapsedGroups.add(gk);
            renderRules();
            return;
        }
        if (e.target.closest('[data-stop-row]')) return;
        const row = e.target.closest('[data-open-rule]');
        if (row) {
            openRuleDrawer(row.dataset.openRule);
        }
    });

    // 新建/批量弹窗
    function applyProtocolUI() {
        const notice = document.getElementById('ipv6Notice');
        const lbl = document.getElementById('addrLabel');
        const inp = document.getElementById('remoteAddr');
        document.querySelectorAll('#protoSeg button').forEach(b => {
            b.classList.toggle('on', b.dataset.proto === state.addProto);
        });
        if (state.addProto === 'ipv4') {
            if (notice) notice.hidden = true;
            if (lbl) lbl.textContent = t('proto.v4Label');
            if (inp) inp.placeholder = t('proto.v4Ph');
        } else {
            if (notice) notice.hidden = false;
            if (lbl) lbl.textContent = t('proto.v6Label');
            if (inp) inp.placeholder = t('proto.v6Ph');
        }
    }

    function openAddRuleModal(tab) {
        state.addTab = tab || 'single';
        document.querySelectorAll('#addModalTabs button').forEach(b => {
            b.classList.toggle('on', b.dataset.tab === state.addTab);
        });
        document.getElementById('addSinglePane').hidden = state.addTab !== 'single';
        document.getElementById('addBatchPane').hidden = state.addTab !== 'batch';
        document.getElementById('submitAddRuleText').textContent =
            state.addTab === 'single' ? t('add.submit') : t('batch.submit');
        openModal('addRuleModal');
    }

    document.getElementById('openBatchBtn').addEventListener('click', () => openAddRuleModal('batch'));
    document.querySelectorAll('#addModalTabs button').forEach(b => {
        b.addEventListener('click', () => openAddRuleModal(b.dataset.tab));
    });
    document.querySelectorAll('#protoSeg button').forEach(b => {
        b.addEventListener('click', () => {
            state.addProto = b.dataset.proto;
            applyProtocolUI();
        });
    });

    document.getElementById('submitAddRuleBtn').addEventListener('click', async () => {
        if (state.addTab === 'single') {
            const lp = document.getElementById('localPort').value.trim();
            let ra = document.getElementById('remoteAddr').value.trim();
            const rp = document.getElementById('remotePort').value.trim();
            const note = document.getElementById('ruleNote').value.trim();
            const group = document.getElementById('ruleGroup').value.trim();
            const quota = parseFloat(document.getElementById('ruleQuota').value) || 0;
            const resetDay = parseInt(document.getElementById('ruleResetDay').value, 10) || 0;

            if (!lp || !ra || !rp) { showToast(t('toast.addEmpty'), 'error'); return; }
            if (state.addProto === 'ipv6' && !ra.startsWith('[')) ra = `[${ra}]`;

            const payload = { local_port: lp, remote_addr: ra, remote_port: rp, note, quota_gb: quota, reset_day: resetDay };
            if (group) payload.group = group;

            try {
                await apiFetch('/api/rules', { method: 'POST', body: JSON.stringify(payload) });
                showToast(t('toast.addOk', { proto: state.addProto.toUpperCase() }), 'success');
                ['localPort', 'remoteAddr', 'remotePort', 'ruleNote', 'ruleGroup', 'ruleQuota', 'ruleResetDay'].forEach(id => {
                    document.getElementById(id).value = '';
                });
                closeModal('addRuleModal');
                await fetchRules();
                await fetchServiceStatus();
            } catch (err) {
                showToast(err.message, 'error');
            }
        } else {
            const text = document.getElementById('batchRules').value.trim();
            const group = document.getElementById('batchGroup').value.trim();
            if (!text) { showToast(t('toast.batchEmpty'), 'error'); return; }
            const lines = text.split('\n').map(l => l.trim()).filter(Boolean);
            const parsed = [];
            for (const line of lines) {
                const m6 = line.match(/^(\d+):\[([^\]]+)\]:(\d+)$/);
                const m4 = line.match(/^(\d+):([^:\[\]]+):(\d+)$/);
                if (m6) {
                    const item = { local_port: m6[1], remote_addr: `[${m6[2]}]`, remote_port: m6[3] };
                    if (group) item.group = group;
                    parsed.push(item);
                } else if (m4) {
                    const item = { local_port: m4[1], remote_addr: m4[2], remote_port: m4[3] };
                    if (group) item.group = group;
                    parsed.push(item);
                } else {
                    showToast(t('toast.batchFormat', { line }), 'error');
                    return;
                }
            }
            if (parsed.length === 0) { showToast(t('toast.batchNone'), 'error'); return; }
            try {
                const data = await apiFetch('/api/rules/batch', {
                    method: 'POST',
                    body: JSON.stringify({ rules: parsed })
                });
                const failedCount = (data.failed && data.failed.length) || 0;
                const msg = failedCount > 0
                    ? t('toast.batchPartial', { n: data.added, f: failedCount })
                    : t('toast.batchOk', { n: data.added });
                showToast(msg, data.added > 0 ? 'success' : 'error');
                document.getElementById('batchRules').value = '';
                document.getElementById('batchGroup').value = '';
                closeModal('addRuleModal');
                await fetchRules();
                await fetchServiceStatus();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }
    });

    // 保存编辑规则
    document.getElementById('editSaveBtn').addEventListener('click', async () => {
        const id = document.getElementById('editRuleId').value;
        const localPort = document.getElementById('editLocalPort').value.trim();
        const remoteAddr = document.getElementById('editRemoteAddr').value.trim();
        const remotePort = document.getElementById('editRemotePort').value.trim();
        const note = document.getElementById('editRuleNote').value.trim();
        const group = document.getElementById('editRuleGroup').value.trim();
        const quotaGB = parseFloat(document.getElementById('editQuotaGB').value) || 0;
        const resetDay = parseInt(document.getElementById('editResetDay').value, 10) || 0;
        if (!localPort || !remoteAddr || !remotePort) { showToast(t('toast.editEmpty'), 'error'); return; }

        try {
            await apiFetch(`/api/rules/${encodeURIComponent(id)}`, {
                method: 'PUT',
                body: JSON.stringify({
                    local_port: localPort,
                    remote_addr: remoteAddr,
                    remote_port: remotePort,
                    note,
                    group,
                    quota_gb: quotaGB,
                    reset_day: resetDay
                })
            });
            showToast(t('toast.editOk'), 'success');
            closeModal('editRuleModal');
            await fetchRules();
            await fetchServiceStatus();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // 规则搜索、筛选、视图切换与分页
    document.getElementById('ruleSearchInput').addEventListener('input', (e) => {
        state.ruleSearch = e.target.value;
        renderRules();
    });
    document.getElementById('ruleStatusFilter').addEventListener('change', (e) => {
        state.ruleStatusFilter = e.target.value;
        renderRules();
    });
    document.getElementById('ruleGroupFilter').addEventListener('change', (e) => {
        state.ruleGroupFilter = e.target.value;
        renderRules();
    });
    document.querySelectorAll('#rulesViewSeg button').forEach(b => {
        b.addEventListener('click', () => {
            state.rulesViewMode = b.dataset.mode;
            localStorage.setItem('nft_rules_mode', state.rulesViewMode);
            renderRules();
        });
    });
    document.getElementById('prevPage').addEventListener('click', () => {
        if (state.page > 1) { state.page--; fetchRules(); }
    });
    document.getElementById('nextPage').addEventListener('click', () => {
        const totalPages = Math.ceil(state.totalRules / state.pageSize);
        if (state.page < totalPages) { state.page++; fetchRules(); }
    });
    document.getElementById('pageSizeSelect').addEventListener('change', (e) => {
        state.pageSize = parseInt(e.target.value, 10) || 50;
        state.page = 1;
        fetchRules();
    });

    // ------------------------------------------------------------
    //  渲染：Realm 隧道页
    // ------------------------------------------------------------
    function renderRealm(failed = false) {
        const tbody = document.getElementById('realmTableBody');
        const cards = document.getElementById('realmCardsBody');
        const count = document.getElementById('realmCountBadge');
        if (count) count.textContent = String(state.realmRules.length);

        if (failed) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty">${escapeHtml(t('realm.fetchFail'))}</td></tr>`;
            cards.innerHTML = `<div class="empty">${escapeHtml(t('realm.fetchFail'))}</div>`;
            return;
        }
        if (state.realmRules.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty">${escapeHtml(t('realm.empty'))}</td></tr>`;
            cards.innerHTML = `<div class="empty">${escapeHtml(t('realm.empty'))}</div>`;
            return;
        }
        tbody.innerHTML = state.realmRules.map((r, idx) => `<tr>
            <td class="mono muted">${idx + 1}</td>
            <td class="mono"><strong>:${escapeHtml(r.listen_port)}</strong></td>
            <td><span class="tag">${escapeHtml(r.network || 'tcp+udp')}</span></td>
            <td class="mono">${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</td>
            <td>${escapeHtml(r.note || '-')}</td>
            <td><button class="btn btn-danger btn-sm" data-realm-del="${escapeHtml(r.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.delete'))}</span></button></td>
        </tr>`).join('');

        cards.innerHTML = state.realmRules.map(r => `<div class="realm-card">
            <div class="realm-card-top">
                <div style="font-weight:700">${escapeHtml(r.note || `:${r.listen_port}`)}</div>
                <span class="tag">${escapeHtml(r.network || 'tcp+udp')}</span>
            </div>
            <div class="realm-card-addr">:${escapeHtml(r.listen_port)} <span style="color:var(--accent)">&rarr;</span> ${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</div>
            <div style="display:flex;justify-content:flex-end">
                <button class="btn btn-danger btn-sm" data-realm-del="${escapeHtml(r.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.delete'))}</span></button>
            </div>
        </div>`).join('');
    }

    document.getElementById('refreshRealmBtn').addEventListener('click', fetchRealmRules);
    document.getElementById('addRealmRuleBtn').addEventListener('click', async () => {
        const listenPort = document.getElementById('realmListenPort').value.trim();
        const network = document.getElementById('realmNetwork').value;
        const remoteAddr = document.getElementById('realmRemoteAddr').value.trim();
        const remotePort = document.getElementById('realmRemotePort').value.trim();
        const note = document.getElementById('realmNote').value.trim();
        if (!listenPort || !remoteAddr || !remotePort) { showToast(t('toast.addEmpty'), 'error'); return; }
        try {
            await apiFetch('/api/realm/rules', {
                method: 'POST',
                body: JSON.stringify({ listen_port: listenPort, network, remote_addr: remoteAddr, remote_port: remotePort, note })
            });
            showToast(t('realm.added'), 'success');
            ['realmListenPort', 'realmRemoteAddr', 'realmRemotePort', 'realmNote'].forEach(id => {
                document.getElementById(id).value = '';
            });
            closeModal('addRealmModal');
            fetchRealmRules();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    document.getElementById('view-realm').addEventListener('click', async (e) => {
        const btn = e.target.closest('[data-realm-del]');
        if (!btn) return;
        if (!confirm(t('realm.confirmDelete'))) return;
        try {
            await apiFetch(`/api/realm/rules/${encodeURIComponent(btn.dataset.realmDel)}`, { method: 'DELETE' });
            showToast(t('realm.deleted'), 'success');
            fetchRealmRules();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // ------------------------------------------------------------
    //  渲染：节点与监控页（卡片 / 表格切换 + 系统指标 + 远端管理）
    // ------------------------------------------------------------
    function pctBarClass(v) {
        if (v >= 85) return 'bad';
        if (v >= 65) return 'warn';
        return 'accent';
    }

    function renderNodes() {
        const st = state.systemStats;
        const txEl = document.getElementById('hostTxRate');
        const rxEl = document.getElementById('hostRxRate');
        if (txEl) txEl.textContent = st ? formatRate(st.tx_bytes_per_sec) : '--';
        if (rxEl) rxEl.textContent = st ? formatRate(st.rx_bytes_per_sec) : '--';

        document.querySelectorAll('#nodesViewSeg button').forEach(b => {
            b.classList.toggle('on', b.dataset.mode === state.nodesViewMode);
        });
        document.querySelectorAll('#nodeFilterSeg button').forEach(b => {
            b.classList.toggle('on', b.dataset.filter === state.nodeFilter);
        });

        const cardsWrap = document.getElementById('nodesCardsWrap');
        const tableWrap = document.getElementById('nodesTableWrap');
        const tableBody = document.getElementById('nodesTableBody');
        cardsWrap.hidden = state.nodesViewMode !== 'card';
        tableWrap.hidden = state.nodesViewMode !== 'table';

        const q = state.nodeSearch.trim().toLowerCase();
        const nodes = getMergedClusterNodes().filter(n => {
            if (state.nodeFilter === 'online' && !n.online) return false;
            if (state.nodeFilter === 'offline' && n.online) return false;
            if (q && !`${n.name} ${n.url}`.toLowerCase().includes(q)) return false;
            return true;
        });

        if (state.nodesViewMode === 'card') {
            if (nodes.length === 0) {
                cardsWrap.innerHTML = `<div class="empty">${escapeHtml(t('common.noData'))}</div>`;
            } else {
                cardsWrap.innerHTML = nodes.map(n => buildNodeCardHtml(n)).join('');
            }
        } else {
            if (nodes.length === 0) {
                tableBody.innerHTML = `<tr><td colspan="7" class="empty">${escapeHtml(t('common.noData'))}</td></tr>`;
            } else {
                tableBody.innerHTML = nodes.map(n => buildNodeTableRowsHtml(n)).join('');
            }
        }
    }

    function buildNodeCardHtml(n) {
        const dotCls = n.online ? 'ok' : 'bad';
        const tagCls = n.isLocal ? 'accent' : (n.online ? 'ok' : 'bad');
        const tagLabel = n.isLocal ? t('nodes.localTag') : (n.online ? t('overview.online') : t('overview.offline'));

        let bodyHtml = '';
        if (n.isLocal) {
            const st = n.stats;
            const hasMetrics = st && (st.cpu_percent > 0 || st.mem_total > 0 || st.disk_total > 0 || st.uptime_seconds > 0);
            if (hasMetrics) {
                const cpu = Number(st.cpu_percent || 0);
                const mem = Number(st.mem_percent || 0);
                const disk = Number(st.disk_percent || 0);
                bodyHtml = `
                    <div class="meters">
                        <div class="meter">
                            <div class="mrow"><span>CPU</span><b>${cpu.toFixed(0)}%</b></div>
                            <div class="bar"><i class="${pctBarClass(cpu)}" style="width:${Math.min(100, cpu).toFixed(1)}%"></i></div>
                            <div class="msub">${st.num_cpu ? escapeHtml(st.num_cpu + 'C · L' + Number(st.load1 || 0).toFixed(2)) : ''}</div>
                        </div>
                        <div class="meter">
                            <div class="mrow"><span>MEM</span><b>${mem.toFixed(0)}%</b></div>
                            <div class="bar"><i class="${pctBarClass(mem)}" style="width:${Math.min(100, mem).toFixed(1)}%"></i></div>
                            <div class="msub">${st.mem_total ? escapeHtml(formatBytesCompact(st.mem_used) + '/' + formatBytesCompact(st.mem_total)) : ''}</div>
                        </div>
                        <div class="meter">
                            <div class="mrow"><span>DISK</span><b>${disk.toFixed(0)}%</b></div>
                            <div class="bar"><i class="${pctBarClass(disk)}" style="width:${Math.min(100, disk).toFixed(1)}%"></i></div>
                            <div class="msub">${st.disk_total ? escapeHtml(formatBytesCompact(st.disk_used) + '/' + formatBytesCompact(st.disk_total)) : ''}</div>
                        </div>
                    </div>
                    <div class="ncard-foot">
                        <span>${escapeHtml(t('rules.count', { n: n.rulesCount }))} · ${escapeHtml(formatUptime(st.uptime_seconds))}</span>
                        <span class="ncard-speed">
                            <span>&uarr; <b>${escapeHtml(formatRate(st.tx_bytes_per_sec))}</b></span>
                            <span>&darr; <b>${escapeHtml(formatRate(st.rx_bytes_per_sec))}</b></span>
                        </span>
                    </div>`;
            } else {
                bodyHtml = `
                    <div class="nkv">
                        <div><div class="k">${escapeHtml(t('overview.rules'))}</div><div class="v">${escapeHtml(n.rulesCount)}</div></div>
                        <div><div class="k">${escapeHtml(t('overview.used'))}</div><div class="v">${escapeHtml(formatBytes(n.usedBytes))}</div></div>
                    </div>
                    <div class="hint">${escapeHtml(t('nodes.noHostStats'))}</div>`;
            }
        } else {
            const quotaText = n.quotaGB > 0 ? `${n.quotaGB} GB` : t('traffic.unlimited');
            const pct = n.quotaGB > 0 ? Math.min(100, (n.usedBytes / (n.quotaGB * 1024 * 1024 * 1024)) * 100) : 0;
            const seen = n.lastSeen ? new Date(n.lastSeen).toLocaleTimeString() : '--';
            const expanded = state.expandedNodeIds.has(String(n.id));
            bodyHtml = `
                <div class="nkv">
                    <div><div class="k">${escapeHtml(t('overview.rules'))}</div><div class="v">${escapeHtml(n.rulesCount)}</div></div>
                    <div><div class="k">${escapeHtml(t('overview.used'))}</div><div class="v">${escapeHtml(formatBytes(n.usedBytes))}</div></div>
                    <div><div class="k">QUOTA</div><div class="v">${escapeHtml(quotaText)}</div></div>
                    <div><div class="k">UPDATED</div><div class="v">${escapeHtml(seen)}</div></div>
                </div>
                ${n.quotaGB > 0 ? `<div class="bar"><i class="${pctBarClass(pct)}" style="width:${pct.toFixed(1)}%"></i></div>` : ''}
                ${expanded ? buildNodeInlineRulesHtml(n.rules) : ''}
                <div class="ncard-actions">
                    <button class="btn btn-ghost btn-sm" data-toggle-node-rules="${escapeHtml(n.id)}" type="button">
                        <span class="lbl">${escapeHtml(expanded ? t('nodes.hideRules') : t('nodes.viewRules'))}</span>
                    </button>
                    <button class="btn btn-ghost btn-sm" data-remote-cfg="${escapeHtml(n.id)}" data-node-name="${escapeHtml(n.name)}" type="button">
                        <span class="lbl">${escapeHtml(t('remote.editBtn'))}</span>
                    </button>
                    <button class="btn btn-danger btn-sm" data-del-node="${escapeHtml(n.id)}" type="button">
                        <span class="lbl">${escapeHtml(t('rules.delete'))}</span>
                    </button>
                </div>`;
        }

        return `<article class="ncard">
            <div class="ncard-head">
                <span class="dot ${dotCls}"></span>
                <div style="min-width:0">
                    <div class="nn">${escapeHtml(n.name)}</div>
                    <div class="ns">${escapeHtml(n.url || '--')}</div>
                </div>
                <span class="tag ${tagCls}">${escapeHtml(tagLabel)}</span>
            </div>
            ${bodyHtml}
        </article>`;
    }

    function buildNodeInlineRulesHtml(rules) {
        if (!rules || rules.length === 0) {
            return `<div class="hint">${escapeHtml(t('nodes.noRules'))}</div>`;
        }
        return `<ul class="dl" style="border-top:1px solid var(--line);padding-top:6px">
            ${rules.map(r => `<li>
                <span>:${escapeHtml(r.local_port)} &rarr; ${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</span>
                <span class="mono">${escapeHtml(formatBytes(r.used_bytes || 0))}</span>
            </li>`).join('')}
        </ul>`;
    }

    function buildNodeTableRowsHtml(n) {
        const dotCls = n.online ? 'ok' : 'bad';
        const st = n.stats;
        const metricsText = n.isLocal && st && (st.cpu_percent || st.mem_total || st.disk_total)
            ? `${Number(st.cpu_percent || 0).toFixed(0)}% / ${Number(st.mem_percent || 0).toFixed(0)}% / ${Number(st.disk_percent || 0).toFixed(0)}%`
            : '--';
        const rateOrSeen = n.isLocal && st
            ? `↑${formatRate(st.tx_bytes_per_sec)} ↓${formatRate(st.rx_bytes_per_sec)}`
            : (n.lastSeen ? new Date(n.lastSeen).toLocaleTimeString() : '--');
        const quotaText = n.quotaGB > 0 ? `${n.quotaGB} GB` : t('traffic.unlimited');
        const expanded = !n.isLocal && state.expandedNodeIds.has(String(n.id));

        const mainRow = `<tr class="${n.isLocal ? '' : 'clickable'}" ${n.isLocal ? '' : `data-toggle-node-rules="${escapeHtml(n.id)}"`}>
            <td>
                <div style="font-weight:700">${escapeHtml(n.name)}</div>
                <div class="mono muted" style="font-size:11px">${escapeHtml(n.url || '--')}</div>
            </td>
            <td><span class="tag ${n.online ? 'ok' : 'bad'}"><span class="dot ${dotCls}"></span>${escapeHtml(n.online ? t('overview.online') : t('overview.offline'))}</span></td>
            <td class="mono">${escapeHtml(metricsText)}</td>
            <td class="mono">${escapeHtml(n.rulesCount)}</td>
            <td class="mono">${escapeHtml(formatBytes(n.usedBytes))} / ${escapeHtml(quotaText)}</td>
            <td class="mono">${escapeHtml(rateOrSeen)}</td>
            <td data-stop-row style="white-space:nowrap">
                ${n.isLocal
                    ? `<span class="tag accent">${escapeHtml(t('nodes.localTag'))}</span>`
                    : `<button class="btn btn-ghost btn-sm" data-remote-cfg="${escapeHtml(n.id)}" data-node-name="${escapeHtml(n.name)}" type="button"><span class="lbl">${escapeHtml(t('remote.editBtn'))}</span></button>
                       <button class="btn btn-danger btn-sm" data-del-node="${escapeHtml(n.id)}" type="button"><span class="lbl">${escapeHtml(t('rules.delete'))}</span></button>`}
            </td>
        </tr>`;

        if (!expanded) return mainRow;
        const rules = n.rules || [];
        const detailHtml = rules.length === 0
            ? `<div class="empty">${escapeHtml(t('nodes.noRules'))}</div>`
            : `<table>
                <thead><tr><th>PORT</th><th>TARGET</th><th>USED</th><th>QUOTA</th><th>STATUS</th></tr></thead>
                <tbody>${rules.map(r => `<tr>
                    <td class="mono">:${escapeHtml(r.local_port)}</td>
                    <td class="mono">${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</td>
                    <td class="mono">${escapeHtml(formatBytes(r.used_bytes || 0))}</td>
                    <td class="mono">${r.quota_gb > 0 ? escapeHtml(r.quota_gb + ' GB') : escapeHtml(t('traffic.unlimited'))}</td>
                    <td><span class="tag ${r.enabled === false ? 'warn' : 'ok'}">${escapeHtml(r.enabled === false ? t('status.paused') : t('status.active'))}</span></td>
                </tr>`).join('')}</tbody>
              </table>`;
        return mainRow + `<tr class="node-detail"><td colspan="7">${detailHtml}</td></tr>`;
    }

    function renderDeployedNodes() {
        const wrap = document.getElementById('deployedNodesWrap');
        if (!wrap) return;
        const nodes = state.deployedNodes;
        if (!nodes || nodes.length === 0) {
            wrap.innerHTML = `<div class="empty" style="grid-column:1 / -1">${escapeHtml(t('nodes.emptyDeployed'))}</div>`;
            return;
        }
        wrap.innerHTML = nodes.map(node => {
            const running = node.status === '运行中';
            const pairs = node.type === 'Xray Reality'
                ? [
                    ['PROTO', 'VLESS + Reality'], ['ADDR', node.address], ['PORT', node.port],
                    ['UUID', node.uuid], ['FLOW', node.flow], ['NET', node.network],
                    ['SEC', node.security], ['SNI', node.sni], ['PUBKEY', node.public_key], ['SID', node.short_id]
                ]
                : [
                    ['PROTO', 'Shadowsocks'], ['ADDR', node.address], ['PORT', node.port],
                    ['PASS', node.password], ['METHOD', node.method]
                ];
            const kvHtml = pairs.map(([k, v]) => `<li>
                <span class="k"><span class="sq"></span>${escapeHtml(k)}</span>
                <span class="v">${escapeHtml(v || '-')}</span>
            </li>`).join('');
            const linkBtn = node.link
                ? `<button class="copy-link" data-copy-link="${escapeHtml(encodeURIComponent(node.link))}" type="button">
                       ${escapeHtml(node.link)}
                       <span class="hint">${escapeHtml(t('nodes.copyHint'))} &rarr;</span>
                   </button>`
                : '';
            return `<div class="deploy">
                <div class="deploy-head">
                    <div class="tp"><span class="dot ${running ? 'ok' : 'bad'}"></span>${escapeHtml(node.type)}</div>
                    <span class="tag ${running ? 'ok' : 'bad'}">${escapeHtml(running ? t('status.running') : t('status.stopped'))}</span>
                </div>
                <ul class="kv-list">${kvHtml}</ul>
                ${linkBtn}
            </div>`;
        }).join('');
    }

    // 节点页事件
    document.getElementById('nodeSearchInput').addEventListener('input', (e) => {
        state.nodeSearch = e.target.value;
        renderNodes();
    });
    document.querySelectorAll('#nodeFilterSeg button').forEach(b => {
        b.addEventListener('click', () => {
            state.nodeFilter = b.dataset.filter;
            renderNodes();
        });
    });
    document.querySelectorAll('#nodesViewSeg button').forEach(b => {
        b.addEventListener('click', () => {
            state.nodesViewMode = b.dataset.mode;
            localStorage.setItem('nft_nodes_mode', state.nodesViewMode);
            renderNodes();
        });
    });
    document.getElementById('refreshDeployedBtn').addEventListener('click', fetchNodesAll);

    document.getElementById('view-nodes').addEventListener('click', async (e) => {
        const copyBtn = e.target.closest('[data-copy-link]');
        if (copyBtn) {
            const link = decodeURIComponent(copyBtn.dataset.copyLink || '');
            navigator.clipboard.writeText(link).then(() => {
                showToast(t('toast.copied'), 'success');
            }).catch(() => {
                const ta = document.createElement('textarea');
                ta.value = link;
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
                showToast(t('toast.copied'), 'success');
            });
            return;
        }
        const delBtn = e.target.closest('[data-del-node]');
        if (delBtn) {
            e.stopPropagation();
            if (!confirm(t('toast.confirmDeleteNode'))) return;
            try {
                await apiFetch(`/api/nodes/manage/${encodeURIComponent(delBtn.dataset.delNode)}`, { method: 'DELETE' });
                showToast(t('toast.nodeDeleted'), 'success');
                await fetchNodesAll();
            } catch (err) {
                showToast(err.message, 'error');
            }
            return;
        }
        const cfgBtn = e.target.closest('[data-remote-cfg]');
        if (cfgBtn) {
            e.stopPropagation();
            openRemoteNodeEditModal(cfgBtn.dataset.remoteCfg, cfgBtn.dataset.nodeName || 'Node');
            return;
        }
        if (e.target.closest('[data-stop-row]')) return;
        const toggleBtn = e.target.closest('[data-toggle-node-rules]');
        if (toggleBtn) {
            const nid = String(toggleBtn.dataset.toggleNodeRules);
            if (state.expandedNodeIds.has(nid)) state.expandedNodeIds.delete(nid);
            else state.expandedNodeIds.add(nid);
            renderNodes();
        }
    });

    // 添加监控节点
    document.getElementById('addNodeBtn').addEventListener('click', async () => {
        const name = document.getElementById('nodeManageName').value.trim();
        const url = document.getElementById('nodeManageURL').value.trim();
        const token = document.getElementById('nodeManageToken').value.trim();
        if (!name || !url || !token) { showToast(t('toast.nodeEmpty'), 'error'); return; }
        try {
            await apiFetch('/api/nodes/manage', {
                method: 'POST',
                body: JSON.stringify({ name, url, token })
            });
            showToast(t('toast.nodeAdded'), 'success');
            ['nodeManageName', 'nodeManageURL', 'nodeManageToken'].forEach(id => {
                document.getElementById(id).value = '';
            });
            closeModal('addNodeModal');
            await fetchNodesAll();
            setTimeout(fetchNodesAll, 1500);
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // 远程节点配置编辑
    async function openRemoteNodeEditModal(nodeId, nodeName) {
        document.getElementById('remoteNodeId').value = nodeId;
        document.getElementById('remoteNodeModalTitle').textContent = `${t('remote.editBtn')} - ${nodeName}`;
        ['remoteXraySNI', 'remoteXrayDest', 'remoteXrayPort', 'remoteXrayShortID', 'remoteXraySpiderX', 'remoteSsPort', 'remoteSsPassword'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.value = '';
        });
        document.getElementById('remoteXrayFingerprint').value = '';
        document.getElementById('remoteSsMethod').value = '';
        document.getElementById('remoteNodeTypeSelect').value = 'xray';
        document.getElementById('remoteNodeType').value = 'xray';
        document.getElementById('remoteXrayFields').hidden = false;
        document.getElementById('remoteSsFields').hidden = true;
        openModal('remoteNodeModal');

        try {
            const data = await apiFetch(`/api/remote-node/config?id=${encodeURIComponent(nodeId)}`);
            if (data.xray) {
                if (data.xray.sni) document.getElementById('remoteXraySNI').value = data.xray.sni;
                if (data.xray.dest) document.getElementById('remoteXrayDest').value = data.xray.dest;
                if (data.xray.port) document.getElementById('remoteXrayPort').value = data.xray.port;
                if (data.xray.short_id) document.getElementById('remoteXrayShortID').value = data.xray.short_id;
                if (data.xray.fingerprint) document.getElementById('remoteXrayFingerprint').value = data.xray.fingerprint;
                if (data.xray.spider_x) document.getElementById('remoteXraySpiderX').value = data.xray.spider_x;
            }
            if (data.ss) {
                if (data.ss.port) document.getElementById('remoteSsPort').value = data.ss.port;
                if (data.ss.method) document.getElementById('remoteSsMethod').value = data.ss.method;
            }
        } catch {
            showToast(t('nodes.fetchFail'), 'error');
        }
    }

    document.getElementById('remoteNodeTypeSelect').addEventListener('change', (e) => {
        const type = e.target.value;
        document.getElementById('remoteNodeType').value = type;
        document.getElementById('remoteXrayFields').hidden = type !== 'xray';
        document.getElementById('remoteSsFields').hidden = type !== 'ss';
    });

    document.getElementById('submitRemoteNodeModal').addEventListener('click', async () => {
        const nodeId = document.getElementById('remoteNodeId').value;
        const nodeType = document.getElementById('remoteNodeType').value;
        const body = { node_id: nodeId, node_type: nodeType };
        if (nodeType === 'xray') {
            const sni = document.getElementById('remoteXraySNI').value.trim();
            const dest = document.getElementById('remoteXrayDest').value.trim();
            const port = parseInt(document.getElementById('remoteXrayPort').value, 10) || 0;
            const shortId = document.getElementById('remoteXrayShortID').value.trim();
            const fingerprint = document.getElementById('remoteXrayFingerprint').value;
            const spiderX = document.getElementById('remoteXraySpiderX').value.trim();
            if (sni) body.sni = sni;
            if (dest) body.dest = dest;
            if (port > 0) body.port = port;
            if (shortId) body.short_id = shortId;
            if (fingerprint) body.fingerprint = fingerprint;
            if (spiderX) body.spider_x = spiderX;
        } else {
            const port = parseInt(document.getElementById('remoteSsPort').value, 10) || 0;
            const password = document.getElementById('remoteSsPassword').value.trim();
            const method = document.getElementById('remoteSsMethod').value;
            if (port > 0) body.port = port;
            if (password) body.password = password;
            if (method) body.method = method;
        }
        const hasChanges = Object.keys(body).some(k => !['node_id', 'node_type'].includes(k));
        if (!hasChanges) { showToast(t('toast.noRemoteChanges'), 'error'); return; }
        try {
            const data = await apiFetch('/api/remote-node/update', {
                method: 'POST',
                body: JSON.stringify(body)
            });
            showToast(data.message || t('toast.remoteUpdated'), 'success');
            closeModal('remoteNodeModal');
            fetchNodesAll();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // ------------------------------------------------------------
    //  系统控制、Telegram、密码、登出、偏好切换
    // ------------------------------------------------------------
    async function serviceAction(action, okKey) {
        try {
            const data = await apiFetch(`/api/service/${action}`, { method: 'POST' });
            showToast(data.message || t(okKey), 'success');
            await fetchServiceStatus();
        } catch (err) {
            showToast(err.message, 'error');
        }
    }
    document.getElementById('startBtn').addEventListener('click', () => serviceAction('start', 'toast.startOk'));
    document.getElementById('stopBtn').addEventListener('click', () => serviceAction('stop', 'toast.stopOk'));
    document.getElementById('restartBtn').addEventListener('click', () => serviceAction('restart', 'toast.restartOk'));

    document.getElementById('saveTgConfigBtn').addEventListener('click', async () => {
        const val = (id) => (document.getElementById(id) ? document.getElementById(id).value.trim() : '');
        const chk = (id) => Boolean(document.getElementById(id) && document.getElementById(id).checked);
        const cfg = {
            enabled: chk('tgEnabled'),
            bot_token: val('tgBotToken'),
            chat_id: val('tgChatID'),
            daily_report: chk('tgDailyReport'),
            report_time: val('tgReportTime') || '08:00',
            alert_quota: chk('tgAlertQuota'),
            alert_gfw: chk('tgAlertGFW')
        };
        try {
            await apiFetch('/api/tg/config', { method: 'POST', body: JSON.stringify(cfg) });
            showToast(t('tg.saved'), 'success');
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    document.getElementById('testTgBtn').addEventListener('click', async () => {
        try {
            await apiFetch('/api/tg/test', { method: 'POST' });
            showToast(t('tg.tested'), 'success');
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    async function doLogout() {
        try { await apiFetch('/logout', { method: 'POST' }); } catch {}
        window.location.href = '/login';
    }
    function openPwdModal() {
        ['oldPassword', 'newPassword', 'confirmPassword'].forEach(id => {
            document.getElementById(id).value = '';
        });
        openModal('passwordModal');
    }

    document.getElementById('sideLogoutBtn').addEventListener('click', doLogout);
    document.getElementById('moreLogoutBtn').addEventListener('click', doLogout);
    document.getElementById('sidePwdBtn').addEventListener('click', openPwdModal);
    document.getElementById('morePwdBtn').addEventListener('click', openPwdModal);

    const pwdSaveBtn = document.getElementById('pwdSaveBtn');
    const pwdSaveText = document.getElementById('pwdSaveText');
    pwdSaveBtn.addEventListener('click', async () => {
        const oldPwd = document.getElementById('oldPassword').value.trim();
        const newPwd = document.getElementById('newPassword').value.trim();
        const confirmPwd = document.getElementById('confirmPassword').value.trim();
        if (!oldPwd || !newPwd || !confirmPwd) { showToast(t('toast.pwdEmpty'), 'error'); return; }
        if (newPwd !== confirmPwd) { showToast(t('toast.pwdMismatch'), 'error'); return; }
        if (newPwd.length < 8) { showToast(t('toast.pwdShort'), 'error'); return; }

        pwdSaveBtn.disabled = true;
        pwdSaveText.textContent = t('pwd.changing');
        try {
            await apiFetch('/api/password', {
                method: 'PUT',
                body: JSON.stringify({ old_password: oldPwd, new_password: newPwd })
            });
            showToast(t('toast.pwdOk'), 'success');
            closeModal('passwordModal');
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            pwdSaveBtn.disabled = false;
            pwdSaveText.textContent = t('pwd.confirm');
        }
    });

    // 主题与语言按钮
    document.getElementById('sideThemeBtn').addEventListener('click', cycleTheme);
    document.getElementById('mThemeBtn').addEventListener('click', cycleTheme);
    document.getElementById('sideLangBtn').addEventListener('click', () => setLang(currentLang === 'zh' ? 'en' : 'zh'));
    document.getElementById('mLangBtn').addEventListener('click', () => setLang(currentLang === 'zh' ? 'en' : 'zh'));
    document.querySelectorAll('#themePill button').forEach(b => {
        b.addEventListener('click', () => setTheme(b.dataset.themeVal));
    });
    document.querySelectorAll('#langPill button').forEach(b => {
        b.addEventListener('click', () => setLang(b.dataset.langVal));
    });

    function renderAll() {
        renderStatus();
        renderOverview();
        renderRules();
        renderRealm();
        renderNodes();
        renderDeployedNodes();
        if (state.drawerRuleId) {
            const r = state.rules.find(x => x.id === state.drawerRuleId);
            if (r) renderRuleDrawer(r);
        }
    }

    // ------------------------------------------------------------
    //  初始化与按视图感知轮询
    // ------------------------------------------------------------
    applyI18n();
    fetchServiceStatus();
    fetchRules();
    fetchHourlyTraffic();
    fetchSystemStats();
    fetchNodesAll();
    fetchRealmRules();

    // 每 5 秒刷新主机速率（仅在概览或节点页且页面可见时）
    setInterval(() => {
        if (document.hidden) return;
        if (state.activeView === 'nodes' || state.activeView === 'overview') {
            fetchSystemStats();
        }
    }, 5000);

    // 每 15 秒刷新服务状态
    setInterval(() => {
        if (document.hidden) return;
        fetchServiceStatus();
    }, 15000);

    // 每 30 秒刷新当前活跃视图数据
    setInterval(() => {
        if (document.hidden) return;
        if (state.activeView === 'overview') {
            fetchRules();
            fetchHourlyTraffic();
            fetchNodesAll();
        } else if (state.activeView === 'rules') {
            fetchRules();
        } else if (state.activeView === 'nodes') {
            fetchNodesAll();
        }
    }, 30000);

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            fetchServiceStatus();
            if (state.activeView === 'overview' || state.activeView === 'rules') fetchRules();
            if (state.activeView === 'overview') fetchHourlyTraffic();
            if (state.activeView === 'nodes' || state.activeView === 'overview') {
                fetchSystemStats();
                fetchNodesAll();
            }
        }
    });
});
