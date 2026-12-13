// ============================================================
//  nftables 转发管理面板 - 前端逻辑（安全转义 + CSRF + 懒加载 + 零冗余轮询）
// ============================================================

document.addEventListener('DOMContentLoaded', () => {

    // ============================================================
    //  基础安全与网络工具（HTML 转义、Cookie、CSRF、统一 apiFetch）
    // ============================================================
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
            if (csrf) {
                headers['X-CSRF-Token'] = csrf;
            }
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
            data = await res.json();
        }
        if (!res.ok) {
            throw new Error(data.error || `HTTP ${res.status}`);
        }
        return data;
    }

    // ============================================================
    //  i18n 国际化系统 — 中英双语切换（纯前端重绘，零额外网络请求）
    // ============================================================
    const I18N = {
        zh: {
            'nav.forward': '转发管理', 'nav.nftables': 'nftables 规则', 'nav.realm': 'Realm 规则',
            'nav.nodesSection': '节点与监控', 'nav.nodes': '节点管理',
            'nav.notifySection': '通知', 'nav.telegram': 'Telegram 推送',
            'header.title': 'nftables 转发管理',
            'header.logout': '退出',
            'view.nftables': 'nftables 转发管理',
            'view.realm': 'Realm 转发管理',
            'view.nodes': '节点管理',
            'view.telegram': 'Telegram 推送配置',
            'svc.start': '启动', 'svc.stop': '停止', 'svc.restart': '重启',
            'btn.refresh': '刷新', 'btn.cancel': '取消', 'btn.save': '保存',
            'overview.title': '节点总览',
            'overview.node': '节点名', 'overview.online': '在线', 'overview.offline': '离线',
            'overview.rules': '规则数', 'overview.used': '总已用', 'overview.quota': '总配额',
            'overview.lastUpdate': '最后更新', 'overview.empty': '暂无监控节点', 'overview.refreshing': '刷新中...',
            'nodes.title': '已部署节点',
            'nodes.empty': '暂无已部署节点（可通过脚本菜单安装 Xray Reality 或 Shadowsocks）',
            'nodes.fetchFail': '获取节点信息失败', 'nodes.refreshing': '刷新中...', 'nodes.copyHint': '点击复制',
            'rules.title': '转发规则列表',
            'rules.localPort': '本机端口', 'rules.ipType': 'IP类型',
            'rules.targetAddr': '目标地址', 'rules.targetPort': '目标端口',
            'rules.protocol': '协议', 'rules.traffic': '流量 / 配额',
            'rules.status': '状态', 'rules.note': '备注', 'rules.actions': '操作',
            'rules.total': '共 {n} 条', 'rules.empty': '暂无转发规则', 'rules.fetchFail': '获取规则失败',
            'rules.edit': '编辑', 'rules.delete': '删除', 'rules.reset': '重置',
            'page.prev': '上一页', 'page.next': '下一页', 'page.info': '第 {cur} / {total} 页',
            'add.title': '添加转发规则', 'add.localPort': '本机端口', 'add.targetPort': '目标端口',
            'add.note': '备注（可选）', 'add.quota': '月配额 GB（可选）',
            'add.resetDay': '重置日（可选）', 'add.submit': '添加规则',
            'batch.title': '批量添加转发规则', 'batch.submit': '批量添加',
            'edit.title': '编辑转发规则',
            'pwd.title': '修改密码', 'pwd.confirm': '确认修改', 'pwd.changing': '修改中...',
            'remote.protoType': '协议类型', 'remote.port': '端口', 'remote.editBtn': '⚙️ 编辑配置',
            'status.running': '运行中', 'status.stopped': '已停止', 'status.checking': '检测中...',
            'status.active': '正常', 'status.suspended': '已封停', 'status.unreachable': '不通',
            'status.checkingShort': '检测中', 'status.exceeded': '已超额', 'status.unknown': '未知',
            'traffic.unlimited': '不限', 'traffic.unlimitedQuota': '不限额',
            'proto.v4Label': '目标 IPv4 地址', 'proto.v4Ph': '如: 6.6.6.6 或 example.com',
            'proto.v6Label': '目标 IPv6 地址', 'proto.v6Ph': '如: 2001:db8::1 (自动添加方括号)',
            'detail.suspended': '封停', 'detail.active': '正常',
            'detail.port': '端口', 'detail.target': '目标', 'detail.used': '已用', 'detail.quota': '配额', 'detail.status': '状态',
            'nodeManage.title': '管理监控节点', 'nodeManage.name': '节点名称', 'nodeManage.url': '节点地址',
            'nodeManage.token': 'Metrics Token', 'nodeManage.add': '添加节点',
            'nodeManage.empty': '未配置监控节点，在下方添加被控服务器', 'nodeManage.fetchFail': '获取节点列表失败',
            'realm.empty': '暂无 Realm 规则', 'realm.fetchFail': '获取 Realm 规则失败',
            'realm.added': 'Realm 规则已添加', 'realm.deleted': 'Realm 规则已删除',
            'realm.confirmDelete': '确定删除此 Realm 规则？',
            'tg.saved': 'TG 配置已保存', 'tg.tested': '测试消息已发送',
            'gfw.blocked': '⚠️ 检测到服务器 IP 可能被墙（无法连接国内网络），所有中转链路已中断',
            'gfw.statusBlocked': '入口被墙',
            'err.sessionExpired': '登录已过期，正在跳转登录页',
            'toast.addOk': '{proto} 规则已添加', 'toast.editOk': '规则已更新',
            'toast.deleteOk': '规则已删除', 'toast.resetOk': '流量已重置',
            'toast.batchOk': '成功添加 {n} 条规则', 'toast.batchPartial': '成功添加 {n} 条规则，{f} 条失败',
            'toast.startOk': '服务已启动', 'toast.stopOk': '服务已停止', 'toast.restartOk': '服务已重启',
            'toast.pwdOk': '密码修改成功', 'toast.pwdMismatch': '两次输入的新密码不一致',
            'toast.pwdShort': '新密码至少 8 个字符', 'toast.pwdEmpty': '请填写所有密码字段',
            'toast.editEmpty': '本机端口、目标地址和端口不能为空', 'toast.addEmpty': '请填写所有必填字段',
            'toast.batchEmpty': '请输入规则', 'toast.batchFormat': '格式错误: {line}', 'toast.batchNone': '未解析到有效规则',
            'toast.copied': '连接链接已复制', 'toast.nodeAdded': '节点已添加', 'toast.nodeDeleted': '节点已删除',
            'toast.nodeEmpty': '节点名称、地址和 Token 不能为空',
            'toast.confirmDelete': '确定删除此转发规则？',
            'toast.confirmReset': '确定清零该端口的已用流量并恢复转发？',
            'toast.confirmDeleteNode': '确定删除此监控节点？',
            'toast.noRemoteChanges': '未填写任何修改项', 'toast.remoteUpdated': '远程配置已更新',
        },
        en: {
            'nav.forward': 'Forwarding', 'nav.nftables': 'nftables Rules', 'nav.realm': 'Realm Rules',
            'nav.nodesSection': 'Nodes & Monitor', 'nav.nodes': 'Nodes',
            'nav.notifySection': 'Notifications', 'nav.telegram': 'Telegram Bot',
            'header.title': 'nftables Forward Manager',
            'header.logout': 'Logout',
            'view.nftables': 'nftables Forward Manager',
            'view.realm': 'Realm Forward Manager',
            'view.nodes': 'Node Management',
            'view.telegram': 'Telegram Notifications',
            'svc.start': 'Start', 'svc.stop': 'Stop', 'svc.restart': 'Restart',
            'btn.refresh': 'Refresh', 'btn.cancel': 'Cancel', 'btn.save': 'Save',
            'overview.title': 'Node Overview',
            'overview.node': 'Node', 'overview.online': 'Online', 'overview.offline': 'Offline',
            'overview.rules': 'Rules', 'overview.used': 'Used', 'overview.quota': 'Quota',
            'overview.lastUpdate': 'Last Update', 'overview.empty': 'No monitoring nodes', 'overview.refreshing': 'Refreshing...',
            'nodes.title': 'Deployed Nodes',
            'nodes.empty': 'No deployed nodes (install Xray Reality or Shadowsocks via script menu)',
            'nodes.fetchFail': 'Failed to load node info', 'nodes.refreshing': 'Refreshing...', 'nodes.copyHint': 'Click to copy',
            'rules.title': 'Forward Rules',
            'rules.localPort': 'Local Port', 'rules.ipType': 'IP Type',
            'rules.targetAddr': 'Target Addr', 'rules.targetPort': 'Target Port',
            'rules.protocol': 'Protocol', 'rules.traffic': 'Traffic / Quota',
            'rules.status': 'Status', 'rules.note': 'Note', 'rules.actions': 'Actions',
            'rules.total': '{n} rules', 'rules.empty': 'No forward rules', 'rules.fetchFail': 'Failed to load rules',
            'rules.edit': 'Edit', 'rules.delete': 'Delete', 'rules.reset': 'Reset',
            'page.prev': 'Prev', 'page.next': 'Next', 'page.info': 'Page {cur} / {total}',
            'add.title': 'Add Forward Rule', 'add.localPort': 'Local Port', 'add.targetPort': 'Target Port',
            'add.note': 'Note (optional)', 'add.quota': 'Monthly Quota GB (optional)',
            'add.resetDay': 'Reset Day (optional)', 'add.submit': 'Add Rule',
            'batch.title': 'Batch Add Rules', 'batch.submit': 'Batch Add',
            'edit.title': 'Edit Forward Rule',
            'pwd.title': 'Change Password', 'pwd.confirm': 'Confirm', 'pwd.changing': 'Saving...',
            'remote.protoType': 'Protocol', 'remote.port': 'Port', 'remote.editBtn': '⚙️ Edit Config',
            'status.running': 'Running', 'status.stopped': 'Stopped', 'status.checking': 'Checking...',
            'status.active': 'Active', 'status.suspended': 'Suspended', 'status.unreachable': 'Unreachable',
            'status.checkingShort': 'Checking', 'status.exceeded': 'Exceeded', 'status.unknown': 'Unknown',
            'traffic.unlimited': 'Unlimited', 'traffic.unlimitedQuota': 'Unlimited',
            'proto.v4Label': 'Target IPv4 / Domain', 'proto.v4Ph': 'e.g. 6.6.6.6 or example.com',
            'proto.v6Label': 'Target IPv6 Address', 'proto.v6Ph': 'e.g. 2001:db8::1 (brackets added automatically)',
            'detail.suspended': 'Suspended', 'detail.active': 'Active',
            'detail.port': 'Port', 'detail.target': 'Target', 'detail.used': 'Used', 'detail.quota': 'Quota', 'detail.status': 'Status',
            'nodeManage.title': 'Manage Monitor Nodes', 'nodeManage.name': 'Node Name', 'nodeManage.url': 'Node URL',
            'nodeManage.token': 'Metrics Token', 'nodeManage.add': 'Add Node',
            'nodeManage.empty': 'No monitor nodes configured; add a managed server below', 'nodeManage.fetchFail': 'Failed to load node list',
            'realm.empty': 'No Realm rules', 'realm.fetchFail': 'Failed to load Realm rules',
            'realm.added': 'Realm rule added', 'realm.deleted': 'Realm rule deleted',
            'realm.confirmDelete': 'Delete this Realm rule?',
            'tg.saved': 'Telegram config saved', 'tg.tested': 'Test message sent',
            'gfw.blocked': '⚠️ Server IP may be blocked by GFW (cannot reach Chinese network), all relay chains broken',
            'gfw.statusBlocked': 'GFW Blocked',
            'err.sessionExpired': 'Session expired, redirecting to login',
            'toast.addOk': '{proto} rule added', 'toast.editOk': 'Rule updated',
            'toast.deleteOk': 'Rule deleted', 'toast.resetOk': 'Traffic reset',
            'toast.batchOk': '{n} rules added', 'toast.batchPartial': '{n} added, {f} failed',
            'toast.startOk': 'Service started', 'toast.stopOk': 'Service stopped', 'toast.restartOk': 'Service restarted',
            'toast.pwdOk': 'Password changed', 'toast.pwdMismatch': 'New passwords do not match',
            'toast.pwdShort': 'New password must be at least 8 characters', 'toast.pwdEmpty': 'Please fill in all password fields',
            'toast.editEmpty': 'Local port, target address and port are required', 'toast.addEmpty': 'Please fill in all required fields',
            'toast.batchEmpty': 'Please enter rules', 'toast.batchFormat': 'Format error: {line}', 'toast.batchNone': 'No valid rules parsed',
            'toast.copied': 'Link copied', 'toast.nodeAdded': 'Node added', 'toast.nodeDeleted': 'Node deleted',
            'toast.nodeEmpty': 'Node name, URL and Token are required',
            'toast.confirmDelete': 'Delete this forward rule?',
            'toast.confirmReset': 'Reset traffic and resume forwarding?',
            'toast.confirmDeleteNode': 'Delete this monitor node?',
            'toast.noRemoteChanges': 'No fields modified', 'toast.remoteUpdated': 'Remote config updated',
        }
    };

    let currentLang = localStorage.getItem('nft_lang') || 'zh';

    function t(key, vars) {
        let text = (I18N[currentLang] && I18N[currentLang][key]) || I18N.zh[key] || key;
        if (vars) {
            Object.keys(vars).forEach(k => {
                text = text.replace('{' + k + '}', vars[k]);
            });
        }
        return text;
    }

    function applyI18n() {
        document.querySelectorAll('[data-i18n]').forEach(el => {
            const key = el.getAttribute('data-i18n');
            const translated = t(key);
            if (translated !== key) el.textContent = translated;
        });
        const langBtn = document.getElementById('langToggleBtn');
        if (langBtn) langBtn.textContent = currentLang === 'zh' ? 'EN' : '中文';
        if (pageTitleEl) pageTitleEl.textContent = t('view.' + activeView);
    }

    // --- DOM 引用与本地缓存状态 ---
    const rulesBody = document.getElementById('rulesBody');
    const ruleCount = document.getElementById('ruleCount');
    const statusBadge = document.getElementById('statusBadge');
    const statusText = document.getElementById('statusText');
    const pageInfo = document.getElementById('pageInfo');
    const pageSizeSelect = document.getElementById('pageSizeSelect');
    const toggleV4 = document.getElementById('toggleV4');
    const toggleV6 = document.getElementById('toggleV6');
    const ipv6Notice = document.getElementById('ipv6Notice');
    const addrLabel = document.getElementById('addrLabel');
    const remoteAddrInput = document.getElementById('remoteAddr');
    const editModal = document.getElementById('editModal');
    const passwordModal = document.getElementById('passwordModal');
    const nodesContainer = document.getElementById('nodesContainer');
    const overviewCard = document.getElementById('overviewCard');
    const overviewBody = document.getElementById('overviewBody');
    const nodeManageList = document.getElementById('nodeManageList');
    const realmRulesBody = document.getElementById('realmRulesBody');
    const pageTitleEl = document.getElementById('pageTitle');
    const sidebar = document.getElementById('sidebar');
    const sidebarBackdrop = document.getElementById('sidebarBackdrop');

    let activeView = 'nftables';
    let currentPage = 1;
    let pageSize = 10;
    let totalRules = 0;
    let allRules = [];
    let selectedProto = 'ipv4';
    let gfwBlocked = false;
    let cachedServiceStatus = null;
    let cachedLocalNodes = null;
    let cachedOverviewNodes = null;
    let cachedManageNodes = null;
    let cachedRealmRules = null;
    const expandedNodeKeys = new Set();

    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        const k = 1024;
        const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
        return (bytes / Math.pow(k, i)).toFixed(2) + ' ' + units[i];
    }

    function isIPv6(addr) {
        return Boolean(addr && addr.includes(':') && !addr.match(/^\d+\.\d+\.\d+\.\d+$/));
    }

    function setProtocol(proto) {
        selectedProto = proto;
        if (proto === 'ipv4') {
            toggleV4.className = 'toggle-btn active-v4';
            toggleV6.className = 'toggle-btn';
            ipv6Notice.classList.remove('show');
            addrLabel.textContent = t('proto.v4Label');
            remoteAddrInput.placeholder = t('proto.v4Ph');
        } else {
            toggleV4.className = 'toggle-btn';
            toggleV6.className = 'toggle-btn active-v6';
            ipv6Notice.classList.add('show');
            addrLabel.textContent = t('proto.v6Label');
            remoteAddrInput.placeholder = t('proto.v6Ph');
        }
    }
    toggleV4.addEventListener('click', () => setProtocol('ipv4'));
    toggleV6.addEventListener('click', () => setProtocol('ipv6'));

    function showToast(message, type = 'info') {
        const existing = document.querySelector('.toast');
        if (existing) existing.remove();
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.textContent = message;
        document.body.appendChild(toast);
        setTimeout(() => toast.remove(), 3500);
    }

    function renderStatus() {
        if (cachedServiceStatus === '运行中') {
            statusBadge.className = 'status-badge running';
            statusText.textContent = t('status.running');
        } else if (cachedServiceStatus === '已停止') {
            statusBadge.className = 'status-badge stopped';
            statusText.textContent = t('status.stopped');
        } else {
            statusBadge.className = 'status-badge stopped';
            statusText.textContent = t('status.unknown');
        }
        const gfwBanner = document.getElementById('gfwBanner');
        if (gfwBanner) {
            if (gfwBlocked) {
                gfwBanner.hidden = false;
                gfwBanner.textContent = t('gfw.blocked');
            } else {
                gfwBanner.hidden = true;
            }
        }
    }

    async function updateStatus() {
        try {
            const data = await apiFetch('/api/service/status');
            cachedServiceStatus = data.status;
            const wasBlocked = gfwBlocked;
            gfwBlocked = data.gfw_blocked === true;
            renderStatus();
            if (wasBlocked !== gfwBlocked && allRules.length > 0) {
                renderRules();
            }
        } catch {
            cachedServiceStatus = null;
            renderStatus();
        }
    }

    // ============================================================
    //  视图 1: nftables 规则列表与 CRUD
    // ============================================================
    async function fetchRules() {
        try {
            const data = await apiFetch(`/api/rules?page=${currentPage}&size=${pageSize}`, {
                headers: { 'Cache-Control': 'no-cache' }
            });
            totalRules = data.total || 0;
            allRules = Array.isArray(data.rules) ? data.rules : [];
            if (data.gfw_blocked !== undefined) {
                gfwBlocked = data.gfw_blocked === true;
                renderStatus();
            }
            ruleCount.textContent = t('rules.total', { n: totalRules });
            renderRules();
        } catch {
            rulesBody.innerHTML = `<tr class="empty-row"><td colspan="10">${escapeHtml(t('rules.fetchFail'))}</td></tr>`;
        }
    }

    function renderRules() {
        ruleCount.textContent = t('rules.total', { n: totalRules });
        if (allRules.length === 0) {
            rulesBody.innerHTML = `<tr class="empty-row"><td colspan="10">${escapeHtml(t('rules.empty'))}</td></tr>`;
            updatePagination();
            return;
        }

        rulesBody.innerHTML = allRules.map((rule, idx) => {
            const globalIdx = (currentPage - 1) * pageSize + idx + 1;
            const addr = rule.remote_addr || '';
            const v6 = isIPv6(addr);
            const tag = v6 ? '<span class="ip-tag v6">IPv6</span>' : '<span class="ip-tag v4">IPv4</span>';
            const noteDisplay = escapeHtml(rule.note || '-');
            const noteRaw = escapeHtml(rule.note || '');
            const idEsc = escapeHtml(rule.id);
            const lpEsc = escapeHtml(rule.local_port);
            const addrEsc = escapeHtml(addr);
            const rpEsc = escapeHtml(rule.remote_port);
            const suspended = rule.enabled === false;
            const rowClass = suspended ? 'rule-suspended' : '';

            let trafficHtml = '';
            const usedBytes = rule.used_bytes || 0;
            const quotaGB = rule.quota_gb || 0;
            const resetDay = rule.reset_day || 0;
            const resetInfo = resetDay > 0 ? (currentLang === 'zh' ? `每月${resetDay}号重置` : `Resets on day ${resetDay}`) : '';
            if (quotaGB > 0) {
                const quotaBytes = quotaGB * 1024 * 1024 * 1024;
                const pct = Math.min(100, (usedBytes / quotaBytes) * 100);
                const barColor = pct >= 100 ? 'red' : pct >= 80 ? 'yellow' : 'green';
                const textClass = pct >= 100 ? 'exceeded' : '';
                trafficHtml = `
                    <div class="traffic-cell">
                        <div class="traffic-text ${textClass}">${escapeHtml(formatBytes(usedBytes))} / ${escapeHtml(quotaGB)} GB</div>
                        <div class="traffic-bar"><div class="traffic-bar-fill ${barColor}" style="width:${pct.toFixed(1)}%"></div></div>
                        ${resetInfo ? `<div style="font-size:11px;color:var(--text-muted);margin-top:2px">${escapeHtml(resetInfo)}</div>` : ''}
                    </div>`;
            } else {
                trafficHtml = `<div class="traffic-text">${escapeHtml(formatBytes(usedBytes))} / ${escapeHtml(t('traffic.unlimited'))}</div>`;
            }

            let statusTag;
            if (gfwBlocked && !suspended) {
                statusTag = `<span class="status-tag gfw-blocked">${escapeHtml(t('gfw.statusBlocked'))}</span>`;
            } else if (suspended) {
                statusTag = `<span class="status-tag suspended">${escapeHtml(t('status.suspended'))}</span>`;
            } else if (rule.reachable === false) {
                statusTag = `<span class="status-tag unreachable">${escapeHtml(t('status.unreachable'))}</span>`;
            } else if (rule.reachable === true) {
                statusTag = `<span class="status-tag active">${escapeHtml(t('status.active'))}</span>`;
            } else {
                statusTag = `<span class="status-tag checking">${escapeHtml(t('status.checkingShort'))}</span>`;
            }

            let actionsHtml = `
                <button class="btn btn-outline btn-sm" data-action="edit" data-id="${idEsc}" data-localport="${lpEsc}" data-addr="${addrEsc}" data-port="${rpEsc}" data-note="${noteRaw}" data-quota="${escapeHtml(quotaGB)}" data-resetday="${escapeHtml(resetDay)}">${escapeHtml(t('rules.edit'))}</button>
                <button class="btn btn-danger btn-sm" data-action="delete" data-id="${idEsc}">${escapeHtml(t('rules.delete'))}</button>`;
            if (quotaGB > 0) {
                actionsHtml += `<button class="btn btn-warning btn-sm" data-action="reset" data-id="${idEsc}">${escapeHtml(t('rules.reset'))}</button>`;
            }

            return `<tr class="${rowClass}">
                <td>${globalIdx}</td>
                <td><strong>${lpEsc}</strong></td>
                <td>${tag}</td>
                <td>${addrEsc}</td>
                <td>${rpEsc}</td>
                <td>TCP + UDP</td>
                <td>${trafficHtml}</td>
                <td>${statusTag}</td>
                <td style="color:var(--text-secondary);font-size:13px;max-width:120px;overflow:hidden;text-overflow:ellipsis" title="${noteDisplay}">${noteDisplay}</td>
                <td>${actionsHtml}</td>
            </tr>`;
        }).join('');

        updatePagination();
    }

    function updatePagination() {
        const totalPages = Math.max(1, Math.ceil(totalRules / pageSize));
        pageInfo.textContent = t('page.info', { cur: currentPage, total: totalPages });
        document.getElementById('prevPage').disabled = currentPage <= 1;
        document.getElementById('nextPage').disabled = currentPage >= totalPages;
    }

    rulesBody.addEventListener('click', async (e) => {
        const btn = e.target.closest('[data-action]');
        if (!btn) return;
        const action = btn.dataset.action;
        const id = btn.dataset.id;

        if (action === 'delete') {
            if (!confirm(t('toast.confirmDelete'))) return;
            try {
                await apiFetch(`/api/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
                showToast(t('toast.deleteOk'), 'success');
                await fetchRules();
                await updateStatus();
            } catch (err) {
                showToast(err.message, 'error');
            }
        } else if (action === 'edit') {
            document.getElementById('editRuleId').value = id;
            document.getElementById('editLocalPort').value = btn.dataset.localport || '';
            document.getElementById('editRemoteAddr').value = btn.dataset.addr || '';
            document.getElementById('editRemotePort').value = btn.dataset.port || '';
            document.getElementById('editRuleNote').value = btn.dataset.note || '';
            document.getElementById('editQuotaGB').value = btn.dataset.quota || '0';
            document.getElementById('editResetDay').value = btn.dataset.resetday || '0';
            editModal.classList.add('show');
        } else if (action === 'reset') {
            if (!confirm(t('toast.confirmReset'))) return;
            try {
                await apiFetch(`/api/rules/${encodeURIComponent(id)}/reset`, { method: 'POST' });
                showToast(t('toast.resetOk'), 'success');
                await fetchRules();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }
    });

    document.getElementById('editCancelBtn').addEventListener('click', () => editModal.classList.remove('show'));
    editModal.addEventListener('click', (e) => { if (e.target === editModal) editModal.classList.remove('show'); });

    document.getElementById('editSaveBtn').addEventListener('click', async () => {
        const id = document.getElementById('editRuleId').value;
        const localPort = document.getElementById('editLocalPort').value.trim();
        const remoteAddr = document.getElementById('editRemoteAddr').value.trim();
        const remotePort = document.getElementById('editRemotePort').value.trim();
        const note = document.getElementById('editRuleNote').value.trim();
        const quotaGB = parseFloat(document.getElementById('editQuotaGB').value) || 0;
        const resetDay = parseInt(document.getElementById('editResetDay').value, 10) || 0;

        if (!localPort || !remoteAddr || !remotePort) {
            showToast(t('toast.editEmpty'), 'error');
            return;
        }
        try {
            await apiFetch(`/api/rules/${encodeURIComponent(id)}`, {
                method: 'PUT',
                body: JSON.stringify({ local_port: localPort, remote_addr: remoteAddr, remote_port: remotePort, note, quota_gb: quotaGB, reset_day: resetDay })
            });
            showToast(t('toast.editOk'), 'success');
            editModal.classList.remove('show');
            await fetchRules();
            await updateStatus();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    document.getElementById('addRuleBtn').addEventListener('click', async () => {
        const lp = document.getElementById('localPort').value.trim();
        let ra = document.getElementById('remoteAddr').value.trim();
        const rp = document.getElementById('remotePort').value.trim();
        const note = document.getElementById('ruleNote').value.trim();
        const quota = parseFloat(document.getElementById('ruleQuota').value) || 0;
        const resetDay = parseInt(document.getElementById('ruleResetDay').value, 10) || 0;

        if (!lp || !ra || !rp) {
            showToast(t('toast.addEmpty'), 'error');
            return;
        }
        if (selectedProto === 'ipv6' && !ra.startsWith('[')) {
            ra = `[${ra}]`;
        }
        try {
            await apiFetch('/api/rules', {
                method: 'POST',
                body: JSON.stringify({ local_port: lp, remote_addr: ra, remote_port: rp, note, quota_gb: quota, reset_day: resetDay })
            });
            showToast(t('toast.addOk', { proto: selectedProto.toUpperCase() }), 'success');
            ['localPort', 'remoteAddr', 'remotePort', 'ruleNote', 'ruleQuota', 'ruleResetDay'].forEach(id => {
                document.getElementById(id).value = '';
            });
            await fetchRules();
            await updateStatus();
        } catch (e) {
            showToast(e.message, 'error');
        }
    });

    document.getElementById('batchAddBtn').addEventListener('click', async () => {
        const text = document.getElementById('batchRules').value.trim();
        if (!text) { showToast(t('toast.batchEmpty'), 'error'); return; }

        const lines = text.split('\n').filter(Boolean);
        const parsedRules = [];
        for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            const ipv6Match = trimmed.match(/^(\d+):\[([^\]]+)\]:(\d+)$/);
            const ipv4Match = trimmed.match(/^(\d+):([^:\[\]]+):(\d+)$/);
            if (ipv6Match) {
                parsedRules.push({ local_port: ipv6Match[1], remote_addr: `[${ipv6Match[2]}]`, remote_port: ipv6Match[3] });
            } else if (ipv4Match) {
                parsedRules.push({ local_port: ipv4Match[1], remote_addr: ipv4Match[2], remote_port: ipv4Match[3] });
            } else {
                showToast(t('toast.batchFormat', { line: trimmed }), 'error');
                return;
            }
        }
        if (parsedRules.length === 0) { showToast(t('toast.batchNone'), 'error'); return; }

        try {
            const data = await apiFetch('/api/rules/batch', {
                method: 'POST',
                body: JSON.stringify({ rules: parsedRules })
            });
            const failedCount = (data.failed && data.failed.length) || 0;
            const msg = failedCount > 0
                ? t('toast.batchPartial', { n: data.added, f: failedCount })
                : t('toast.batchOk', { n: data.added });
            showToast(msg, data.added > 0 ? 'success' : 'error');
            document.getElementById('batchRules').value = '';
            await fetchRules();
            await updateStatus();
        } catch (e) {
            showToast(e.message, 'error');
        }
    });

    // --- 服务控制 ---
    async function serviceAction(action, okKey) {
        try {
            const data = await apiFetch(`/api/service/${action}`, { method: 'POST' });
            showToast(data.message || t(okKey), 'success');
            await updateStatus();
        } catch (e) {
            showToast(e.message, 'error');
        }
    }
    document.getElementById('startBtn').addEventListener('click', () => serviceAction('start', 'toast.startOk'));
    document.getElementById('stopBtn').addEventListener('click', () => serviceAction('stop', 'toast.stopOk'));
    document.getElementById('restartBtn').addEventListener('click', () => serviceAction('restart', 'toast.restartOk'));

    // --- 登出与修改密码 ---
    document.getElementById('logoutBtn').addEventListener('click', async () => {
        try { await apiFetch('/logout', { method: 'POST' }); } catch {}
        window.location.href = '/login';
    });

    const pwdSaveBtn = document.getElementById('pwdSaveBtn');
    document.getElementById('changePasswordBtn').addEventListener('click', () => {
        ['oldPassword', 'newPassword', 'confirmPassword'].forEach(id => { document.getElementById(id).value = ''; });
        passwordModal.classList.add('show');
    });
    document.getElementById('pwdCancelBtn').addEventListener('click', () => passwordModal.classList.remove('show'));
    passwordModal.addEventListener('click', (e) => { if (e.target === passwordModal) passwordModal.classList.remove('show'); });

    pwdSaveBtn.addEventListener('click', async () => {
        const oldPwd = document.getElementById('oldPassword').value.trim();
        const newPwd = document.getElementById('newPassword').value.trim();
        const confirmPwd = document.getElementById('confirmPassword').value.trim();

        if (!oldPwd || !newPwd || !confirmPwd) { showToast(t('toast.pwdEmpty'), 'error'); return; }
        if (newPwd !== confirmPwd) { showToast(t('toast.pwdMismatch'), 'error'); return; }
        if (newPwd.length < 8) { showToast(t('toast.pwdShort'), 'error'); return; }

        pwdSaveBtn.disabled = true;
        pwdSaveBtn.textContent = t('pwd.changing');
        try {
            await apiFetch('/api/password', {
                method: 'PUT',
                body: JSON.stringify({ old_password: oldPwd, new_password: newPwd })
            });
            showToast(t('toast.pwdOk'), 'success');
            passwordModal.classList.remove('show');
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            pwdSaveBtn.disabled = false;
            pwdSaveBtn.textContent = t('pwd.confirm');
        }
    });

    // --- 分页 ---
    document.getElementById('prevPage').addEventListener('click', () => {
        if (currentPage > 1) { currentPage--; fetchRules(); }
    });
    document.getElementById('nextPage').addEventListener('click', () => {
        const totalPages = Math.ceil(totalRules / pageSize);
        if (currentPage < totalPages) { currentPage++; fetchRules(); }
    });
    pageSizeSelect.addEventListener('change', () => {
        pageSize = parseInt(pageSizeSelect.value, 10);
        currentPage = 1;
        fetchRules();
    });

    // ============================================================
    //  视图 3: 本地已部署节点、主控总览与受管节点 CRUD
    // ============================================================
    async function fetchNodes() {
        try {
            const data = await apiFetch('/api/nodes');
            cachedLocalNodes = data.nodes || [];
            renderNodes(cachedLocalNodes);
        } catch {
            nodesContainer.innerHTML = `<div class="nodes-empty">${escapeHtml(t('nodes.fetchFail'))}</div>`;
        }
    }

    function renderNodes(nodes) {
        if (!nodes || nodes.length === 0) {
            nodesContainer.innerHTML = `<div class="nodes-empty">${escapeHtml(t('nodes.empty'))}</div>`;
            return;
        }
        nodesContainer.innerHTML = nodes.map(node => {
            const statusClass = node.status === '运行中' ? 'running' : 'stopped';
            const statusLabel = node.status === '运行中' ? t('status.running') : t('status.stopped');
            let infoRows = '';
            let icon = '';
            if (node.type === 'Xray Reality') {
                icon = '<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path></svg>';
                infoRows = `
                    <span class="label">协议</span><span class="value">VLESS + Reality</span>
                    <span class="label">地址</span><span class="value">${escapeHtml(node.address || '-')}</span>
                    <span class="label">端口</span><span class="value">${escapeHtml(node.port || '-')}</span>
                    <span class="label">UUID</span><span class="value">${escapeHtml(node.uuid || '-')}</span>
                    <span class="label">流控</span><span class="value">${escapeHtml(node.flow || '-')}</span>
                    <span class="label">传输</span><span class="value">${escapeHtml(node.network || '-')}</span>
                    <span class="label">安全</span><span class="value">${escapeHtml(node.security || '-')}</span>
                    <span class="label">SNI</span><span class="value">${escapeHtml(node.sni || '-')}</span>
                    <span class="label">公钥</span><span class="value">${escapeHtml(node.public_key || '-')}</span>
                    <span class="label">Short ID</span><span class="value">${escapeHtml(node.short_id || '-')}</span>`;
            } else if (node.type === 'Shadowsocks') {
                icon = '<svg class="icon-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"></circle><path d="M12 16v-4"></path><path d="M12 8h.01"></path></svg>';
                infoRows = `
                    <span class="label">协议</span><span class="value">Shadowsocks</span>
                    <span class="label">地址</span><span class="value">${escapeHtml(node.address || '-')}</span>
                    <span class="label">端口</span><span class="value">${escapeHtml(node.port || '-')}</span>
                    <span class="label">密码</span><span class="value">${escapeHtml(node.password || '-')}</span>
                    <span class="label">加密方式</span><span class="value">${escapeHtml(node.method || '-')}</span>`;
            }
            const linkHtml = node.link
                ? `<div class="node-link" data-link="${escapeHtml(encodeURIComponent(node.link))}" title="${escapeHtml(t('nodes.copyHint'))}">
                       ${escapeHtml(node.link)}
                       <span class="copy-hint">${escapeHtml(t('nodes.copyHint'))}</span>
                   </div>`
                : '';
            return `<div class="node-card">
                <div class="node-header">
                    <div class="node-type">${icon} ${escapeHtml(node.type)}</div>
                    <span class="node-status ${statusClass}">${escapeHtml(statusLabel)}</span>
                </div>
                <div class="node-info">${infoRows}</div>
                ${linkHtml}
            </div>`;
        }).join('');
    }

    // Event delegation for copying local node links.
    nodesContainer.addEventListener('click', (e) => {
        const el = e.target.closest('.node-link');
        if (!el) return;
        const link = decodeURIComponent(el.dataset.link || '');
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
    });

    document.getElementById('refreshNodesBtn').addEventListener('click', () => {
        nodesContainer.innerHTML = `<div class="nodes-empty">${escapeHtml(t('nodes.refreshing'))}</div>`;
        fetchNodes();
    });

    // --- 节点总览（支持跨节点 XSS 彻底防护 + 60s 刷新保留已展开子表） ---
    function buildOverviewDetailHtml(node) {
        const rules = node.rules || [];
        if (rules.length === 0) return '';
        return `<tr class="node-detail-row"><td colspan="6">
            <div class="node-detail-content">
                <table>
                    <tr><th>${escapeHtml(t('detail.port'))}</th><th>${escapeHtml(t('detail.target'))}</th><th>${escapeHtml(t('detail.used'))}</th><th>${escapeHtml(t('detail.quota'))}</th><th>${escapeHtml(t('detail.status'))}</th></tr>
                    ${rules.map(r => {
                        const statusText = r.enabled === false
                            ? `<span class="status-tag suspended">${escapeHtml(t('detail.suspended'))}</span>`
                            : `<span class="status-tag active">${escapeHtml(t('detail.active'))}</span>`;
                        const quota = r.quota_gb > 0 ? `${escapeHtml(r.quota_gb)} GB` : escapeHtml(t('traffic.unlimited'));
                        return `<tr>
                            <td>${escapeHtml(r.local_port)}</td>
                            <td>${escapeHtml(r.remote_addr)}:${escapeHtml(r.remote_port)}</td>
                            <td>${escapeHtml(formatBytes(r.used_bytes || 0))}</td>
                            <td>${quota}</td>
                            <td>${statusText}</td>
                        </tr>`;
                    }).join('')}
                </table>
            </div>
        </td></tr>`;
    }

    async function fetchOverview() {
        try {
            const data = await apiFetch('/api/nodes/overview');
            const nodes = data.nodes || [];
            cachedOverviewNodes = nodes;
            if (nodes.length === 0) {
                overviewCard.hidden = true;
                return;
            }
            overviewCard.hidden = false;
            renderOverview(nodes);
        } catch {
            overviewCard.hidden = true;
        }
    }

    function renderOverview(nodes) {
        if (!nodes || nodes.length === 0) {
            overviewCard.hidden = true;
            return;
        }
        overviewCard.hidden = false;
        overviewBody.innerHTML = nodes.map((node, idx) => {
            const nodeKey = String(node.id || node.url || idx);
            const onlineClass = node.online ? 'on' : 'off';
            const onlineText = node.online ? t('overview.online') : t('overview.offline');
            const rulesCount = (node.rules || []).length;
            const totalUsed = (node.rules || []).reduce((s, r) => s + (r.used_bytes || 0), 0);
            const totalQuota = (node.rules || []).reduce((s, r) => s + (r.quota_gb || 0), 0);
            const quotaText = totalQuota > 0 ? `${totalQuota} GB` : t('traffic.unlimited');
            const lastSeen = node.last_seen ? new Date(node.last_seen).toLocaleTimeString() : '-';
            const rowStyle = node.online ? '' : 'style="color:var(--danger); opacity:0.7"';
            const displayName = escapeHtml(node.name || node.hostname || node.url);
            const detailHtml = expandedNodeKeys.has(nodeKey) ? buildOverviewDetailHtml(node) : '';

            return `<tr data-node-idx="${idx}" data-node-key="${escapeHtml(nodeKey)}" ${rowStyle}>
                <td><strong>${displayName}</strong></td>
                <td><span class="online-dot ${onlineClass}"></span>${escapeHtml(onlineText)}</td>
                <td>${rulesCount}</td>
                <td>${escapeHtml(formatBytes(totalUsed))}</td>
                <td>${escapeHtml(quotaText)}</td>
                <td>${escapeHtml(lastSeen)}</td>
            </tr>${detailHtml}`;
        }).join('');
    }

    overviewBody.addEventListener('click', (e) => {
        const tr = e.target.closest('tr[data-node-idx]');
        if (!tr || !cachedOverviewNodes) return;
        const idx = parseInt(tr.dataset.nodeIdx, 10);
        const nodeKey = tr.dataset.nodeKey;
        const existing = tr.nextElementSibling;
        if (existing && existing.classList.contains('node-detail-row')) {
            existing.remove();
            expandedNodeKeys.delete(nodeKey);
            return;
        }
        const node = cachedOverviewNodes[idx];
        if (!node || !(node.rules && node.rules.length > 0)) return;
        expandedNodeKeys.add(nodeKey);
        tr.insertAdjacentHTML('afterend', buildOverviewDetailHtml(node));
    });

    const refreshOverviewBtn = document.getElementById('refreshOverviewBtn');
    if (refreshOverviewBtn) {
        refreshOverviewBtn.addEventListener('click', () => {
            overviewBody.innerHTML = `<tr><td colspan="6" class="overview-empty">${escapeHtml(t('overview.refreshing'))}</td></tr>`;
            fetchOverview();
        });
    }

    // --- 节点管理 CRUD（使用稳定 UUID ID + 脱敏 Token，无重复调用 fetchOverview） ---
    async function fetchNodeManage() {
        try {
            const data = await apiFetch('/api/nodes/manage');
            cachedManageNodes = data.nodes || [];
            renderNodeManage(cachedManageNodes);
            if (cachedManageNodes.length === 0) {
                overviewCard.hidden = true;
            }
        } catch {
            nodeManageList.innerHTML = `<div style="color:var(--text-muted);font-size:13px">${escapeHtml(t('nodeManage.fetchFail'))}</div>`;
        }
    }

    function renderNodeManage(nodes) {
        if (!nodes || nodes.length === 0) {
            nodeManageList.innerHTML = `<div style="color:var(--text-muted);font-size:13px">${escapeHtml(t('nodeManage.empty'))}</div>`;
            return;
        }
        nodeManageList.innerHTML = nodes.map((n, idx) => {
            const id = escapeHtml(n.id || String(idx));
            const name = escapeHtml(n.name || '');
            const url = escapeHtml(n.url || '');
            const tokenMasked = escapeHtml(n.token_masked || '****');
            return `<div style="background:var(--bg-secondary);border-radius:8px;padding:12px 16px;margin-bottom:8px;border:1px solid var(--border)">
                <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">
                    <strong style="font-size:14px">${name}</strong>
                    <div style="display:flex;gap:6px">
                        <button class="btn btn-outline btn-sm" data-edit-node="${id}" data-node-name="${name}">${escapeHtml(t('remote.editBtn'))}</button>
                        <button class="btn btn-danger btn-sm" data-del-node="${id}">${escapeHtml(t('rules.delete'))}</button>
                    </div>
                </div>
                <div style="display:flex;gap:16px;font-size:12px;color:var(--text-secondary)">
                    <span style="font-family:monospace">📡 ${url}</span>
                    <span style="font-family:monospace;color:var(--text-muted)">🔑 ${tokenMasked}</span>
                </div>
            </div>`;
        }).join('');
    }

    nodeManageList.addEventListener('click', async (e) => {
        const delBtn = e.target.closest('[data-del-node]');
        if (delBtn) {
            const id = delBtn.dataset.delNode;
            if (!confirm(t('toast.confirmDeleteNode'))) return;
            try {
                await apiFetch(`/api/nodes/manage/${encodeURIComponent(id)}`, { method: 'DELETE' });
                showToast(t('toast.nodeDeleted'), 'success');
                await fetchNodeManage();
                await fetchOverview();
            } catch (err) {
                showToast(err.message, 'error');
            }
            return;
        }
        const editBtn = e.target.closest('[data-edit-node]');
        if (editBtn) {
            openRemoteNodeEditModal(editBtn.dataset.editNode, editBtn.dataset.nodeName || 'Unnamed');
        }
    });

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
            document.getElementById('nodeManageName').value = '';
            document.getElementById('nodeManageURL').value = '';
            document.getElementById('nodeManageToken').value = '';
            await fetchNodeManage();
            setTimeout(fetchOverview, 1500);
        } catch (e) {
            showToast(e.message, 'error');
        }
    });

    // --- 远程节点配置编辑弹窗（使用稳定 node_id + dest/spider_x 预填） ---
    const remoteNodeModal = document.getElementById('remoteNodeModal');
    const closeRemoteNodeModal = () => { remoteNodeModal.style.display = 'none'; };
    document.getElementById('closeRemoteNodeModal').addEventListener('click', closeRemoteNodeModal);
    document.getElementById('cancelRemoteNodeModal').addEventListener('click', closeRemoteNodeModal);
    remoteNodeModal.addEventListener('click', (e) => { if (e.target === remoteNodeModal) closeRemoteNodeModal(); });

    async function openRemoteNodeEditModal(nodeId, nodeName) {
        document.getElementById('remoteNodeId').value = nodeId;
        document.getElementById('remoteNodeModalTitle').textContent = `编辑远程配置 - ${nodeName}`;
        ['remoteXraySNI', 'remoteXrayDest', 'remoteXrayPort', 'remoteXrayShortID', 'remoteXraySpiderX', 'remoteSsPort', 'remoteSsPassword'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.value = '';
        });
        document.getElementById('remoteXrayFingerprint').value = '';
        document.getElementById('remoteSsMethod').value = '';
        document.getElementById('remoteNodeTypeSelect').value = 'xray';
        document.getElementById('remoteNodeType').value = 'xray';
        document.getElementById('remoteXrayFields').style.display = '';
        document.getElementById('remoteSsFields').style.display = 'none';
        remoteNodeModal.style.display = 'flex';

        try {
            document.getElementById('remoteNodeModalTitle').textContent = `编辑远程配置 - ${nodeName}（读取中...）`;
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
            document.getElementById('remoteNodeModalTitle').textContent = `编辑远程配置 - ${nodeName}`;
        } catch {
            document.getElementById('remoteNodeModalTitle').textContent = `编辑远程配置 - ${nodeName}（读取失败）`;
        }
    }

    document.getElementById('remoteNodeTypeSelect').addEventListener('change', (e) => {
        const type = e.target.value;
        document.getElementById('remoteNodeType').value = type;
        document.getElementById('remoteXrayFields').style.display = type === 'xray' ? '' : 'none';
        document.getElementById('remoteSsFields').style.display = type === 'ss' ? '' : 'none';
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
            closeRemoteNodeModal();
            fetchNodes();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // ============================================================
    //  视图 2: Realm 规则 CRUD
    // ============================================================
    async function fetchRealmRules() {
        try {
            const data = await apiFetch('/api/realm/rules');
            cachedRealmRules = data.rules || [];
            renderRealmRules(cachedRealmRules);
        } catch {
            if (realmRulesBody) {
                realmRulesBody.innerHTML = `<tr class="empty-row"><td colspan="7">${escapeHtml(t('realm.fetchFail'))}</td></tr>`;
            }
        }
    }

    function renderRealmRules(rules) {
        if (!realmRulesBody) return;
        if (!rules || rules.length === 0) {
            realmRulesBody.innerHTML = `<tr class="empty-row"><td colspan="7">${escapeHtml(t('realm.empty'))}</td></tr>`;
            return;
        }
        realmRulesBody.innerHTML = rules.map((r, idx) => `<tr>
            <td>${idx + 1}</td>
            <td><strong>${escapeHtml(r.listen_port)}</strong></td>
            <td>${escapeHtml(r.network || 'tcp+udp')}</td>
            <td>${escapeHtml(r.remote_addr)}</td>
            <td>${escapeHtml(r.remote_port)}</td>
            <td style="color:var(--text-secondary);font-size:13px">${escapeHtml(r.note || '-')}</td>
            <td><button class="btn btn-danger btn-sm" data-realm-delete="${escapeHtml(r.id)}">${escapeHtml(t('rules.delete'))}</button></td>
        </tr>`).join('');
    }

    if (realmRulesBody) {
        realmRulesBody.addEventListener('click', async (e) => {
            const btn = e.target.closest('[data-realm-delete]');
            if (!btn) return;
            const id = btn.dataset.realmDelete;
            if (!confirm(t('realm.confirmDelete'))) return;
            try {
                await apiFetch(`/api/realm/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
                showToast(t('realm.deleted'), 'success');
                fetchRealmRules();
            } catch (err) {
                showToast(err.message, 'error');
            }
        });
    }

    const addRealmRuleBtn = document.getElementById('addRealmRuleBtn');
    if (addRealmRuleBtn) {
        addRealmRuleBtn.addEventListener('click', async () => {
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
                fetchRealmRules();
            } catch (e) {
                showToast(e.message, 'error');
            }
        });
    }

    const refreshRealmBtn = document.getElementById('refreshRealmBtn');
    if (refreshRealmBtn) {
        refreshRealmBtn.addEventListener('click', () => {
            if (realmRulesBody) realmRulesBody.innerHTML = `<tr class="empty-row"><td colspan="7">${escapeHtml(t('overview.refreshing'))}</td></tr>`;
            fetchRealmRules();
        });
    }

    // ============================================================
    //  视图 4: Telegram 推送配置
    // ============================================================
    async function loadTgConfig() {
        try {
            const cfg = await apiFetch('/api/tg/config');
            const el = (id) => document.getElementById(id);
            if (el('tgBotToken')) el('tgBotToken').value = cfg.bot_token || '';
            if (el('tgChatID')) el('tgChatID').value = cfg.chat_id || '';
            if (el('tgReportTime')) el('tgReportTime').value = cfg.report_time || '08:00';
            if (el('tgEnabled')) el('tgEnabled').checked = Boolean(cfg.enabled);
            if (el('tgDailyReport')) el('tgDailyReport').checked = Boolean(cfg.daily_report);
            if (el('tgAlertQuota')) el('tgAlertQuota').checked = Boolean(cfg.alert_quota);
            if (el('tgAlertGFW')) el('tgAlertGFW').checked = Boolean(cfg.alert_gfw);
        } catch {}
    }

    const saveTgConfigBtn = document.getElementById('saveTgConfigBtn');
    if (saveTgConfigBtn) {
        saveTgConfigBtn.addEventListener('click', async () => {
            const el = (id) => document.getElementById(id);
            const cfg = {
                enabled: el('tgEnabled') ? el('tgEnabled').checked : false,
                bot_token: el('tgBotToken') ? el('tgBotToken').value.trim() : '',
                chat_id: el('tgChatID') ? el('tgChatID').value.trim() : '',
                daily_report: el('tgDailyReport') ? el('tgDailyReport').checked : false,
                report_time: el('tgReportTime') ? el('tgReportTime').value : '08:00',
                alert_quota: el('tgAlertQuota') ? el('tgAlertQuota').checked : false,
                alert_gfw: el('tgAlertGFW') ? el('tgAlertGFW').checked : false
            };
            try {
                await apiFetch('/api/tg/config', { method: 'POST', body: JSON.stringify(cfg) });
                showToast(t('tg.saved'), 'success');
            } catch (e) {
                showToast(e.message, 'error');
            }
        });
    }

    const testTgBtn = document.getElementById('testTgBtn');
    if (testTgBtn) {
        testTgBtn.addEventListener('click', async () => {
            try {
                await apiFetch('/api/tg/test', { method: 'POST' });
                showToast(t('tg.tested'), 'success');
            } catch (e) {
                showToast(e.message, 'error');
            }
        });
    }

    // ============================================================
    //  侧边栏导航、移动端抽屉与语言切换（零冗余网络请求）
    // ============================================================
    function closeMobileSidebar() {
        if (sidebar) sidebar.classList.remove('open');
        if (sidebarBackdrop) sidebarBackdrop.classList.remove('show');
    }
    const mobileMenuBtn = document.getElementById('mobileMenuBtn');
    if (mobileMenuBtn) {
        mobileMenuBtn.addEventListener('click', () => {
            if (sidebar) sidebar.classList.toggle('open');
            if (sidebarBackdrop) sidebarBackdrop.classList.toggle('show');
        });
    }
    if (sidebarBackdrop) {
        sidebarBackdrop.addEventListener('click', closeMobileSidebar);
    }

    const navItems = document.querySelectorAll('.sidebar-nav .nav-item[data-view]');
    const viewPanels = document.querySelectorAll('.view-panel');

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const viewId = item.dataset.view;
            activeView = viewId;
            navItems.forEach(n => n.classList.remove('active'));
            item.classList.add('active');
            viewPanels.forEach(p => p.classList.remove('active'));
            const target = document.getElementById('view-' + viewId);
            if (target) target.classList.add('active');
            if (pageTitleEl) pageTitleEl.textContent = t('view.' + viewId);
            closeMobileSidebar();

            // 按需懒加载当前视图数据（无重复请求）
            if (viewId === 'nftables') {
                fetchRules();
            } else if (viewId === 'realm') {
                fetchRealmRules();
            } else if (viewId === 'telegram') {
                loadTgConfig();
            } else if (viewId === 'nodes') {
                fetchNodeManage();
                fetchOverview();
                fetchNodes();
            }
        });
    });

    function toggleLang() {
        currentLang = currentLang === 'zh' ? 'en' : 'zh';
        localStorage.setItem('nft_lang', currentLang);
        applyI18n();
        // 纯本地缓存重绘，零网络请求
        renderStatus();
        renderRules();
        setProtocol(selectedProto);
        if (cachedLocalNodes !== null) renderNodes(cachedLocalNodes);
        if (cachedOverviewNodes !== null) renderOverview(cachedOverviewNodes);
        if (cachedManageNodes !== null) renderNodeManage(cachedManageNodes);
        if (cachedRealmRules !== null) renderRealmRules(cachedRealmRules);
    }

    const langToggleBtn = document.getElementById('langToggleBtn');
    if (langToggleBtn) langToggleBtn.addEventListener('click', toggleLang);
    applyI18n();

    // 首屏仅加载当前活跃视图（nftables）与状态（2 次请求，而非原先 6 次）
    fetchRules();
    updateStatus();

    // 可见性 + 活跃视图感知轮询：隐藏标签页零空转
    setInterval(() => {
        if (document.hidden) return;
        updateStatus();
    }, 15000);

    setInterval(() => {
        if (document.hidden) return;
        if (activeView === 'nftables') fetchRules();
        if (activeView === 'nodes') fetchOverview();
    }, 60000);

    document.addEventListener('visibilitychange', () => {
        if (!document.hidden) {
            updateStatus();
            if (activeView === 'nftables') fetchRules();
            if (activeView === 'nodes') fetchOverview();
        }
    });
});
