(() => {
  'use strict';

  const TOKEN = window.__MEMSCOPE_TOKEN__ || '';

  const state = {
    snapshot: null,
    poolReport: null,
    startupItems: null,
    activeTab: 'overview',
    viewMode: 'grouped', // 'grouped' | 'flat'
    safetyFilter: 'all',
    sortBy: 'private',
    search: '',
    expandedGroups: new Set(),
    selectedKeys: new Set(), // groupKey in grouped mode, or String(pid) in flat mode
    refreshTimer: null,
    refreshMs: 5000,
    lastTableHTML: '',
    pendingKill: null,
    drawerItem: null,
    lastReportText: '',
  };

  // === Formatting Utilities ===
  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined || isNaN(bytes)) return '--';
    const neg = bytes < 0;
    const abs = Math.abs(bytes);
    const sign = neg ? '-' : '';
    if (abs >= 1024 * 1024 * 1024) {
      return `${sign}${(abs / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    }
    if (abs >= 1024 * 1024) {
      const mb = abs / (1024 * 1024);
      return `${sign}${mb >= 100 ? mb.toFixed(0) : mb.toFixed(1)} MB`;
    }
    if (abs >= 1024) {
      return `${sign}${(abs / 1024).toFixed(0)} KB`;
    }
    return `${sign}${abs} B`;
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function safetyClass(level) {
    return `safety-badge safety-${level || 'optional'}`;
  }

  // === HTTP Helper ===
  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (opts.method && opts.method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      headers['X-MemScope-Token'] = TOKEN;
    }
    let resp;
    try {
      resp = await fetch(path, { ...opts, headers });
    } catch (netErr) {
      throw new Error('无法连接本地 MemScope 后台服务（可能已退出），请重新双击运行 MemScope.exe');
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `请求失败 (HTTP ${resp.status})`);
    }
    return data;
  }

  // === Toast Notification ===
  function toast(msg, type = 'info') {
    const container = document.getElementById('toast-container');
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = msg;
    container.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s';
      setTimeout(() => el.remove(), 260);
    }, 4200);
  }

  // === Data Loading ===
  async function loadSnapshot(silent = false) {
    try {
      const snap = await api('/api/snapshot');
      state.snapshot = snap;
      renderSnapshot(snap);
    } catch (err) {
      if (!silent) toast(err.message, 'error');
    }
  }

  async function loadPoolReport(force = false) {
    if (state.poolReport && !force) return;
    const box = document.getElementById('pool-summary-box');
    box.textContent = '正在扫描 Windows 内核池标签与已加载第三方驱动...';
    try {
      const report = await api('/api/pool');
      state.poolReport = report;
      renderPoolReport(report);
    } catch (err) {
      box.textContent = '扫描失败：' + err.message;
      toast(err.message, 'error');
    }
  }

  async function loadStartupItems(force = false) {
    if (state.startupItems && !force) return;
    const tbody = document.getElementById('startup-tbody');
    tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">正在扫描注册表、启动文件夹与第三方自启服务...</td></tr>';
    try {
      const res = await api('/api/startup');
      state.startupItems = res.items || [];
      renderStartupItems(state.startupItems);
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">读取失败：${esc(err.message)}</td></tr>`;
    }
  }

  // === Render: Snapshot Overview ===
  function renderSnapshot(snap) {
    const m = snap.memory;

    // Host & Status
    const ts = new Date(snap.timestamp).toLocaleTimeString('zh-CN', { hour12: false });
    document.getElementById('host-subtitle').textContent =
      `${snap.hostName} · ${snap.OSVersion || snap.osVersion} · ${m.processCount} 个进程 · 更新于 ${ts}`;

    const adminBadge = document.getElementById('badge-admin');
    if (snap.isAdmin) {
      adminBadge.textContent = '管理员已提权';
      adminBadge.className = 'pill-mini pill-admin';
    } else {
      adminBadge.textContent = '普通权限';
      adminBadge.className = 'pill-mini pill-warn';
    }
    document.getElementById('self-mem-label').textContent = fmtBytes(snap.selfMemoryBytes);

    const aiDot = document.getElementById('ai-status-dot');
    aiDot.classList.toggle('ready', !!snap.aiConfigured);
    aiDot.title = snap.aiConfigured ? 'AI 模型已配置就绪' : '未配置 API Key';

    // Demo banner
    const demoBanner = document.getElementById('demo-banner');
    if (snap.isDemoMode) {
      demoBanner.classList.remove('hidden');
      document.getElementById('demo-banner-text').textContent = snap.demoReason || '交互演示模式';
    } else {
      demoBanner.classList.add('hidden');
    }

    // KPI 1: Used
    document.getElementById('kpi-used').textContent = fmtBytes(m.usedBytes);
    document.getElementById('kpi-pct').textContent = `${m.usagePercent.toFixed(1)}%`;
    document.getElementById('kpi-used-sub').textContent =
      `可用 ${fmtBytes(m.availableBytes)} / 总计 ${fmtBytes(m.totalPhysBytes)}`;
    const bar = document.getElementById('kpi-used-bar');
    bar.style.width = `${Math.min(100, m.usagePercent).toFixed(1)}%`;
    bar.className = 'mini-progress-fill' + (m.usagePercent >= 80 ? ' critical' : m.usagePercent >= 60 ? ' high' : '');

    // KPI 2: Hidden non-process memory
    document.getElementById('kpi-hidden').textContent = fmtBytes(m.hiddenMemoryBytes);
    document.getElementById('kpi-hidden-sub').textContent =
      `全部进程私有工作集之和仅 ${fmtBytes(m.breakdown.processPrivateBytes)}`;

    // KPI 3: Kernel Pools
    document.getElementById('kpi-pool').textContent =
      `${fmtBytes(m.nonPagedPoolBytes)} / ${fmtBytes(m.pagedPoolBytes)}`;
    document.getElementById('kpi-pool-sub').textContent =
      `已压缩 ${fmtBytes(m.compressedBytes)} · 已提交 ${fmtBytes(m.commitTotalBytes)} / ${fmtBytes(m.commitLimitBytes)}`;
    document.getElementById('kpi-pool-card').classList.toggle('kpi-anomaly', !!m.nonPagedAnomaly);
    document.getElementById('kpi-pool-flag').classList.toggle('hidden', !m.nonPagedAnomaly);
    document.getElementById('nav-pool-badge').classList.toggle('hidden', !m.nonPagedAnomaly);

    // KPI 4: Reclaimable safe processes
    document.getElementById('kpi-reclaim').textContent = fmtBytes(snap.reclaimableSafeBytes);
    document.getElementById('kpi-safe-count').textContent = `${snap.safeProcessCount} 个安全可关进程`;
    const cleanSafeBtn = document.getElementById('btn-clean-all-safe');
    cleanSafeBtn.disabled = snap.safeProcessCount === 0;

    // X-Ray Composition Bar
    renderXRay(m);

    // Diagnostic Tips
    renderTips(m.warnings || []);

    // Filter Counts & Process Table
    renderFilterCounts(snap);
    renderProcessTable(snap);
  }

  function renderXRay(m) {
    const b = m.breakdown;
    const total = Math.max(m.totalPhysBytes, 1);

    document.getElementById('xray-summary-meta').textContent =
      `已缓存 ${fmtBytes(m.cachedBytes)} · 硬件保留 ${fmtBytes(m.hardwareReserved)}`;

    const segments = [
      { key: 'proc', name: '进程私有工作集', tip: '进程私有工作集（任务管理器进程页可见部分）', bytes: b.processPrivateBytes, color: '#2563eb' },
      { key: 'np', name: '内核非分页池', tip: '内核非分页缓冲池（不可换出，驱动泄漏常见源头）', bytes: b.kernelNonPagedBytes, color: m.nonPagedAnomaly ? '#dc2626' : '#d97706' },
      { key: 'paged', name: '内核分页池', tip: '内核分页缓冲池（系统/文件系统元数据缓存）', bytes: b.kernelPagedBytes, color: '#0891b2' },
      { key: 'comp', name: '内存压缩存储', tip: 'Windows 内存压缩存储 (MemCompression)', bytes: b.compressedBytes, color: '#4f46e5' },
      { key: 'other', name: '共享DLL/核显/系统', tip: '共享 DLL 映射、核显共享显存及其他内核隐形占用', bytes: b.processSharedBytes + b.driverAndSystemOther, color: '#64748b' },
      { key: 'standby', name: '备用缓存 (可用)', tip: '备用缓存与修改页（属于可用内存，可一键释放）', bytes: b.standbyBytes + b.modifiedBytes, color: '#cbd5e1', striped: true },
      { key: 'free', name: '完全空闲', tip: '完全未使用的空闲物理页', bytes: b.freeBytes, color: '#e2e8f0' },
    ];

    const barEl = document.getElementById('xray-bar');
    const legendEl = document.getElementById('xray-legend');

    barEl.innerHTML = segments
      .filter((s) => s.bytes > 0)
      .map((s) => {
        const pct = (s.bytes / total) * 100;
        return `<div class="xray-seg ${s.striped ? 'xray-seg-striped' : ''}"
          style="width:${pct.toFixed(2)}%;background-color:${s.color};"
          title="${esc(s.tip)}: ${fmtBytes(s.bytes)} (${pct.toFixed(1)}%)"></div>`;
      })
      .join('');

    legendEl.innerHTML = segments
      .map((s) => {
        const pct = (s.bytes / total) * 100;
        return `<div class="legend-item" title="${esc(s.tip)}">
          <span class="legend-swatch" style="background:${s.color}"></span>
          <span class="legend-name">${esc(s.name)}</span>
          <span class="legend-val mono">${fmtBytes(s.bytes)} <small style="color:var(--text-muted);font-weight:400">(${pct.toFixed(1)}%)</small></span>
        </div>`;
      })
      .join('');
  }

  function renderTips(tips) {
    const el = document.getElementById('diagnostic-tips');
    if (!tips.length) {
      el.innerHTML = '';
      return;
    }
    const actionLabel = {
      pool: '排查驱动池 →',
      clean: '前往底层释放 →',
      'safe-kill': '一键清理安全项',
      startup: '管理开机自启 →',
    };
    el.innerHTML = tips
      .map((t) => {
        const btn = t.action
          ? `<button class="btn btn-secondary btn-xs" data-tip-action="${esc(t.action)}">${actionLabel[t.action] || '查看'}</button>`
          : '';
        return `<div class="tip-row sev-${esc(t.severity)}">
          <div>
            <div class="tip-title">${esc(t.title)}</div>
            <div class="tip-detail">${esc(t.detail)}</div>
          </div>
          ${btn}
        </div>`;
      })
      .join('');
  }

  function renderFilterCounts(snap) {
    const list = state.viewMode === 'grouped' ? snap.groups : snap.processes;
    const counts = { all: list.length, safe: 0, optional: 0, caution: 0, critical: 0 };
    for (const item of list) {
      const lv = item.assessment?.level;
      if (counts[lv] !== undefined) counts[lv]++;
    }
    for (const [k, v] of Object.entries(counts)) {
      const el = document.getElementById(`cnt-${k}`);
      if (el) el.textContent = v;
    }
  }

  function getFilteredItems(snap) {
    const q = state.search.trim().toLowerCase();
    const isGrouped = state.viewMode === 'grouped';
    const raw = isGrouped ? (snap.groups || []) : (snap.processes || []);

    const filtered = raw.filter((item) => {
      const lv = item.assessment?.level || 'optional';
      if (state.safetyFilter !== 'all' && lv !== state.safetyFilter) return false;
      if (!q) return true;
      if (isGrouped) {
        const hay = [
          item.groupName,
          item.assessment?.displayName,
          item.assessment?.category,
          item.assessment?.summary,
          ...(item.processes || []).map((p) => `${p.name} ${p.pid} ${p.companyName} ${(p.services || []).map((s) => s.name + ' ' + s.displayName).join(' ')}`),
        ]
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      } else {
        const hay = [
          item.name,
          String(item.pid),
          item.groupName,
          item.companyName,
          item.fileDescription,
          item.assessment?.displayName,
          item.assessment?.summary,
          ...(item.services || []).map((s) => `${s.name} ${s.displayName}`),
        ]
          .join(' ')
          .toLowerCase();
        return hay.includes(q);
      }
    });

    const metric = (x) => {
      if (isGrouped) {
        if (state.sortBy === 'commit') return x.totalCommit;
        if (state.sortBy === 'workingSet') return x.totalWorkingSet;
        if (state.sortBy === 'cpu') return x.totalCpuPercent;
        return x.totalPrivateWs;
      }
      if (state.sortBy === 'commit') return x.commitSize;
      if (state.sortBy === 'workingSet') return x.workingSet;
      if (state.sortBy === 'cpu') return x.cpuPercent;
      return x.privateWorkingSet;
    };

    filtered.sort((a, b) => metric(b) - metric(a));
    return filtered;
  }

  function renderProcessTable(snap) {
    const tbody = document.getElementById('process-tbody');
    const items = getFilteredItems(snap);
    const isGrouped = state.viewMode === 'grouped';

    if (!items.length) {
      state.lastTableHTML = '';
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">没有匹配筛选条件的进程</td></tr>';
      updateBulkBar();
      return;
    }

    const maxMem = Math.max(
      ...items.map((x) => (isGrouped ? x.totalPrivateWs : x.privateWorkingSet)),
      100 * 1024 * 1024
    );

    const rows = [];
    for (const item of items) {
      if (isGrouped) {
        const g = item;
        const a = g.assessment;
        const locked = a.killLocked || a.level === 'critical';
        const checked = state.selectedKeys.has(g.groupKey);
        const expanded = state.expandedGroups.has(g.groupKey);
        const pct = Math.min(100, (g.totalPrivateWs / maxMem) * 100);
        const tags = [];
        if (g.processCount > 1) tags.push(`<span class="pill-mini">${g.processCount} 个进程</span>`);
        if (g.allSuspended) tags.push(`<span class="pill-mini pill-info">已挂起</span>`);
        if (g.hasProtected) tags.push(`<span class="pill-mini pill-crit">PPL保护</span>`);
        if ((g.services || []).length > 0) tags.push(`<span class="pill-mini pill-warn">含服务</span>`);
        if (a.willRespawn) tags.push(`<span class="pill-mini">易复活</span>`);

        const sampleExe = (g.processes && g.processes[0]) ? g.processes[0].name : '';

        rows.push(`<tr data-group="${esc(g.groupKey)}">
          <td class="col-check">
            <input type="checkbox" class="row-check" data-key="${esc(g.groupKey)}" ${checked ? 'checked' : ''} ${locked ? 'disabled title="系统核心禁止勾选"' : ''}>
          </td>
          <td class="col-name">
            <div class="name-cell">
              ${g.processCount > 1
                ? `<button class="expand-btn ${expanded ? 'open' : ''}" data-expand="${esc(g.groupKey)}" title="展开子进程">▸</button>`
                : '<span class="expand-spacer"></span>'}
              <div>
                <div class="proc-primary" data-open-group="${esc(g.groupKey)}">${esc(g.groupName)}</div>
                <div class="proc-meta">
                  <span class="mono">${esc(sampleExe)}${g.processCount > 1 ? ` 等` : ` · PID ${g.pids[0]}`}</span>
                  ${tags.join('')}
                </div>
              </div>
            </div>
          </td>
          <td class="col-safety"><span class="${safetyClass(a.level)}">${esc(a.label)}</span></td>
          <td class="col-desc"><div class="proc-summary-text" title="${esc(a.summary + ' ' + a.killImpact)}">${esc(a.summary)}</div></td>
          <td class="col-mem num">
            <div class="mem-cell-val mono">${fmtBytes(g.totalPrivateWs)}</div>
            <div class="mem-mini-bar"><div class="mem-mini-fill" style="width:${pct.toFixed(1)}%"></div></div>
          </td>
          <td class="col-commit num mono">${fmtBytes(g.totalCommit)}</td>
          <td class="col-act">
            <div class="row-actions">
              <button class="btn btn-secondary btn-xs" data-open-group="${esc(g.groupKey)}">详情</button>
              ${locked
                ? `<button class="btn btn-secondary btn-xs" disabled title="系统核心已锁定">已保护</button>`
                : `<button class="btn btn-danger-soft btn-xs" data-kill-group="${esc(g.groupKey)}">彻底结束</button>`}
            </div>
          </td>
        </tr>`);

        if (expanded && g.processes && g.processes.length > 1) {
          for (const p of g.processes) {
            const pa = p.assessment;
            const pLocked = pa.killLocked || pa.level === 'critical';
            const pTags = [];
            if (p.isSuspended) pTags.push('<span class="pill-mini pill-info">已挂起</span>');
            if (p.isProtected) pTags.push('<span class="pill-mini pill-crit">PPL</span>');
            if ((p.services || []).length > 0) pTags.push(`<span class="pill-mini pill-warn">服务: ${esc(p.services[0].name)}</span>`);

            rows.push(`<tr class="child-row">
              <td></td>
              <td class="col-name">
                <div class="child-indent">
                  <div class="proc-primary" data-open-pid="${p.pid}">${esc(pa.displayName || p.name)}</div>
                  <div class="proc-meta"><span class="mono">${esc(p.name)} · PID ${p.pid} · ${esc(p.userName || '-')}</span> ${pTags.join('')}</div>
                </div>
              </td>
              <td class="col-safety"><span class="${safetyClass(pa.level)}">${esc(pa.label)}</span></td>
              <td class="col-desc"><div class="proc-summary-text">${esc(pa.summary)}</div></td>
              <td class="col-mem num mono">${fmtBytes(p.privateWorkingSet)}</td>
              <td class="col-commit num mono">${fmtBytes(p.commitSize)}</td>
              <td class="col-act">
                <div class="row-actions">
                  <button class="btn btn-secondary btn-xs" data-open-pid="${p.pid}">详情</button>
                  ${pLocked
                    ? `<button class="btn btn-secondary btn-xs" disabled>保护</button>`
                    : `<button class="btn btn-danger-soft btn-xs" data-kill-pid="${p.pid}">结束</button>`}
                </div>
              </td>
            </tr>`);
          }
        }
      } else {
        // Flat mode
        const p = item;
        const a = p.assessment;
        const locked = a.killLocked || a.level === 'critical';
        const key = String(p.pid);
        const checked = state.selectedKeys.has(key);
        const pct = Math.min(100, (p.privateWorkingSet / maxMem) * 100);
        const tags = [];
        if (p.isSuspended) tags.push('<span class="pill-mini pill-info">已挂起</span>');
        if (p.isProtected) tags.push('<span class="pill-mini pill-crit">PPL保护</span>');
        if ((p.services || []).length > 0) tags.push(`<span class="pill-mini pill-warn">${esc(p.services[0].name)}</span>`);

        rows.push(`<tr>
          <td class="col-check">
            <input type="checkbox" class="row-check" data-key="${esc(key)}" ${checked ? 'checked' : ''} ${locked ? 'disabled' : ''}>
          </td>
          <td class="col-name">
            <div class="proc-primary" data-open-pid="${p.pid}">${esc(a.displayName || p.name)}</div>
            <div class="proc-meta"><span class="mono">${esc(p.name)} · PID ${p.pid} · ${esc(p.userName || '-')}</span> ${tags.join('')}</div>
          </td>
          <td class="col-safety"><span class="${safetyClass(a.level)}">${esc(a.label)}</span></td>
          <td class="col-desc"><div class="proc-summary-text" title="${esc(a.summary)}">${esc(a.summary)}</div></td>
          <td class="col-mem num">
            <div class="mem-cell-val mono">${fmtBytes(p.privateWorkingSet)}</div>
            <div class="mem-mini-bar"><div class="mem-mini-fill" style="width:${pct.toFixed(1)}%"></div></div>
          </td>
          <td class="col-commit num mono">${fmtBytes(p.commitSize)}</td>
          <td class="col-act">
            <div class="row-actions">
              <button class="btn btn-secondary btn-xs" data-open-pid="${p.pid}">详情</button>
              ${locked
                ? `<button class="btn btn-secondary btn-xs" disabled>已保护</button>`
                : `<button class="btn btn-danger-soft btn-xs" data-kill-pid="${p.pid}">彻底结束</button>`}
            </div>
          </td>
        </tr>`);
      }
    }

    const nextHTML = rows.join('');
    if (nextHTML !== state.lastTableHTML) {
      tbody.innerHTML = nextHTML;
      state.lastTableHTML = nextHTML;
    }
    updateBulkBar();
  }

  function updateBulkBar() {
    const bar = document.getElementById('bulk-bar');
    const count = state.selectedKeys.size;
    if (count === 0) {
      bar.classList.add('hidden');
      return;
    }
    bar.classList.remove('hidden');
    document.getElementById('bulk-info').textContent = `已选择 ${count} 项`;
  }

  // === Render: Kernel Pool Report ===
  function renderPoolReport(r) {
    const box = document.getElementById('pool-summary-box');
    box.textContent = r.summary || '内核池扫描完成';
    box.classList.toggle('warn', r.totalNonPagedBytes >= 500 * 1024 * 1024);

    document.getElementById('pool-np-total').textContent = fmtBytes(r.totalNonPagedBytes);
    document.getElementById('pool-p-total').textContent = fmtBytes(r.totalPagedBytes);
    document.getElementById('pool-drv-count').textContent = `${(r.thirdPartyDrivers || []).length} 个`;

    const tagsTbody = document.getElementById('pool-tags-tbody');
    if (!r.topTags || !r.topTags.length) {
      tagsTbody.innerHTML = '<tr><td colspan="6" class="empty-cell">未采集到高占用内核池标签（请确保使用管理员权限）</td></tr>';
    } else {
      tagsTbody.innerHTML = r.topTags
        .map((t) => {
          const matched = (t.matchedFiles || []).length
            ? `<div style="font-size:11.5px;color:var(--accent);margin-top:2px;">命中磁盘驱动：${esc(t.matchedFiles.join(', '))}</div>`
            : '';
          return `<tr>
            <td><span class="pool-tag-code mono ${t.isSuspicious ? 'suspicious' : ''}">${esc(t.tag)}</span></td>
            <td class="num mono" style="font-weight:700;${t.isSuspicious ? 'color:var(--crit-text);' : ''}">${fmtBytes(t.nonPagedBytes)}</td>
            <td class="num mono">${fmtBytes(t.pagedBytes)}</td>
            <td><strong>${esc(t.driverGuess || '未知驱动')}</strong>${matched}</td>
            <td><span class="pill-mini ${t.isSuspicious ? 'pill-crit' : ''}">${esc(t.category)}</span></td>
            <td style="font-size:12.5px;color:var(--text-secondary);">
              <div>${esc(t.description)}</div>
              ${t.advice ? `<div style="margin-top:3px;color:var(--text-primary);"><strong>建议：</strong>${esc(t.advice)}</div>` : ''}
            </td>
          </tr>`;
        })
        .join('');
    }

    const drvTbody = document.getElementById('drivers-tbody');
    const drvs = r.thirdPartyDrivers || [];
    if (!drvs.length) {
      drvTbody.innerHTML = '<tr><td colspan="4" class="empty-cell">未检测到第三方内核驱动</td></tr>';
    } else {
      drvTbody.innerHTML = drvs
        .map((d) => `<tr>
          <td class="mono" style="font-weight:600;">${esc(d.name)}</td>
          <td>${esc(d.company || '未签名 / 未知')}</td>
          <td>${esc(d.description || '-')}</td>
          <td class="mono" style="font-size:11.5px;color:var(--text-muted);word-break:break-all;">${esc(d.path)}</td>
        </tr>`)
        .join('');
    }
  }

  // === Render: Startup Items ===
  function renderStartupItems(items) {
    const tbody = document.getElementById('startup-tbody');
    if (!items.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">未发现可管理的开机自启项</td></tr>';
      return;
    }
    tbody.innerHTML = items
      .map((it) => {
        const a = it.assessment || { level: 'optional', label: '按需关闭' };
        return `<tr>
          <td>
            <div style="font-weight:600;">${esc(it.name)}</div>
            <div class="proc-meta"><span class="mono">${esc(it.exeName)}</span> · ${esc(it.publisher || '第三方')}</div>
          </td>
          <td><span class="pill-mini">${esc(it.location)}</span></td>
          <td>
            <span class="${safetyClass(a.level)}">${esc(a.label)}</span>
            <div style="font-size:11.5px;color:var(--text-muted);margin-top:3px;">${esc(a.recommendAction || a.summary || '')}</div>
          </td>
          <td>${it.isRunning ? '<span class="pill-mini pill-warn">正在运行</span>' : '<span class="pill-mini">未运行</span>'}</td>
          <td class="num mono">${it.runningMem > 0 ? fmtBytes(it.runningMem) : '-'}</td>
          <td>
            <label class="switch" title="${it.enabled ? '点击禁用开机自启' : '点击恢复开机自启'}">
              <input type="checkbox" class="startup-toggle" data-id="${esc(it.id)}" ${it.enabled ? 'checked' : ''}>
              <span class="slider"></span>
            </label>
          </td>
        </tr>`;
      })
      .join('');
  }

  // === Detail Drawer ===
  function openDrawerForGroup(groupKey) {
    const g = (state.snapshot?.groups || []).find((x) => x.groupKey === groupKey);
    if (!g) return;
    state.drawerItem = { type: 'group', data: g };
    const a = g.assessment;
    const primaryProc = g.processes[0];

    document.getElementById('drawer-title').textContent = g.groupName;
    document.getElementById('drawer-sub').textContent =
      `软件分组 · 包含 ${g.processCount} 个进程 · 私有工作集 ${fmtBytes(g.totalPrivateWs)} · 已提交 ${fmtBytes(g.totalCommit)}`;

    renderDrawerContent(a, primaryProc, g);
  }

  function openDrawerForPID(pid) {
    const p = (state.snapshot?.processes || []).find((x) => x.pid === pid);
    if (!p) return;
    state.drawerItem = { type: 'process', data: p };
    document.getElementById('drawer-title').textContent = p.assessment.displayName || p.name;
    document.getElementById('drawer-sub').textContent =
      `${p.name} · PID ${p.pid} · 账户 ${p.userName || '未知'}`;

    renderDrawerContent(p.assessment, p, null);
  }

  function renderDrawerContent(a, proc, group) {
    const locked = a.killLocked || a.level === 'critical';
    const svcs = group ? (group.services || []) : (proc.services || []);
    const hasSvc = svcs.length > 0;
    const body = document.getElementById('drawer-body');

    body.innerHTML = `
      <div class="drawer-section">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
          <span class="${safetyClass(a.level)}">${esc(a.label)} · ${esc(a.category)}</span>
          <span class="pill-mini">${a.source === 'builtin' ? '内置权威规则库' : '动态启发式分析'}</span>
        </div>
        <div style="font-size:13px;margin-bottom:8px;"><strong>这是什么：</strong>${esc(a.summary)}</div>
        <div style="font-size:12.5px;color:var(--text-secondary);margin-bottom:6px;"><strong>关闭影响：</strong>${esc(a.killImpact)}</div>
        ${a.willRespawn ? `<div style="font-size:12.5px;color:var(--caution-text);margin-bottom:6px;"><strong>防复活提醒：</strong>${esc(a.respawnReason || '该进程可能被关联服务或守护进程自动重启')}</div>` : ''}
        ${a.protectedWarning ? `<div style="font-size:12.5px;color:var(--crit-text);margin-bottom:6px;"><strong>保护限制：</strong>${esc(a.protectedWarning)}</div>` : ''}
        <div style="font-size:12.5px;color:var(--accent);"><strong>操作建议：</strong>${esc(a.recommendAction)}</div>
      </div>

      <div class="drawer-section">
        <h4>内存与进程元数据</h4>
        <div class="kv-grid">
          <div class="kv-k">私有工作集</div><div class="kv-v mono">${fmtBytes(group ? group.totalPrivateWs : proc.privateWorkingSet)}</div>
          <div class="kv-k">总工作集</div><div class="kv-v mono">${fmtBytes(group ? group.totalWorkingSet : proc.workingSet)}</div>
          <div class="kv-k">已提交内存</div><div class="kv-v mono">${fmtBytes(group ? group.totalCommit : proc.commitSize)}</div>
          <div class="kv-k">发行商</div><div class="kv-v">${esc(proc.companyName || '未知')}</div>
          <div class="kv-k">文件描述</div><div class="kv-v">${esc(proc.fileDescription || '-')}</div>
          <div class="kv-k">父进程</div><div class="kv-v mono">${esc(proc.parentName || '-')} (PID ${proc.parentPid})</div>
          <div class="kv-k">程序路径</div><div class="kv-v mono" style="font-size:11.5px;">${esc(proc.exePath || '内核 / 无磁盘路径')}</div>
          ${hasSvc ? `<div class="kv-k">关联服务</div><div class="kv-v">${svcs.map((s) => `<div class="mono">${esc(s.name)} (${esc(s.displayName)}, ${esc(s.startType)})</div>`).join('')}</div>` : ''}
        </div>
      </div>

      <div class="drawer-section">
        <h4>AI 深度诊断（冷门/疑难进程专用）</h4>
        <p style="margin:0 0 8px;font-size:12px;color:var(--text-muted);">将进程安全元数据（名称、路径、签名、服务，不含个人文件）发送给您配置的 AI 模型进一步核实。</p>
        <button class="btn btn-secondary btn-sm" id="btn-drawer-ai" data-pid="${proc.pid}">
          调用 AI 深度分析 ${esc(proc.name)}
        </button>
        <div id="drawer-ai-output"></div>
      </div>

      <div class="drawer-section">
        <h4>彻底结束操作（防复活）</h4>
        ${locked
          ? `<div style="font-size:12.5px;color:var(--crit-text);">该目标包含 Windows 系统核心进程，已启用防蓝屏安全锁禁止直接结束。</div>`
          : `
            <div class="kill-opt-list">
              <label class="kill-opt-item"><input type="checkbox" id="d-kill-tree" checked><span>同时结束全部子进程树</span></label>
              <label class="kill-opt-item"><input type="checkbox" id="d-kill-watch" ${group || a.willRespawn ? 'checked' : ''}><span>同时挂起并结束同家族/同目录守护进程（防双进程互拉复活）</span></label>
              <label class="kill-opt-item"><input type="checkbox" id="d-kill-svc" ${hasSvc ? 'checked' : ''}><span>先停止关联的 Windows 后台服务</span></label>
              <label class="kill-opt-item"><input type="checkbox" id="d-kill-svc-manual"><span>同时将关联服务启动类型改为「手动」（防止重启后再次常驻）</span></label>
            </div>
            <button class="btn btn-danger" style="width:100%;" id="btn-drawer-kill">一键彻底结束${group ? `整组（${group.processCount} 个进程）` : ` ${esc(proc.name)}`}</button>
          `}
      </div>
    `;

    document.getElementById('drawer-backdrop').classList.remove('hidden');
    document.getElementById('detail-drawer').classList.remove('hidden');

    const aiBtn = document.getElementById('btn-drawer-ai');
    if (aiBtn) {
      aiBtn.addEventListener('click', () => runProcessAI(proc.pid));
    }
    const killBtn = document.getElementById('btn-drawer-kill');
    if (killBtn) {
      killBtn.addEventListener('click', async () => {
        const req = {
          pids: group ? group.pids : [proc.pid],
          groupKeys: group ? [group.groupKey] : [],
          includeTree: document.getElementById('d-kill-tree').checked,
          includeWatchdogs: document.getElementById('d-kill-watch').checked,
          stopServices: document.getElementById('d-kill-svc').checked,
          disableServiceAuto: document.getElementById('d-kill-svc-manual').checked,
        };
        await executeKill(req);
        closeDrawer();
      });
    }
  }

  function closeDrawer() {
    document.getElementById('drawer-backdrop').classList.add('hidden');
    document.getElementById('detail-drawer').classList.add('hidden');
  }

  // === Anti-Respawn Kill Modal ===
  function openKillModal(title, targetRows, reqDefaults) {
    state.pendingKill = reqDefaults;
    document.getElementById('kill-modal-title').textContent = title;

    const totalMem = targetRows.reduce((acc, x) => acc + (x.mem || 0), 0);
    const hasRespawn = targetRows.some((x) => x.willRespawn);
    const hasSvc = targetRows.some((x) => x.hasSvc);
    const hasCaution = targetRows.some((x) => x.level === 'caution');

    const body = document.getElementById('kill-modal-body');
    body.innerHTML = `
      ${hasCaution ? `<div class="tip-row sev-medium" style="margin-bottom:10px;"><div class="tip-detail"><strong>注意：</strong>包含「谨慎关闭」类进程（如企业安全/SASE 客户端或系统组件），关闭前请确认不影响当前工作与网络连接。</div></div>` : ''}
      <div style="font-size:13px;">即将彻底结束以下 <strong>${targetRows.length}</strong> 项（预计释放约 <strong class="mono">${fmtBytes(totalMem)}</strong> 私有工作集）：</div>
      <div class="kill-target-list">
        ${targetRows.map((r) => `
          <div class="kill-target-row">
            <div>
              <strong>${esc(r.name)}</strong>
              <span class="mono" style="color:var(--text-muted);font-size:11.5px;margin-left:6px;">${esc(r.sub)}</span>
            </div>
            <span class="mono">${fmtBytes(r.mem)}</span>
          </div>`).join('')}
      </div>
      <div class="kill-opt-list">
        <label class="kill-opt-item"><input type="checkbox" id="m-kill-tree" ${reqDefaults.includeTree ? 'checked' : ''}><span>同时结束全部子进程树</span></label>
        <label class="kill-opt-item"><input type="checkbox" id="m-kill-watch" ${reqDefaults.includeWatchdogs || hasRespawn ? 'checked' : ''}><span>挂起并同步结束同家族守护进程（防双进程互相复活）</span></label>
        <label class="kill-opt-item"><input type="checkbox" id="m-kill-svc" ${reqDefaults.stopServices || hasSvc ? 'checked' : ''}><span>先停止关联的 Windows 服务</span></label>
        <label class="kill-opt-item"><input type="checkbox" id="m-kill-svc-manual" ${reqDefaults.disableServiceAuto ? 'checked' : ''}><span>将关联服务改为「手动启动」（重启电脑不自动复活）</span></label>
      </div>
    `;
    document.getElementById('kill-modal-backdrop').classList.remove('hidden');
  }

  function closeKillModal() {
    document.getElementById('kill-modal-backdrop').classList.add('hidden');
    state.pendingKill = null;
  }

  async function executeKill(req) {
    try {
      const res = await api('/api/kill', { method: 'POST', body: JSON.stringify(req) });
      const reclaimed = res.reclaimedBytes > 0 ? `，实测释放 ${fmtBytes(res.reclaimedBytes)}` : '';
      const svcMsg = res.stoppedServices > 0 ? `、停止 ${res.stoppedServices} 个服务` : '';
      if (res.killedProcesses > 0 || res.stoppedServices > 0) {
        toast(`已彻底结束 ${res.killedProcesses} 个进程${svcMsg}${reclaimed}`, 'success');
      } else {
        toast(res.warning || '未能结束目标进程（可能受内核 PPL 保护）', 'warn');
      }
      if (res.failedCount > 0 && res.killedProcesses > 0) {
        toast(`另有 ${res.failedCount} 个受保护进程被跳过`, 'warn');
      }
      state.selectedKeys.clear();
      await loadSnapshot(true);
    } catch (err) {
      toast('结束进程失败：' + err.message, 'error');
    }
  }

  function promptCleanAllSafe() {
    if (!state.snapshot) return;
    const safeProcs = state.snapshot.processes.filter(
      (p) => p.assessment.level === 'safe' && !p.assessment.killLocked && p.pid !== state.snapshot.selfPid
    );
    if (!safeProcs.length) {
      toast('当前没有待清理的安全可关进程', 'info');
      return;
    }
    const rows = safeProcs.map((p) => ({
      name: p.assessment.displayName || p.name,
      sub: `${p.name} (PID ${p.pid})`,
      mem: p.privateWorkingSet,
      level: p.assessment.level,
      willRespawn: p.assessment.willRespawn,
      hasSvc: (p.services || []).length > 0,
    }));
    openKillModal('一键清理全部「安全可关」后台进程', rows, {
      pids: safeProcs.map((p) => p.pid),
      includeTree: true,
      includeWatchdogs: false,
      stopServices: true,
      disableServiceAuto: false,
    });
  }

  // === Deep Memory Clean ===
  async function runClean(req) {
    const btn = document.getElementById('btn-run-clean');
    const quickBtn = document.getElementById('btn-quick-clean');
    btn.disabled = true;
    quickBtn.disabled = true;
    try {
      const res = await api('/api/clean', { method: 'POST', body: JSON.stringify(req) });
      const box = document.getElementById('clean-result-box');
      box.classList.remove('hidden');
      box.innerHTML = `
        <div class="clean-metrics">
          <div class="clean-metric-card">
            <div style="font-size:12px;color:var(--text-muted);">物理使用中变化</div>
            <div class="mono" style="font-size:15px;font-weight:700;margin-top:2px;">
              ${fmtBytes(res.usedBeforeBytes)} → ${fmtBytes(res.usedAfterBytes)}
            </div>
            <div style="font-size:12px;color:var(--safe-text);font-weight:600;">
              ${res.reclaimedUsedBytes > 0 ? `释放 ${fmtBytes(res.reclaimedUsedBytes)}` : '工作集已达最紧状态'}
            </div>
          </div>
          <div class="clean-metric-card">
            <div style="font-size:12px;color:var(--text-muted);">备用缓存释放</div>
            <div class="mono" style="font-size:15px;font-weight:700;margin-top:2px;">
              ${fmtBytes(res.cachedBeforeBytes)} → ${fmtBytes(res.cachedAfterBytes)}
            </div>
            <div style="font-size:12px;color:var(--accent);font-weight:600;">
              ${res.reclaimedCacheBytes > 0 ? `腾出 ${fmtBytes(res.reclaimedCacheBytes)}` : '缓存已清'}
            </div>
          </div>
          <div class="clean-metric-card">
            <div style="font-size:12px;color:var(--text-muted);">当前总可用内存</div>
            <div class="mono" style="font-size:15px;font-weight:700;margin-top:2px;">${fmtBytes(res.availAfterBytes)}</div>
            <div style="font-size:12px;color:var(--text-muted);">清理前 ${fmtBytes(res.availBeforeBytes)}</div>
          </div>
        </div>
        <ul class="clean-step-list">
          ${(res.steps || []).map((s) => `
            <li class="clean-step-item">
              <span>${s.success ? '✓' : '✕'}</span>
              <span><strong>${esc(s.name)}：</strong>${esc(s.message)}</span>
            </li>`).join('')}
        </ul>
      `;
      const summaryDelta = res.reclaimedUsedBytes > 0
        ? `已释放 ${fmtBytes(res.reclaimedUsedBytes)} 使用中内存`
        : (res.reclaimedCacheBytes > 0 ? `已清理 ${fmtBytes(res.reclaimedCacheBytes)} 备用缓存` : '底层内存清理完成');
      toast(summaryDelta, 'success');
      await loadSnapshot(true);
    } catch (err) {
      toast('内存释放失败：' + err.message, 'error');
    } finally {
      btn.disabled = false;
      quickBtn.disabled = false;
    }
  }

  // === AI Analysis ===
  async function openAISettings() {
    const resBox = document.getElementById('ai-test-result');
    resBox.classList.add('hidden');
    resBox.innerHTML = '';
    try {
      const cfg = await api('/api/ai/config');
      document.getElementById('ai-provider').value = cfg.provider || 'openai';
      document.getElementById('ai-baseurl').value = cfg.baseUrl || '';
      document.getElementById('ai-model').value = cfg.model || '';
      document.getElementById('ai-key').value = '';
      document.getElementById('ai-key-status').textContent = cfg.hasKey ? '（已保存密钥）' : '（尚未设置）';
    } catch (err) {
      toast(err.message, 'error');
    }
    document.getElementById('ai-modal-backdrop').classList.remove('hidden');
  }

  async function saveAISettings(clearKey = false) {
    const payload = {
      provider: document.getElementById('ai-provider').value,
      baseUrl: document.getElementById('ai-baseurl').value.trim(),
      model: document.getElementById('ai-model').value.trim(),
      apiKey: clearKey ? '__CLEAR__' : document.getElementById('ai-key').value.trim(),
    };
    try {
      const res = await api('/api/ai/config', { method: 'POST', body: JSON.stringify(payload) });
      toast(clearKey ? '已清除保存的 API Key' : 'AI 模型配置已保存', 'success');
      document.getElementById('ai-status-dot').classList.toggle('ready', !!res.hasKey);
      document.getElementById('ai-modal-backdrop').classList.add('hidden');
      await loadSnapshot(true);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function testAISettings() {
    const btn = document.getElementById('btn-test-ai');
    const resBox = document.getElementById('ai-test-result');
    const payload = {
      provider: document.getElementById('ai-provider').value,
      baseUrl: document.getElementById('ai-baseurl').value.trim(),
      model: document.getElementById('ai-model').value.trim(),
      apiKey: document.getElementById('ai-key').value.trim(),
    };
    btn.disabled = true;
    resBox.classList.remove('hidden');
    resBox.innerHTML = '<div class="ai-result-card">正在测试 API 连通性与模型名称...</div>';
    try {
      const res = await api('/api/ai/test', { method: 'POST', body: JSON.stringify(payload) });
      resBox.innerHTML = `<div class="ai-result-card" style="border-color:var(--safe-border);background:var(--safe-bg);color:var(--safe-text);">✓ 连接成功！模型 <strong class="mono">${esc(res.model)}</strong> 响应正常（耗时 ${res.latencyMs} ms），可以放心点击「保存配置」。</div>`;
    } catch (err) {
      resBox.innerHTML = `<div class="ai-result-card" style="border-color:var(--crit-border);background:var(--crit-bg);color:var(--crit-text);">✕ 测试失败：${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  }

  async function runProcessAI(pid) {
    const out = document.getElementById('drawer-ai-output');
    const btn = document.getElementById('btn-drawer-ai');
    btn.disabled = true;
    out.innerHTML = '<div class="ai-result-card">正在请求 AI 模型深度分析该进程...</div>';
    try {
      const res = await api('/api/ai/analyze', {
        method: 'POST',
        body: JSON.stringify({ mode: 'process', pid }),
      });
      out.innerHTML = `
        <div class="ai-result-card">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
            <span class="${safetyClass(res.level)}">${esc(res.label || 'AI 评估')}</span>
            <span class="mono" style="font-size:11px;color:var(--text-muted);">${esc(res.modelUsed)}</span>
          </div>
          <div><strong>${esc(res.displayName)}：</strong>${esc(res.summary)}</div>
          ${res.killImpact ? `<div style="margin-top:5px;"><strong>关闭影响：</strong>${esc(res.killImpact)}</div>` : ''}
          ${res.respawnAdvice ? `<div style="margin-top:5px;"><strong>防复活建议：</strong>${esc(res.respawnAdvice)}</div>` : ''}
          ${(res.recommendations || []).length ? `<ul style="margin:6px 0 0 18px;padding:0;">${res.recommendations.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div class="ai-result-card" style="border-color:var(--crit-border);background:var(--crit-bg);color:var(--crit-text);">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  }

  async function runSystemAI() {
    const modal = document.getElementById('report-modal-backdrop');
    const body = document.getElementById('report-modal-body');
    modal.classList.remove('hidden');
    body.innerHTML = '<div style="padding:24px;text-align:center;color:var(--text-secondary);">正在汇总本机内存全景、Top 进程与驱动池数据，请求 AI 生成优化报告...</div>';
    try {
      const res = await api('/api/ai/analyze', {
        method: 'POST',
        body: JSON.stringify({ mode: 'system' }),
      });
      state.lastReportText = res.summary || res.rawMarkdown || '';
      body.innerHTML = `<div style="font-size:12px;color:var(--text-muted);margin-bottom:10px;">模型：${esc(res.modelUsed)}</div><pre class="report-pre">${esc(state.lastReportText)}</pre>`;
    } catch (err) {
      state.lastReportText = '';
      body.innerHTML = `
        <div class="tip-row sev-medium" style="margin-bottom:12px;">
          <div>
            <div class="tip-title">无法直接调用 AI 接口</div>
            <div class="tip-detail">${esc(err.message)}</div>
          </div>
          <button class="btn btn-primary btn-xs" id="btn-open-ai-from-report">前往设置 AI</button>
        </div>
        <p style="font-size:12.5px;color:var(--text-secondary);">提示：你也可以点击左侧「复制离线诊断报告」，无需配置 API Key 即可直接粘贴给任意 AI 助手分析。</p>
      `;
      const goBtn = document.getElementById('btn-open-ai-from-report');
      if (goBtn) {
        goBtn.addEventListener('click', () => {
          modal.classList.add('hidden');
          openAISettings();
        });
      }
    }
  }

  async function copyOfflinePrompt() {
    try {
      const res = await api('/api/export-prompt');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(res.prompt);
        toast('已复制整机内存诊断摘要到剪贴板，可直接粘贴给任意 AI 分析', 'success');
      } else {
        state.lastReportText = res.prompt;
        document.getElementById('report-modal-title').textContent = '离线诊断报告摘要（手动复制）';
        document.getElementById('report-modal-body').innerHTML = `<pre class="report-pre">${esc(res.prompt)}</pre>`;
        document.getElementById('report-modal-backdrop').classList.remove('hidden');
      }
    } catch (err) {
      toast('导出失败：' + err.message, 'error');
    }
  }

  // === Tab Navigation ===
  const tabTitles = {
    overview: '全景内存分析与进程评估',
    pool: '内核驱动池 (Non-Paged Pool) 排查',
    clean: '底层 NTAPI 一键内存释放',
    startup: '开机自启与第三方后台服务管理',
  };

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll('.nav-item').forEach((el) => {
      el.classList.toggle('active', el.dataset.tab === tab);
    });
    document.querySelectorAll('.tab-panel').forEach((el) => {
      el.classList.toggle('active', el.id === `tab-${tab}`);
    });
    document.getElementById('page-title').textContent = tabTitles[tab] || 'MemScope';

    if (tab === 'pool') loadPoolReport(false);
    if (tab === 'startup') loadStartupItems(false);
  }

  // === Polling & Heartbeat ===
  function setupRefreshTimer() {
    if (state.refreshTimer) clearInterval(state.refreshTimer);
    if (state.refreshMs > 0) {
      state.refreshTimer = setInterval(() => {
        if (!document.hidden && state.activeTab === 'overview') {
          loadSnapshot(true);
        }
      }, state.refreshMs);
    }
  }

  function startHeartbeat() {
    // Persistent SSE TCP stream keeps backend alive even when window is minimized
    // or backgrounded (browsers throttle setInterval, but never close active EventSource).
    let es = null;
    if (typeof EventSource !== 'undefined') {
      es = new EventSource('/api/events');
      window.addEventListener('pagehide', () => {
        if (es) es.close();
      });
    }
    const ping = () => {
      fetch('/api/heartbeat', {
        method: 'POST',
        headers: { 'X-MemScope-Token': TOKEN },
      }).catch(() => {});
    };
    setInterval(ping, 12000);
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) ping();
    });
  }

  // === Event Wiring ===
  function initEvents() {
    // Sidebar nav
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Topbar actions
    document.getElementById('btn-refresh').addEventListener('click', () => {
      if (state.activeTab === 'pool') loadPoolReport(true);
      else if (state.activeTab === 'startup') loadStartupItems(true);
      else loadSnapshot(false);
    });
    document.getElementById('refresh-interval').addEventListener('change', (e) => {
      state.refreshMs = parseInt(e.target.value, 10) || 0;
      setupRefreshTimer();
    });
    document.getElementById('btn-quick-clean').addEventListener('click', () => {
      runClean({
        emptyWorkingSets: true,
        flushModifiedList: true,
        purgeStandbyList: true,
        combineMemoryPages: true,
        clearFileCache: false,
      });
    });

    // Clean all safe button
    document.getElementById('btn-clean-all-safe').addEventListener('click', promptCleanAllSafe);

    // Diagnostic tip action delegation
    document.getElementById('diagnostic-tips').addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tip-action]');
      if (!btn) return;
      const act = btn.dataset.tipAction;
      if (act === 'pool') switchTab('pool');
      else if (act === 'clean') switchTab('clean');
      else if (act === 'startup') switchTab('startup');
      else if (act === 'safe-kill') promptCleanAllSafe();
    });

    // View mode toggle
    document.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.viewMode = btn.dataset.mode;
        state.selectedKeys.clear();
        document.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
        if (state.snapshot) {
          renderFilterCounts(state.snapshot);
          renderProcessTable(state.snapshot);
        }
      });
    });

    // Safety filter pills
    document.getElementById('safety-filters').addEventListener('click', (e) => {
      const pill = e.target.closest('.filter-pill');
      if (!pill) return;
      state.safetyFilter = pill.dataset.filter;
      document.querySelectorAll('.filter-pill').forEach((p) => p.classList.toggle('active', p === pill));
      if (state.snapshot) renderProcessTable(state.snapshot);
    });

    // Search & sort
    document.getElementById('proc-search').addEventListener('input', (e) => {
      state.search = e.target.value;
      if (state.snapshot) renderProcessTable(state.snapshot);
    });
    document.getElementById('proc-sort').addEventListener('change', (e) => {
      state.sortBy = e.target.value;
      if (state.snapshot) renderProcessTable(state.snapshot);
    });

    // Check-all checkbox
    document.getElementById('check-all').addEventListener('change', (e) => {
      const checked = e.target.checked;
      document.querySelectorAll('.row-check:not(:disabled)').forEach((cb) => {
        cb.checked = checked;
        if (checked) state.selectedKeys.add(cb.dataset.key);
        else state.selectedKeys.delete(cb.dataset.key);
      });
      updateBulkBar();
    });

    // Bulk bar buttons
    document.getElementById('btn-clear-selection').addEventListener('click', () => {
      state.selectedKeys.clear();
      document.getElementById('check-all').checked = false;
      if (state.snapshot) renderProcessTable(state.snapshot);
    });
    document.getElementById('btn-kill-selected').addEventListener('click', () => {
      if (!state.snapshot || !state.selectedKeys.size) return;
      const rows = [];
      const pids = [];
      const groupKeys = [];
      if (state.viewMode === 'grouped') {
        for (const g of state.snapshot.groups) {
          if (state.selectedKeys.has(g.groupKey)) {
            groupKeys.push(g.groupKey);
            pids.push(...g.pids);
            rows.push({
              name: g.groupName,
              sub: `${g.processCount} 个进程`,
              mem: g.totalPrivateWs,
              level: g.assessment.level,
              willRespawn: g.assessment.willRespawn,
              hasSvc: (g.services || []).length > 0,
            });
          }
        }
      } else {
        for (const p of state.snapshot.processes) {
          if (state.selectedKeys.has(String(p.pid))) {
            pids.push(p.pid);
            rows.push({
              name: p.assessment.displayName || p.name,
              sub: `${p.name} (PID ${p.pid})`,
              mem: p.privateWorkingSet,
              level: p.assessment.level,
              willRespawn: p.assessment.willRespawn,
              hasSvc: (p.services || []).length > 0,
            });
          }
        }
      }
      if (rows.length) {
        openKillModal('批量彻底结束所选进程', rows, {
          pids, groupKeys,
          includeTree: true, includeWatchdogs: true, stopServices: true, disableServiceAuto: false,
        });
      }
    });

    // Process table click delegation
    document.getElementById('process-tbody').addEventListener('click', (e) => {
      const expBtn = e.target.closest('[data-expand]');
      if (expBtn) {
        const k = expBtn.dataset.expand;
        if (state.expandedGroups.has(k)) state.expandedGroups.delete(k);
        else state.expandedGroups.add(k);
        renderProcessTable(state.snapshot);
        return;
      }

      const openGrp = e.target.closest('[data-open-group]');
      if (openGrp) {
        openDrawerForGroup(openGrp.dataset.openGroup);
        return;
      }

      const openPid = e.target.closest('[data-open-pid]');
      if (openPid) {
        openDrawerForPID(parseInt(openPid.dataset.openPid, 10));
        return;
      }

      const killGrp = e.target.closest('[data-kill-group]');
      if (killGrp) {
        const g = (state.snapshot?.groups || []).find((x) => x.groupKey === killGrp.dataset.killGroup);
        if (!g) return;
        openKillModal(`彻底结束：${g.groupName}`, [{
          name: g.groupName,
          sub: `共 ${g.processCount} 个进程`,
          mem: g.totalPrivateWs,
          level: g.assessment.level,
          willRespawn: g.assessment.willRespawn,
          hasSvc: (g.services || []).length > 0,
        }], {
          pids: g.pids, groupKeys: [g.groupKey],
          includeTree: true, includeWatchdogs: true, stopServices: true, disableServiceAuto: false,
        });
        return;
      }

      const killPid = e.target.closest('[data-kill-pid]');
      if (killPid) {
        const pid = parseInt(killPid.dataset.killPid, 10);
        const p = (state.snapshot?.processes || []).find((x) => x.pid === pid);
        if (!p) return;
        openKillModal(`彻底结束：${p.name}`, [{
          name: p.assessment.displayName || p.name,
          sub: `${p.name} (PID ${p.pid})`,
          mem: p.privateWorkingSet,
          level: p.assessment.level,
          willRespawn: p.assessment.willRespawn,
          hasSvc: (p.services || []).length > 0,
        }], {
          pids: [p.pid],
          includeTree: true, includeWatchdogs: p.assessment.willRespawn, stopServices: (p.services || []).length > 0, disableServiceAuto: false,
        });
      }
    });

    document.getElementById('process-tbody').addEventListener('change', (e) => {
      if (e.target.classList.contains('row-check')) {
        const k = e.target.dataset.key;
        if (e.target.checked) state.selectedKeys.add(k);
        else state.selectedKeys.delete(k);
        updateBulkBar();
      }
    });

    // Pool & Startup reload buttons
    document.getElementById('btn-reload-pool').addEventListener('click', () => loadPoolReport(true));
    document.getElementById('btn-reload-startup').addEventListener('click', () => loadStartupItems(true));

    // Startup toggle switch delegation
    document.getElementById('startup-tbody').addEventListener('change', async (e) => {
      if (!e.target.classList.contains('startup-toggle')) return;
      const id = e.target.dataset.id;
      const enabled = e.target.checked;
      e.target.disabled = true;
      try {
        await api('/api/startup/toggle', { method: 'POST', body: JSON.stringify({ id, enabled }) });
        toast(enabled ? '已恢复该开机自启项' : '已安全禁用该开机自启项（随时可恢复）', 'success');
      } catch (err) {
        e.target.checked = !enabled;
        toast('切换失败：' + err.message, 'error');
      } finally {
        e.target.disabled = false;
      }
    });

    // Deep Clean tab buttons
    document.getElementById('preset-light').addEventListener('click', () => {
      document.getElementById('opt-empty-ws').checked = true;
      document.getElementById('opt-flush-mod').checked = false;
      document.getElementById('opt-purge-standby').checked = false;
      document.getElementById('opt-combine').checked = true;
      document.getElementById('opt-file-cache').checked = false;
      runClean({ emptyWorkingSets: true, combineMemoryPages: true });
    });
    document.getElementById('preset-deep').addEventListener('click', () => {
      document.getElementById('opt-empty-ws').checked = true;
      document.getElementById('opt-flush-mod').checked = true;
      document.getElementById('opt-purge-standby').checked = true;
      document.getElementById('opt-combine').checked = true;
      document.getElementById('opt-file-cache').checked = true;
      runClean({
        emptyWorkingSets: true, flushModifiedList: true, purgeStandbyList: true,
        combineMemoryPages: true, clearFileCache: true,
      });
    });
    document.getElementById('btn-run-clean').addEventListener('click', () => {
      runClean({
        emptyWorkingSets: document.getElementById('opt-empty-ws').checked,
        flushModifiedList: document.getElementById('opt-flush-mod').checked,
        purgeStandbyList: document.getElementById('opt-purge-standby').checked,
        combineMemoryPages: document.getElementById('opt-combine').checked,
        clearFileCache: document.getElementById('opt-file-cache').checked,
      });
    });

    // Drawer close
    document.getElementById('btn-close-drawer').addEventListener('click', closeDrawer);
    document.getElementById('drawer-backdrop').addEventListener('click', closeDrawer);

    // Kill modal buttons
    document.getElementById('btn-close-kill-modal').addEventListener('click', closeKillModal);
    document.getElementById('btn-cancel-kill').addEventListener('click', closeKillModal);
    document.getElementById('btn-confirm-kill').addEventListener('click', async () => {
      if (!state.pendingKill) return;
      const req = {
        ...state.pendingKill,
        includeTree: document.getElementById('m-kill-tree').checked,
        includeWatchdogs: document.getElementById('m-kill-watch').checked,
        stopServices: document.getElementById('m-kill-svc').checked,
        disableServiceAuto: document.getElementById('m-kill-svc-manual').checked,
      };
      closeKillModal();
      await executeKill(req);
    });

    // AI Settings & Presets
    const aiPresets = {
      deepseek: { provider: 'openai', baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat' },
      openai: { provider: 'openai', baseUrl: 'https://api.openai.com/v1', model: 'gpt-4o-mini' },
      siliconflow: { provider: 'openai', baseUrl: 'https://api.siliconflow.cn/v1', model: 'Qwen/Qwen2.5-72B-Instruct' },
      gemini: { provider: 'gemini', baseUrl: 'https://generativelanguage.googleapis.com/v1beta', model: 'gemini-2.5-flash' },
      ollama: { provider: 'openai', baseUrl: 'http://127.0.0.1:11434/v1', model: 'qwen2.5:7b' },
    };
    document.querySelectorAll('[data-ai-preset]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const p = aiPresets[chip.dataset.aiPreset];
        if (!p) return;
        document.getElementById('ai-provider').value = p.provider;
        document.getElementById('ai-baseurl').value = p.baseUrl;
        document.getElementById('ai-model').value = p.model;
      });
    });

    document.getElementById('btn-ai-settings').addEventListener('click', openAISettings);
    document.getElementById('btn-close-ai-modal').addEventListener('click', () => document.getElementById('ai-modal-backdrop').classList.add('hidden'));
    document.getElementById('btn-cancel-ai').addEventListener('click', () => document.getElementById('ai-modal-backdrop').classList.add('hidden'));
    document.getElementById('btn-save-ai').addEventListener('click', () => saveAISettings(false));
    document.getElementById('btn-test-ai').addEventListener('click', testAISettings);
    document.getElementById('btn-clear-ai-key').addEventListener('click', () => saveAISettings(true));

    document.getElementById('btn-system-ai').addEventListener('click', runSystemAI);
    document.getElementById('btn-copy-prompt').addEventListener('click', copyOfflinePrompt);
    document.getElementById('btn-close-report-modal').addEventListener('click', () => document.getElementById('report-modal-backdrop').classList.add('hidden'));
    document.getElementById('btn-ok-report').addEventListener('click', () => document.getElementById('report-modal-backdrop').classList.add('hidden'));
    document.getElementById('btn-copy-report-text').addEventListener('click', async () => {
      if (!state.lastReportText) return;
      try {
        await navigator.clipboard.writeText(state.lastReportText);
        toast('已复制报告内容', 'success');
      } catch {
        toast('请手动选中文本框内容复制', 'info');
      }
    });

    // Theme toggle
    const savedTheme = localStorage.getItem('memscope-theme') || 'light';
    document.documentElement.setAttribute('data-theme', savedTheme);
    document.getElementById('btn-theme-toggle').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('memscope-theme', next);
    });

    // Exit tool cleanly
    document.getElementById('btn-exit-app').addEventListener('click', async () => {
      try {
        await api('/api/shutdown', { method: 'POST', body: '{}' });
        document.body.innerHTML = '<div style="display:flex;align-items:center;justify-content:center;height:100vh;font-family:sans-serif;color:#475569;">MemScope 后台服务已安全退出，可直接关闭此窗口。</div>';
        setTimeout(() => window.close(), 200);
      } catch (err) {
        toast(err.message, 'error');
      }
    });

    // Escape closes drawers/modals
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        closeDrawer();
        closeKillModal();
        document.getElementById('ai-modal-backdrop').classList.add('hidden');
        document.getElementById('report-modal-backdrop').classList.add('hidden');
      }
    });
  }

  // Boot
  initEvents();
  loadSnapshot(false);
  setupRefreshTimer();
  startHeartbeat();
})();
