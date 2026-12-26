/* SCC-plus Frontend (Zero-build native JS) */

const $ = (id) => document.getElementById(id);

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

function toast(msg, type = 'info') {
  const box = $('toast-box');
  const el = document.createElement('div');
  el.className = 'toast ' + (type === 'ok' ? 'ok' : type === 'err' ? 'err' : '');
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), type === 'err' ? 7000 : 3500);
}

async function api(url, opts = {}) {
  const timeoutMs = opts.timeoutMs || (url.includes('/esim/download') ? 315000 : 45000);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, {
      ...opts,
      signal: ctrl.signal,
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    });
    if (r.status === 401) {
      let reason = '';
      try { const j = await r.json(); reason = j?.reason || ''; } catch {}
      location.href = reason === 'idle' ? '/login?reason=idle' : '/login';
      return null;
    }
    const text = await r.text();
    try {
      const result = JSON.parse(text);
      if (r.status >= 500 && result && typeof result === 'object') result.transportError = true;
      return result;
    } catch {
      return { ok: false, transportError: true, error: `服务端返回非 JSON (HTTP ${r.status})` };
    }
  } catch (e) {
    if (e && e.name === 'AbortError') {
      return { ok: false, transportError: true, error: `请求超时 (${Math.round(timeoutMs / 1000)}s)，请核实操作结果` };
    }
    return { ok: false, transportError: true, error: `网络请求失败: ${e?.message || e}` };
  } finally {
    clearTimeout(timer);
  }
}

function copyText(text) {
  if (!text) return;
  navigator.clipboard?.writeText(text).then(
    () => toast('已复制到剪贴板', 'ok'),
    () => toast('复制失败，请手动选中复制', 'err')
  );
}

function closeModal(id) { $(id).classList.add('hidden'); }

// ==================== Global State ====================
const state = {
  role: 'admin',
  tab: 'dash',
  modules: [],
  sims: [],
  channels: [],
  selectedImei: '',
  devSub: 'overview',
  notifySub: 'bots',
  setSub: 'network',
  selectedSimMod: '',
  smsFilter: { type: 'all', value: '' }, // all | number | imsi
  currentSender: '',
  smsMessages: [],
  smsMaxId: 0,
  searchTimer: null,
};

// ==================== Theme Switcher (4 Built-in Themes) ====================
function setTheme(theme, silent = false) {
  const valid = ['bento', 'ios', 'midnight', 'classic'];
  const t = valid.includes(theme) ? theme : 'bento';
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('scc_theme', t); } catch {}
  document.querySelectorAll('#theme-switcher button').forEach((b) => {
    b.classList.toggle('active', b.dataset.theme === t);
  });
  if (!silent) {
    const names = { bento: '🍎 苹果便当盒', ios: '✨ iOS 液态磨砂', midnight: '🌙 暗夜极客玻璃', classic: '🌿 经典原版' };
    toast('已切换主题：' + names[t]);
  }
}

function replayAnim(el) {
  if (!el) return;
  el.style.animation = 'none';
  void el.offsetWidth;
  el.style.animation = '';
}

// ==================== Navigation ====================
function goTab(tab, sub) {
  if (state.tab === 'devices' && tab !== 'devices') clearEsimTarget();
  state.tab = tab;
  document.querySelectorAll('#main-nav button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('main > section').forEach((s) => {
    const show = s.id === 'tab-' + tab;
    s.classList.toggle('hidden', !show);
    if (show) replayAnim(s);
  });
  if (tab === 'dash') loadDashboard();
  if (tab === 'sms') loadSmsCenter();
  if (tab === 'devices') {
    loadDashboard().then(() => {
      if (state.tab !== 'devices') return;
      renderDeviceList();
      switchDevSub(sub || state.devSub);
    });
  }
  if (tab === 'sims') {
    loadDashboard().then(() => loadSimsPage());
  }
  if (tab === 'cellular') {
    loadDashboard().then(() => loadCellularPage());
  }
  if (tab === 'failover') {
    loadDashboard().then(() => loadFailoverPage());
  }
  if (tab === 'notify') {
    switchNotifySub(sub || state.notifySub);
  }
  if (tab === 'settings') {
    switchSettingsSub(sub || state.setSub);
  }
}

document.querySelectorAll('#main-nav button').forEach((b) => {
  b.addEventListener('click', () => goTab(b.dataset.tab));
});

document.querySelectorAll('#dev-subtabs button').forEach((b) => {
  b.addEventListener('click', () => switchDevSub(b.dataset.sub));
});

document.querySelectorAll('#notify-subtabs button').forEach((b) => {
  b.addEventListener('click', () => switchNotifySub(b.dataset.sub));
});

document.querySelectorAll('#settings-subtabs button').forEach((b) => {
  b.addEventListener('click', () => switchSettingsSub(b.dataset.sub));
});

function switchDevSub(sub) {
  if (state.devSub === 'esim' && sub !== 'esim') clearEsimTarget();
  state.devSub = sub;
  document.querySelectorAll('#dev-subtabs button').forEach((b) => b.classList.toggle('active', b.dataset.sub === sub));
  document.querySelectorAll('#dev-content .sub-pane').forEach((p) => {
    const show = p.id === 'dev-sub-' + sub;
    p.classList.toggle('hidden', !show);
    if (show) replayAnim(p);
  });
  if (sub === 'overview') renderDevOverview();
  if (sub === 'esim') { checkLpacStatus(); loadEsim(false); }
  if (sub === 'data') loadModuleData();
}

function switchNotifySub(sub) {
  state.notifySub = sub;
  document.querySelectorAll('#notify-subtabs button').forEach((b) => b.classList.toggle('active', b.dataset.sub === sub));
  document.querySelectorAll('#tab-notify .sub-pane').forEach((p) => {
    const show = p.id === 'notify-sub-' + sub;
    p.classList.toggle('hidden', !show);
    if (show) replayAnim(p);
  });
  if (sub === 'bots') loadBotChannels();
  if (sub === 'queue') loadForwardQueue();
  if (sub === 'alerts') loadAlerts();
}

function isViewer() { return state.role !== 'admin'; }

function switchSettingsSub(sub) {
  if (isViewer()) sub = 'account';
  if (!sub || sub === 'sims') sub = 'network';
  state.setSub = sub;
  document.querySelectorAll('#settings-subtabs button').forEach((b) => b.classList.toggle('active', b.dataset.sub === sub));
  document.querySelectorAll('#tab-settings .sub-pane').forEach((p) => {
    const show = p.id === 'set-sub-' + sub;
    p.classList.toggle('hidden', !show);
    if (show) replayAnim(p);
  });
  if (sub === 'network') loadNetworkSettings();
  if (sub === 'logs') loadLogs();
  if (sub === 'account') loadAccount();
}

// ==================== Signal Helper (accurate RSSI -> dBm) ====================
function renderSignal(sig) {
  const rssi = sig?.rssi;
  const dbm = sig?.dbm;
  if (rssi == null) return '<span class="muted">读取中…</span>';
  if (rssi === 99 || rssi === 0) return '<span class="badge bad">无信号</span>';
  const bars = rssi >= 25 ? 5 : rssi >= 20 ? 4 : rssi >= 15 ? 3 : rssi >= 10 ? 2 : 1;
  let html = '<span class="sig-bars">';
  for (let i = 0; i < 5; i++) {
    html += `<span class="${i < bars ? 'on' : ''}" style="height:${5 + i * 2.5}px"></span>`;
  }
  html += `</span> <span class="muted">${dbm != null ? dbm + 'dBm' : 'RSSI ' + rssi}</span>`;
  return html;
}

const REG_MAP = { 0: '未注册', 1: '已注册', 2: '搜网中', 3: '被拒绝', 5: '漫游' };

function fmtUptime(sec) {
  if (sec == null || isNaN(sec)) return '';
  const s = Math.max(0, Math.floor(sec));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}天${h}时`;
  if (h > 0) return `${h}时${m}分`;
  return `${Math.max(1, m)}分`;
}

function renderHostBar(h) {
  state.hostInfo = h;
  const el = $('dash-host-items');
  if (!el || !h) return;
  const rebootBtn = $('btn-host-reboot');
  if (rebootBtn) rebootBtn.classList.toggle('hidden', !!h.is_docker);

  const mem = h.mem || {};
  const memPct = Math.min(100, Math.max(0, Number(mem.pct || 0)));
  const memTxt = mem.total_mb ? `${mem.used_mb} / ${mem.total_mb} MB (${memPct}%)` : '-';
  const cpuPct = h.cpu_pct != null ? Math.min(100, Math.max(0, Number(h.cpu_pct))) : null;
  const cpuTxt = cpuPct != null ? `${cpuPct}%` : '-';
  const lanTxt = h.lan_ip ? `${h.lan_ip}${h.lan_iface ? ' · ' + h.lan_iface : ''}` : '未连接';

  const se = h.sys_egress || {};
  const sysIs4g = se.mode === 'failover_4g';
  const pubSys = state.publicIp?.system?.ok ? ` · 公网 ${state.publicIp.system.ip}` : '';
  const sysTxt = sysIs4g
    ? `4G备援 · ${se.alias || se.iface} (${se.ip || '-'})${pubSys}`
    : `${se.iface || '主网'}${se.ip ? ' (' + se.ip + ')' : ''}${pubSys}`;

  const be = h.bot_egress || {};
  const botIs4g = be.mode === 'cellular_4g';
  const pubBot = state.publicIp?.bot?.ok ? ` · 公网 ${state.publicIp.bot.ip}` : '';
  const botTxt = botIs4g
    ? `${be.alias || be.iface} (${be.ip || '-'})${pubBot}`
    : `跟随系统出口${pubSys}`;

  const osShort = (h.os || '-').replace(/\s+LTS\b/i, '').slice(0, 22);
  el.innerHTML = `
    <span class="hs-item" title="${esc(h.os || '-')}">🖥️ <b>${esc(h.arch || '-')}</b> · ${esc(osShort)}</span>
    <span class="hs-item">⚡ CPU <b>${esc(cpuTxt)}</b></span>
    <span class="hs-item">🧠 内存 <b>${esc(mem.total_mb ? mem.used_mb + '/' + mem.total_mb + 'M' : '-')}</b></span>
    <span class="hs-item">🏠 本机 <b>${esc(lanTxt)}</b></span>
    <span class="hs-item ${sysIs4g ? 'egress' : ''}" title="${esc(sysTxt)}">🌍 系统出口 <b>${esc(sysTxt)}</b></span>
    <span class="hs-item ${botIs4g ? 'egress' : ''}" title="${esc(botTxt)}">🤖 机器人出口 <b>${esc(botTxt)}</b></span>
  `;
}

async function queryPublicIp() {
  const btn = $('btn-public-ip');
  if (btn) { btn.disabled = true; btn.textContent = '查询中…'; }
  try {
    const d = await api('/api/system/public-ip', { method: 'POST' });
    if (d && d.ok) {
      state.publicIp = d;
      if (state.hostInfo) renderHostBar(state.hostInfo);
      const sIp = d.system?.ok ? d.system.ip : '不可达';
      const bIp = d.bot?.ok ? d.bot.ip : '不可达';
      toast(`公网 IP：系统 ${sIp} / 机器人 ${bIp}`, 'ok');
    } else {
      toast('公网 IP 查询失败', 'err');
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🔍 查公网IP'; }
  }
}

// ==================== 3.6 Cellular Failover (蜂窝网络-备援) ====================
function renderFailoverData(d) {
  if (!d) return;
  const banner = $('fo-unsupported-banner');
  const tog = $('fo-enabled');
  const card = $('fo-status-card');
  const checkBtn = $('btn-fo-check');

  const subEl = $('fo-status-sub');
  if (!d.supported) {
    if (banner) {
      banner.textContent = '⚠️ ' + (d.unsupported_reason || '当前环境不支持整机网络备援');
      banner.classList.remove('hidden');
    }
    if (tog) { tog.checked = false; tog.disabled = true; }
    if (checkBtn) checkBtn.disabled = true;
  } else {
    if (banner) banner.classList.add('hidden');
    const isEnabled = !!d.config?.enabled;
    const canEnable = !!d.qmi_ready || isEnabled;
    if (tog) { tog.checked = isEnabled; tog.disabled = !canEnable; }
    if (subEl) {
      subEl.textContent = !d.qmi_ready && !isEnabled
        ? '⚠️ ' + (d.qmi_hint || '请先在「蜂窝网络」开启数据开关，连接后再启用备援')
        : '平时绝不修改系统主路由与 DNS，仅在主网连续探测失败后注入低优先级 4G 出口';
    }
    if (checkBtn) checkBtn.disabled = false;
  }

  card?.classList.toggle('egress-active', !!d.active);
  const cfg = d.config || {};

  const statusBadge = !d.supported
    ? '<span class="badge warn">已屏蔽</span>'
    : d.active
      ? `<span class="badge ok">🛡️ 4G 备援中 (${esc(d.active_iface)} · ${esc(d.active_ipv4)})</span>`
      : cfg.enabled
        ? '<span class="badge info">🟢 守护中 · 主网正常</span>'
        : '<span class="badge ghost">未启用</span>';

  const kvEl = $('fo-status-kv');
  if (kvEl) {
    kvEl.innerHTML = `
      <div class="fo-kv-box"><div class="k">当前状态</div><div class="v">${statusBadge}</div></div>
      <div class="fo-kv-box"><div class="k">监测主网卡</div><div class="v">${esc(d.primary_iface || '自动识别中')}${d.primary_gw ? ' · GW ' + esc(d.primary_gw) : ''}</div></div>
      <div class="fo-kv-box"><div class="k">最近探测 (${esc(d.last_check_at || '尚未探测')})</div><div class="v" style="font-size:12px;font-weight:500">${esc(d.last_probe_detail || '-')}</div></div>
      <div class="fo-kv-box"><div class="k">连续计数 (失败 / 恢复)</div><div class="v">${d.consec_fails ?? 0} / ${cfg.fail_threshold ?? 3} · ${d.consec_recovers ?? 0} / ${cfg.recover_threshold ?? 3}</div></div>
    `;
  }

  // Populate module select
  const sel = $('fo-module');
  if (sel) {
    const opts = ['<option value="">自动选择（优先已开启 QMI 的模块）</option>'].concat(
      state.modules.map((m) => `<option value="${esc(m.imei)}">${esc(m.alias)} (${esc(m.wwan_iface || 'wwan0')}${m.data?.connected ? ' · 已连接' : ' · 未连'})</option>`)
    );
    sel.innerHTML = opts.join('');
    sel.value = cfg.module || '';
  }

  if ($('fo-interval')) $('fo-interval').value = cfg.check_interval ?? 15;
  if ($('fo-fail-th')) $('fo-fail-th').value = cfg.fail_threshold ?? 3;
  if ($('fo-rec-th')) $('fo-rec-th').value = cfg.recover_threshold ?? 3;
  if ($('fo-metric')) $('fo-metric').value = cfg.metric ?? 800;
  if ($('fo-targets')) $('fo-targets').value = (cfg.probe_targets || []).join(', ');
  if ($('fo-notify')) $('fo-notify').checked = cfg.notify !== false;

  // Populate backup module traffic strip
  state.failoverTrafficImei = d.traffic_imei || '';
  state.failoverTrafficAlias = d.traffic_alias || '';
  const tr = d.traffic;
  const trBtn = $('btn-fo-traffic');
  if (trBtn) trBtn.disabled = !state.failoverTrafficImei;
  if ($('fo-tm-last-lbl')) {
    const prefix = d.traffic_alias ? `${d.traffic_alias} · ` : '';
    $('fo-tm-last-lbl').textContent = prefix + (tr?.last_active ? '本次拨号已用' : '上次拨号消耗');
  }
  if ($('fo-tm-last-val')) {
    $('fo-tm-last-val').textContent = tr ? `${fmtBytes(tr.last_total)} (↑${fmtBytes(tr.last_tx)} / ↓${fmtBytes(tr.last_rx)})` : '-';
  }
  if ($('fo-tm-month-val')) {
    $('fo-tm-month-val').textContent = tr ? `${fmtBytes(tr.month_total)} (${tr.month || ''})` : '-';
  }

  // Dark terminal-style event log (consistent with system & dial logs)
  const preEl = $('fo-events-pre');
  const evs = d.events || [];
  if (preEl) {
    const tagMap = { failover: 'FAILOVER', recover: 'RECOVER ', error: 'ERROR   ', info: 'INFO    ' };
    preEl.textContent = evs.length
      ? evs.map((e) => `[${e.time}] [${tagMap[e.kind] || 'EVENT   '}] ${e.msg}`).join('\n')
      : '(暂无备援切换记录)';
  }
}

function openFailoverTrafficModal() {
  if (!state.failoverTrafficImei) return toast('未检测到可用 4G 模块', 'warn');
  openTrafficModal(state.failoverTrafficImei, state.failoverTrafficAlias);
}

async function clearFailoverEvents() {
  await api('/api/failover/events/clear', { method: 'POST' });
  if ($('fo-events-pre')) $('fo-events-pre').textContent = '(已清空)';
}

async function loadFailoverPage() {
  const d = await api('/api/failover');
  if (d && d.ok) renderFailoverData(d);
}

async function toggleFailoverEnabled(enable) {
  const d = await api('/api/failover/config', {
    method: 'POST',
    body: JSON.stringify({ enabled: !!enable }),
  });
  if (d && d.ok) {
    toast(enable ? '已开启蜂窝网络备援守护' : '已关闭蜂窝网络备援', 'ok');
    renderFailoverData(d);
    loadDashboard();
  } else {
    toast(d?.error || '操作失败', 'err');
    if ($('fo-enabled')) $('fo-enabled').checked = !enable;
  }
}

async function saveFailoverConfig() {
  const payload = {
    enabled: !!$('fo-enabled')?.checked,
    module: $('fo-module')?.value || '',
    check_interval: Number($('fo-interval')?.value || 15),
    fail_threshold: Number($('fo-fail-th')?.value || 3),
    recover_threshold: Number($('fo-rec-th')?.value || 3),
    metric: Number($('fo-metric')?.value || 800),
    probe_targets: $('fo-targets')?.value || '223.5.5.5:53, 1.1.1.1:443',
    notify: !!$('fo-notify')?.checked,
  };
  const d = await api('/api/failover/config', { method: 'POST', body: JSON.stringify(payload) });
  if (d && d.ok) {
    toast(d.msg || '备援参数已保存', 'ok');
    renderFailoverData(d);
  } else {
    toast(d?.error || '保存失败', 'err');
  }
}

async function resetFailoverDefaults() {
  if (!confirm('确认将蜂窝网络-备援的所有参数恢复为默认值？')) return;
  const d = await api('/api/failover/reset', { method: 'POST' });
  if (d && d.ok) {
    toast(d.msg || '已恢复默认参数', 'ok');
    renderFailoverData(d);
  }
}

async function checkFailoverNow() {
  const btn = $('btn-fo-check');
  if (btn) { btn.disabled = true; btn.textContent = '探测中…'; }
  try {
    const d = await api('/api/failover/check', { method: 'POST' });
    if (d && d.ok) {
      renderFailoverData(d);
      toast(d.primary_ok ? '主网探测正常' : '主网探测失败', d.primary_ok ? 'ok' : 'warn');
      loadDashboard();
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🔍 立即探测一次'; }
  }
}

async function triggerSystemRestart(mode) {
  const isHost = mode === 'host';
  const msg = isHost
    ? '确认立即【重启宿主机设备】？\n\n重启前会通过已启用的机器人发送通知，预计 30~60 秒后恢复上线。'
    : '确认立即【重启 SCC-plus 服务】？\n\n重启前会通过已启用的机器人发送通知，约 5 秒后页面自动恢复。';
  if (!confirm(msg)) return;
  const d = await api('/api/system/restart', { method: 'POST', body: JSON.stringify({ mode }) });
  if (!d || !d.ok) {
    toast(d?.error || '重启指令失败', 'err');
    return;
  }
  toast(d.msg || '正在重启…', 'ok');
  // Poll /healthz and reload once back online
  const delay = isHost ? 12000 : 3500;
  setTimeout(() => {
    let tries = 0;
    const timer = setInterval(async () => {
      tries++;
      try {
        const r = await fetch('/healthz', { cache: 'no-store' });
        if (r.ok) {
          clearInterval(timer);
          toast('服务已恢复，正在刷新页面…', 'ok');
          setTimeout(() => location.reload(), 600);
        }
      } catch (e) {}
      if (tries > 45) clearInterval(timer);
    }, 2000);
  }, delay);
}

// ==================== 1. Dashboard ====================
async function loadDashboard(isPoll = false) {
  const d = await api('/api/dashboard', isPoll ? { headers: { 'X-SCC-Poll': '1' } } : {});
  if (!d || !d.ok) return;
  state.modules = d.modules || [];
  if (state.selectedImei && !currentMod()) setSelectedModule('');
  const st = d.stats || {};
  $('st-mods').textContent = `${st.modules_online ?? 0} / ${st.modules_total ?? 0}`;
  if ($('st-sms-ratio')) $('st-sms-ratio').textContent = `${st.sms_unread ?? 0} / ${st.sms_total ?? 0}`;
  $('st-data').textContent = st.data_connected ?? 0;
  if ($('st-bots')) $('st-bots').textContent = `${st.bots_enabled ?? 0} / ${st.bots_total ?? 0}`;

  const up = d.uptime || {};
  const upEl = $('sidebar-uptime');
  if (upEl && up.service_sec != null) {
    const parts = [`⚡ 服务 ${fmtUptime(up.service_sec)}`];
    if (up.host_sec != null) parts.push(`🖥️ 主机 ${fmtUptime(up.host_sec)}`);
    upEl.textContent = parts.join(' · ');
  }

  if (d.host) renderHostBar(d.host);

  const navBadge = $('nav-unread');
  if (st.sms_unread > 0) {
    navBadge.textContent = st.sms_unread;
    navBadge.classList.remove('hidden');
  } else {
    navBadge.classList.add('hidden');
  }

  const box = $('dash-modules');
  if (!state.modules.length) {
    box.innerHTML = '<div class="card empty-tip">暂未发现 4G 模块。插入模块后会自动发现，或点击右上角「扫描模块」。</div>';
    return;
  }

  box.innerHTML = state.modules.map((m) => {
    const statusBadge = !m.enabled
      ? '<span class="badge warn">已停用</span>'
      : m.conn_state === 'connecting'
        ? '<span class="badge info">检测中…</span>'
        : m.online
          ? '<span class="badge ok">在线</span>'
          : '<span class="badge bad">离线</span>';
    const regTxt = REG_MAP[m.reg?.stat] ?? '-';
    const simTxt = m.imsi
      ? (m.sim_number ? `${esc(m.sim_number)}${m.sim_alias ? ' (' + esc(m.sim_alias) + ')' : ''}` : `<span class="badge warn">未设号码</span> ${esc(m.imsi.slice(-6))}`)
      : '<span class="muted">无卡 / 未就绪</span>';
    const unread = m.unread ? `<span class="badge bad">${m.unread} 未读</span>` : '';
    const conn = !!m.data?.connected;
    const ipTxt = m.data?.ipv4 || (m.data?.ipv6?.[0] || '');

    const operFull = `${m.carrier || m.operator?.oper || '-'} · ${regTxt}`;
    const portFull = `${m.port || '-'}${m.usb_path ? ' (USB ' + m.usb_path + ')' : ''}`;
    const esimLabel = m.esim?.active_profile ? `eSIM·${m.esim.active_profile}` : 'eSIM';
    const esimBadge = m.esim?.has_esim
      ? `<span class="badge info esim-pill" title="${esc(esimLabel)} (${m.esim.profile_count}张)">${esc(esimLabel)}</span>`
      : '';
    const compatBadge = m.compat_warn
      ? `<span class="badge ${m.compat_warn.level === 'bad' ? 'bad' : 'warn'}" title="${esc(m.compat_warn.hint || '')}">⚠️ ${esc(m.compat_warn.badge)}</span>`
      : '';
    const egressBadge = m.is_egress
      ? '<span class="badge ok" title="当前模块正在担任机器人推送出口">📡 出口</span>'
      : '';

    const cardStateCls = m.is_egress ? 'egress-active' : (!m.enabled ? 'is-disabled' : (!m.online && m.conn_state !== 'connecting' ? 'is-offline' : ''));
    return `
      <div class="card mod-card ${cardStateCls}">
        <div class="card-head">
          <div class="mod-card-title">
            <b title="${esc(m.alias)}">${esc(m.alias)}</b> ${statusBadge} ${egressBadge} ${compatBadge} ${esimBadge} ${unread}
          </div>
          <div class="mod-card-sig">${!m.port && !m.online ? '<span class="muted">未插入</span>' : renderSignal(m.signal)}</div>
        </div>
        <dl class="kv mb-12">
          <dt>号码/SIM</dt><dd title="${esc(m.sim_number || m.imsi || '')}">${simTxt}</dd>
          <dt>运营商</dt><dd title="${esc(operFull)}">${esc(operFull)}</dd>
          <dt>IMEI</dt><dd class="muted" title="${esc(m.imei)}">${esc(m.imei)}</dd>
          <dt>短信串口</dt><dd class="muted" title="${esc(portFull)}">${esc(portFull)}</dd>
          <dt>蜂窝数据</dt><dd title="${esc(ipTxt)}">${conn ? `<span class="badge ok">已连接</span> <span class="muted">${esc(ipTxt)}</span>` : '<span class="muted">未连接</span>'}</dd>
        </dl>
        <div class="mod-actions ${isViewer() ? 'cols-3' : ''}">
          <button class="btn ghost sm" onclick="jumpToModuleSms('${esc(m.imsi)}','${esc(m.sim_number)}')">💬 短信</button>
          <button class="btn ghost sm" onclick="jumpToModule('${esc(m.imei)}','esim')">🔄 eSIM</button>
          <button class="btn ghost sm admin-only" onclick="jumpToModule('${esc(m.imei)}','data')">🌐 拨号</button>
          <button class="btn ghost sm" onclick="jumpToModule('${esc(m.imei)}','overview')">⚙️ ${isViewer() ? '详情' : '管理'}</button>
        </div>
      </div>`;
  }).join('');

  if (state.tab === 'devices') renderDeviceList();
}

function jumpToModule(imei, sub) {
  setSelectedModule(imei);
  if (sub === 'data') {
    goTab('cellular');
    return;
  }
  goTab('devices', sub);
}

function jumpToModuleSms(imsi, number) {
  if (number) state.smsFilter = { type: 'number', value: number };
  else if (imsi) state.smsFilter = { type: 'imsi', value: imsi };
  else state.smsFilter = { type: 'all', value: '' };
  goTab('sms');
}

async function scanModules() {
  toast('正在静态扫描 USB 拓扑（自动避开 Asterisk 语音口）…');
  const d = await api('/api/modules/scan', { method: 'POST', body: JSON.stringify({ register_new: true }) });
  if (d && d.ok) {
    toast(`扫描完成，发现 ${(d.modems || []).length} 个 USB 模组`, 'ok');
    await loadDashboard();
  } else {
    toast('扫描失败: ' + (d?.error || '未知错误'), 'err');
  }
}

// ==================== 2. SMS Center (3-Column) ====================
async function loadSmsCenter() {
  const simRes = await api('/api/sim_numbers');
  if (simRes && simRes.ok) {
    state.sims = simRes.sim_numbers || [];
    const unassigned = simRes.unassigned || 0;
    const banner = $('sms-unassigned-banner');
    if (unassigned > 0) {
      banner.innerHTML = `⚠️ 检测到 ${unassigned} 条历史老短信尚未归属号码，<a href="javascript:void(0)" onclick="goTab('sims')">前往「号码管理」一键归属</a>`;
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }
    renderSmsSimList();
    renderSendSimSelector();
  }
  await loadSmsContacts();
  if (state.currentSender) await loadConversation(state.currentSender, false);
}

function renderSmsSimList() {
  const totalUnread = state.sims.reduce((a, s) => a + (s.unread || 0), 0);
  const items = [
    `<div class="list-item ${state.smsFilter.type === 'all' ? 'active' : ''}" onclick="selectSmsFilter('all','')">
      <div><div class="title">📋 全部号码</div><div class="sub">合并查看所有卡</div></div>
      ${totalUnread ? `<span class="badge bad">${totalUnread}</span>` : ''}
    </div>`,
  ];

  // Group by phone number
  const byNum = new Map();
  for (const s of state.sims) {
    const num = (s.number || '').trim();
    if (num) {
      if (!byNum.has(num)) byNum.set(num, { num, alias: s.alias || '', unread: 0, online: false, loc: '' });
      const g = byNum.get(num);
      g.unread += s.unread || 0;
      if (s.current?.online) { g.online = true; g.loc = s.current.alias; }
    }
  }
  for (const g of byNum.values()) {
    const active = state.smsFilter.type === 'number' && state.smsFilter.value === g.num;
    items.push(
      `<div class="list-item ${active ? 'active' : ''}" onclick="selectSmsFilter('number','${esc(g.num)}')">
        <div><div class="title">${esc(g.num)}</div><div class="sub">${g.online ? '📶 ' + esc(g.loc) : '○ 未插卡'} ${g.alias ? '· ' + esc(g.alias) : ''}</div></div>
        ${g.unread ? `<span class="badge bad">${g.unread}</span>` : ''}
      </div>`
    );
  }
  for (const s of state.sims) {
    if ((s.number || '').trim()) continue;
    const active = state.smsFilter.type === 'imsi' && state.smsFilter.value === s.imsi;
    const tag = s.is_esim ? 'eSIM' : 'SIM';
    const displayName = s.alias || s.profile_name || `${tag}-${s.imsi.slice(-6)}`;
    const subParts = [
      s.current?.online ? '📶 ' + s.current.alias : '○ 离线',
      s.is_esim ? 'eSIM' : 'SIM',
      s.carrier || '',
    ].filter(Boolean);
    items.push(
      `<div class="list-item ${active ? 'active' : ''}" onclick="selectSmsFilter('imsi','${esc(s.imsi)}')">
        <div><div class="title">${esc(displayName)}</div><div class="sub">${esc(subParts.join(' · '))}</div></div>
        ${s.unread ? `<span class="badge bad">${s.unread}</span>` : ''}
      </div>`
    );
  }
  $('sms-sim-list').innerHTML = items.join('');
}

function renderSendSimSelector() {
  const el = $('sms-send-sim');
  const previous = el.value;
  const onlineSims = state.sims.filter((s) => s.current?.online && s.current.imei && s.imsi);
  if (!onlineSims.length) {
    el.innerHTML = '<option value="">无在线 SIM 卡</option>';
    return;
  }
  el.innerHTML = onlineSims.map((s) => {
    const lbl = s.number ? `${s.number} (${s.current.alias})` : `SIM-${s.imsi.slice(-6)} (${s.current.alias})`;
    return `<option value="${esc(s.imsi)}">${esc(lbl)}</option>`;
  }).join('');
  // Pre-select matching SIM if user filtered by a specific SIM/number
  if (state.smsFilter.type === 'imsi') {
    el.value = state.smsFilter.value;
  } else if (state.smsFilter.type === 'number') {
    const matches = onlineSims.filter((s) => s.number === state.smsFilter.value);
    el.value = matches.length === 1 ? matches[0].imsi : '';
  } else if (previous || onlineSims.length > 1) {
    el.value = previous || '';
  }
}

function selectSmsFilter(type, value) {
  state.smsFilter = { type, value };
  state.currentSender = '';
  if ($('sms-to')) $('sms-to').value = '';
  renderSmsSimList();
  renderSendSimSelector();
  loadSmsContacts();
  $('chat-title').textContent = '选择左侧会话';
  $('chat-sub').textContent = '';
  $('btn-export-conv').classList.add('hidden');
  $('btn-del-conv').classList.add('hidden');
  $('chat-messages').innerHTML = '<div class="empty-tip">← 选择左侧联系人查看短信</div>';
}

function smsFilterQuery() {
  const p = new URLSearchParams();
  if (state.smsFilter.type === 'number') p.set('number', state.smsFilter.value);
  if (state.smsFilter.type === 'imsi') p.set('imsi', state.smsFilter.value);
  const q = ($('sms-search')?.value || '').trim();
  if (q) p.set('q', q);
  return p.toString();
}

function debouncedSearchSms() {
  clearTimeout(state.searchTimer);
  state.searchTimer = setTimeout(loadSmsContacts, 250);
}

async function loadSmsContacts(isPoll = false) {
  const query = smsFilterQuery();
  const d = await api('/api/sms/contacts?' + query, isPoll ? { headers: { 'X-SCC-Poll': '1' } } : {});
  if (!d || !d.ok || query !== smsFilterQuery()) return;
  const list = d.contacts || [];
  const box = $('sms-contact-list');
  if (!list.length) {
    box.innerHTML = '<div class="empty-tip">暂无会话</div>';
    return;
  }
  box.innerHTML = list.map((c) => `
    <div class="list-item ${state.currentSender === c.sender ? 'active' : ''}" data-sender="${esc(c.sender)}" onclick="selectContact(this.dataset.sender)">
      <div style="min-width:0">
        <div class="title">${esc(c.sender)}</div>
        <div class="sub">${esc(c.preview || '')}</div>
      </div>
      <div style="text-align:right;flex:none">
        <div class="muted">${esc((c.last_time || '').slice(5, 16))}</div>
        ${c.unread ? `<span class="badge bad">${c.unread}</span>` : ''}
      </div>
    </div>`).join('');
}

async function selectContact(sender) {
  state.currentSender = sender;
  if ($('sms-to')) $('sms-to').value = sender;
  $('sms-shell').classList.add('mobile-chat');
  $('btn-export-conv').classList.remove('hidden');
  $('btn-del-conv').classList.remove('hidden');
  await loadConversation(sender, true);
  loadSmsContacts();
}

function mobileBackToContacts() {
  $('sms-shell').classList.remove('mobile-chat');
}

// 3GPP TS 23.038 / GSM 03.38 international standard SMS length & segment calculator
const GSM7_BASIC = new Set(
  "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà"
);
const GSM7_EXT = new Set("^{}\\[~]|€\f");

function calcSmsStats(text) {
  const s = String(text || '');
  let isUcs2 = false;
  let gsmUnits = 0;
  for (const ch of s) {
    if (GSM7_BASIC.has(ch)) {
      gsmUnits += 1;
    } else if (GSM7_EXT.has(ch)) {
      gsmUnits += 2; // ESC + ext char = 2 septets
    } else {
      isUcs2 = true;
      break;
    }
  }
  const units = isUcs2 ? s.length : gsmUnits; // JS .length == UTF-16 code units (exact UCS-2 count)
  const single = isUcs2 ? 70 : 160;
  const perSeg = isUcs2 ? 67 : 153;
  const segments = units === 0 ? 1 : (units <= single ? 1 : Math.ceil(units / perSeg));
  const limit = segments === 1 ? single : segments * perSeg;
  return {
    encoding: isUcs2 ? 'UCS-2' : 'GSM-7',
    units,
    single,
    perSeg,
    segments,
    limit,
  };
}

function extractOtp(body) {
  if (!body) return '';
  if (!/(验证码|校验码|动态码|确认码|code|otp|verify|pin)/i.test(body)) return '';
  const m = body.match(/(?<!\d)(\d{4,8})(?!\d)/);
  return m ? m[1] : '';
}

let _lastConvFingerprint = '';

function scrollChatBottom() {
  const box = $('chat-messages');
  if (box) box.scrollTo({ top: box.scrollHeight, behavior: 'smooth' });
  $('btn-new-msg-jump')?.classList.add('hidden');
}

async function loadConversation(sender, markRead = false, isPoll = false) {
  const filter = state.smsFilter;
  const p = new URLSearchParams();
  if (state.smsFilter.type === 'number') p.set('number', state.smsFilter.value);
  if (state.smsFilter.type === 'imsi') p.set('imsi', state.smsFilter.value);
  p.set('sender', sender);
  p.set('limit', '200');
  const d = await api('/api/sms?' + p.toString(), isPoll ? { headers: { 'X-SCC-Poll': '1' } } : {});
  if (!d || !d.ok || filter !== state.smsFilter || sender !== state.currentSender) return;

  const msgs = (d.messages || []).reverse();
  const lastId = msgs.length ? (msgs[msgs.length - 1].id || 0) : 0;
  const fp = `${state.smsFilter.type}:${state.smsFilter.value}|${sender}|${msgs.length}|${lastId}`;

  // Skip DOM redraw & scroll jump if background poll has no new messages!
  if (isPoll && fp === _lastConvFingerprint) {
    return;
  }
  const sameSender = _lastConvFingerprint.includes(`|${sender}|`);
  _lastConvFingerprint = fp;

  state.smsMessages = msgs;
  state.smsMaxId = msgs.reduce((mx, m) => Math.max(mx, m.id || 0), state.smsMaxId);

  $('chat-title').textContent = sender;
  $('chat-sub').textContent = `(${msgs.length} 条)`;

  const box = $('chat-messages');
  const prevScrollTop = box.scrollTop;
  const wasNearBottom = !sameSender || (box.scrollHeight - box.scrollTop - box.clientHeight < 80);

  if (!msgs.length) {
    box.innerHTML = '<div class="empty-tip">暂无消息，在下方输入内容发送</div>';
    $('btn-new-msg-jump')?.classList.add('hidden');
  } else {
    box.innerHTML = msgs.map((m) => {
      const otp = m.direction === 'in' ? extractOtp(m.body) : '';
      const t = m.sms_time || m.created_at || '';
      const st = calcSmsStats(m.body || '');
      const statTxt = `${st.units}/${st.limit} (${st.segments}条·${st.encoding})`;
      return `<div class="bubble-wrap"><div class="bubble ${m.direction === 'in' ? 'in' : 'out'}"><div class="bubble-text">${esc(m.body)}</div><div class="bubble-meta"><span>${esc(t)}</span><span title="3GPP TS 23.038 国际标准计费统计">${esc(statTxt)}</span>${otp ? `<button class="otp-btn" onclick="copyText('${esc(otp)}')">📋 复制验证码 ${esc(otp)}</button>` : ''}${isViewer() ? '' : `<a href="javascript:void(0)" onclick="deleteOneMsg(${m.id})" style="color:inherit;opacity:.65;text-decoration:none" title="删除">✕</a>`}</div></div></div>`;
    }).join('');
    if (wasNearBottom) {
      box.scrollTop = box.scrollHeight;
      $('btn-new-msg-jump')?.classList.add('hidden');
    } else {
      box.scrollTop = prevScrollTop;
      if (isPoll) $('btn-new-msg-jump')?.classList.remove('hidden');
    }
  }

  if (markRead && !isViewer()) {
    const body = { sender };
    if (state.smsFilter.type === 'number') body.number = state.smsFilter.value;
    if (state.smsFilter.type === 'imsi') body.imsi = state.smsFilter.value;
    await api('/api/sms/read', { method: 'POST', body: JSON.stringify(body) });
    loadDashboard();
  }
}

function updateCharCount() {
  const t = $('sms-text').value;
  const st = calcSmsStats(t);
  const el = $('char-count');
  el.textContent = `${st.units}/${st.limit} · ${st.segments}条 (${st.encoding})`;
  if (st.segments > 7) el.style.color = 'var(--danger)';
  else if (st.segments > 1) el.style.color = 'var(--warn)';
  else el.style.color = 'var(--muted)';
}

function onSmsKeydown(e) {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
    e.preventDefault();
    sendSms();
  }
}

async function sendSms() {
  const btn = $('btn-send-sms');
  if (btn.disabled) return;
  const to = ($('sms-to')?.value || '').trim();
  const text = $('sms-text').value;
  const imsi = $('sms-send-sim').value;
  if (!to) {
    $('sms-to')?.focus();
    return toast('请输入收件人号码', 'err');
  }
  if (!text) {
    $('sms-text')?.focus();
    return toast('请输入短信内容', 'err');
  }
  const module = state.sims.find(s => s.imsi === imsi && s.current?.online)?.current.imei;
  if (!imsi || !module) {
    return toast('请选择在线的发送 SIM 卡', 'err');
  }
  const filter = state.smsFilter;
  const sender = state.currentSender;
  btn.disabled = true;
  btn.textContent = '发送中…';
  try {
    const d = await api('/api/sms/send', {
      method: 'POST', timeoutMs: 420000, body: JSON.stringify({ to, text, imsi, module }),
    });
    if (!d || d.transportError) {
      toast('短信提交结果未知，请先核实，勿重复发送。', 'err');
    } else if (d.ok) {
      if (d.warning) toast(d.warning, 'err');
      else toast(`已通过 ${d.module} 提交 (${d.segments}段)`, 'ok');
      if (filter !== state.smsFilter || sender !== state.currentSender ||
          $('sms-to').value.trim() !== to || $('sms-send-sim').value !== imsi) return;
      state.currentSender = to;
      if ($('sms-text').value === text) $('sms-text').value = '';
      updateCharCount();
      $('btn-export-conv').classList.remove('hidden');
      $('btn-del-conv').classList.remove('hidden');
      await loadConversation(to, false);
      loadSmsContacts();
    } else if (d.status === 'partial' || d.status === 'unconfirmed') {
      toast(d.error || '短信提交结果待核实，勿重复发送。', 'err');
    } else {
      toast('发送失败: ' + (d?.error || '未知错误'), 'err');
    }
  } finally {
    btn.disabled = false;
    btn.textContent = '发送';
  }
}

function openNewConvModal() {
  state.currentSender = '';
  $('chat-title').textContent = '新建会话';
  $('chat-sub').textContent = '';
  $('chat-messages').innerHTML = '';
  $('btn-export-conv').classList.add('hidden');
  $('btn-del-conv').classList.add('hidden');
  $('sms-shell').classList.add('mobile-chat');
  if ($('sms-to')) {
    $('sms-to').value = '';
    $('sms-to').focus();
  }
  toast('请在下方「收件人」输入对方号码即可直接发送');
}

function confirmNewConv() {
  const num = $('new-conv-num').value.trim();
  if (!num) return toast('请输入号码', 'err');
  closeModal('modal-new-conv');
  selectContact(num);
}

async function deleteOneMsg(id) {
  if (!confirm('确认删除这条短信？')) return;
  const d = await api('/api/sms/' + id, { method: 'DELETE' });
  if (!d?.ok) return toast(d?.error || '删除短信失败', 'err');
  if (state.currentSender) loadConversation(state.currentSender, false);
  loadSmsContacts();
}

async function deleteCurrentConv() {
  if (!state.currentSender) return;
  const scope = state.smsFilter.type === 'all' ? '所有卡' : '当前选中卡';
  if (!confirm(`确认删除【${scope}】中与 ${state.currentSender} 的全部会话？`)) return;
  const p = new URLSearchParams();
  if (state.smsFilter.type === 'number') p.set('number', state.smsFilter.value);
  if (state.smsFilter.type === 'imsi') p.set('imsi', state.smsFilter.value);
  const sender = state.currentSender;
  const filter = state.smsFilter;
  const d = await api('/api/sms/contact/' + encodeURIComponent(sender) + '?' + p.toString(), { method: 'DELETE' });
  if (!d?.ok) return toast(d?.error || '删除会话失败', 'err');
  if (sender !== state.currentSender || filter !== state.smsFilter) return;
  state.currentSender = '';
  if ($('sms-to').value.trim() === sender) $('sms-to').value = '';
  $('chat-messages').innerHTML = '<div class="empty-tip">会话已删除</div>';
  $('btn-export-conv').classList.add('hidden');
  $('btn-del-conv').classList.add('hidden');
  loadSmsContacts();
}

function exportSms() { location.href = '/api/sms/export?' + smsFilterQuery(); }
function exportCurrentConv() {
  if (!state.currentSender) return;
  const p = new URLSearchParams(smsFilterQuery());
  p.set('sender', state.currentSender);
  location.href = '/api/sms/export?' + p.toString();
}

async function importSms(input) {
  const f = input.files[0];
  if (!f) return;
  try {
    const data = JSON.parse(await f.text());
    const d = await api('/api/sms/import', { method: 'POST', body: JSON.stringify(data) });
    if (d && d.ok) {
      toast(`导入成功 ${d.imported}/${d.total} 条`, 'ok');
      loadSmsCenter();
    } else toast(d?.error || '导入失败', 'err');
  } catch {
    toast('JSON 文件格式错误', 'err');
  }
  input.value = '';
}

// ==================== 3. Devices Management ====================
function currentMod() {
  return state.modules.find((m) => m.imei === state.selectedImei) || null;
}

function renderDeviceList() {
  const box = $('dev-list');
  if (!state.modules.length) {
    box.innerHTML = '<div class="empty-tip">暂无模块</div>';
    $('dev-empty').classList.remove('hidden');
    $('dev-content').classList.add('hidden');
    return;
  }
  if (!state.selectedImei || !currentMod()) {
    setSelectedModule(state.modules[0].imei);
  }
  box.innerHTML = state.modules.map((m) => `
    <div class="list-item ${m.imei === state.selectedImei ? 'active' : ''}" onclick="selectDevice('${esc(m.imei)}')">
      <div>
        <div class="title">${esc(m.alias)}</div>
        <div class="sub">${esc(m.port || '未绑定')} · ${esc(m.sim_number || m.carrier || '无卡')}</div>
      </div>
      <span class="badge ${m.online ? 'ok' : 'bad'}">${m.online ? '在线' : '离线'}</span>
    </div>`).join('');

  $('dev-empty').classList.add('hidden');
  $('dev-content').classList.remove('hidden');
  const m = currentMod();
  $('dev-title').textContent = m.alias;
  $('dev-meta').textContent = `IMEI ${m.imei} · ${m.model || 'EC20'} · 串口 ${m.port || '-'} · QMI ${m.qmi_dev || '-'}/${m.wwan_iface || '-'}`;
  $('btn-toggle-mod').textContent = m.enabled ? '停用' : '启用';
  renderDevOverview();
}

let _apnImei = '';
let _dataSeq = 0;
function setSelectedModule(imei) {
  if (state.selectedImei === imei) return;
  state.selectedImei = imei;
  clearEsimTarget();
  _apnImei = '';
  _dataSeq++;
  if ($('data-apn')) {
    $('data-apn').value = '';
    $('data-apn').disabled = true;
  }
  for (const id of ['data-status-kv', 'data-oplog', 'data-ping-out', 'ussd-out', 'at-out']) {
    if ($(id)) $(id).textContent = '';
  }
  if ($('diag-checks')) {
    $('diag-checks').innerHTML = '<div class="empty-tip">点击右上角「🩺 开始诊断」，对当前模块执行 8 层硬件兼容与网络只读体检</div>';
    if ($('diag-suggestions')) $('diag-suggestions').innerHTML = '';
  }
}

function selectDevice(imei) {
  setSelectedModule(imei);
  renderDeviceList();
  switchDevSub(state.devSub);
}

function renderDevOverview() {
  const m = currentMod();
  if (!m) return;
  const cw = m.compat_warn
    ? `<div class="banner warn mb-12">⚠️ <b>${esc(m.compat_warn.badge)}</b>：${esc(m.compat_warn.hint || '')}</div>`
    : '';
  $('dev-overview-kv').innerHTML = `${cw}
    <dl class="kv">
      <dt>在线状态</dt><dd>${m.online ? '<span class="badge ok">在线</span>' : `<span class="badge bad">离线</span> <span class="muted">${esc(m.last_error)}</span>`}</dd>
      <dt>SIM 状态</dt><dd>${esc(m.sim_state || '-')} · IMSI: ${esc(m.imsi || '-')} · ICCID: ${esc(m.iccid || '-')}</dd>
      <dt>当前号码</dt><dd>${esc(m.sim_number || '未设置')} ${m.sim_alias ? '(' + esc(m.sim_alias) + ')' : ''}</dd>
      <dt>信号质量</dt><dd>${renderSignal(m.signal)}</dd>
      <dt>网络注册</dt><dd>${esc(m.carrier || '-')} · ${REG_MAP[m.reg?.stat] ?? '-'}</dd>
      <dt>物理路径</dt><dd class="muted">${esc(m.by_path || m.port || '-')}</dd>
    </dl>`;
  $('dev-flight-badge').innerHTML = m.flight_mode ? '<span class="badge bad">已开启</span>' : '<span class="badge ok">正常</span>';
}

async function refreshCurrentModule() {
  const m = currentMod(); if (!m) return;
  toast('正在刷新模块状态…');
  await api('/api/device/refresh', { method: 'POST', body: JSON.stringify({ module: m.imei }) });
  await loadDashboard();
  renderDevOverview();
  toast('已刷新', 'ok');
}

async function setFlight(enable) {
  const m = currentMod(); if (!m) return;
  toast(enable ? '正在开启飞行模式…' : '正在关闭飞行模式…');
  const d = await api('/api/device/flight', { method: 'POST', body: JSON.stringify({ module: m.imei, enable }) });
  if (d && d.ok) { toast('飞行模式已切换', 'ok'); await loadDashboard(); renderDevOverview(); }
  else toast('失败: ' + (d?.error || ''), 'err');
}

async function renameCurrentModule() {
  const m = currentMod(); if (!m) return;
  const alias = prompt('输入新别名：', m.alias);
  if (!alias || !alias.trim()) return;
  const d = await api('/api/modules/' + encodeURIComponent(m.imei) + '/alias', { method: 'POST', body: JSON.stringify({ alias: alias.trim() }) });
  if (d && d.ok) { toast('已改名', 'ok'); loadDashboard(); }
}

async function toggleCurrentModule() {
  const m = currentMod(); if (!m) return;
  const d = await api('/api/modules/' + encodeURIComponent(m.imei) + '/enable', { method: 'POST', body: JSON.stringify({ enable: !m.enabled }) });
  if (d && d.ok) { toast(d.msg || '已更新', 'ok'); loadDashboard(); }
}

async function deleteCurrentModule() {
  const m = currentMod(); if (!m) return;
  if (!confirm(`删除模块 ${m.alias}？历史短信会完整保留。`)) return;
  const d = await api('/api/modules/' + encodeURIComponent(m.imei), { method: 'DELETE' });
  if (!d?.ok) return toast(d?.error || '删除模块失败', 'err');
  if (state.selectedImei === m.imei) setSelectedModule('');
  toast('已删除模块', 'ok');
  loadDashboard();
}

async function openUdevModal() {
  const d = await api('/api/modules/udev');
  if (!d || !d.ok) return toast('生成失败', 'err');
  $('udev-out').textContent = d.udev_rules || '(未检测到 USB 模组)';
  $('ast-out').textContent = d.asterisk_conf || '(未检测到 USB 模组)';
  $('modal-udev').classList.remove('hidden');
}

// ==================== eSIM & lpac Auto-Check/Install ====================
async function checkLpacStatus() {
  const bar = $('lpac-status-bar');
  if (!bar) return;
  const d = await api('/api/esim/status');
  if (!d) return;
  if (d.available) {
    bar.innerHTML = `<div class="row" style="font-size:12px">
      <span class="badge ok">lpac 已就绪</span>
      <span class="muted">架构: ${esc(d.arch)} · 版本: ${esc(d.version || 'v2.3.0')} · 路径: ${esc(d.lpac_path)}</span>
    </div>`;
  } else {
    bar.innerHTML = `<div class="banner warn">
      <div><b>⚠️ 未检测到可用 lpac</b>（当前架构：<code>${esc(d.arch)}</code>）</div>
      <div class="muted mt-8">${esc(d.hint || '')}</div>
      <div class="row mt-8">
        ${d.can_auto_download ? `<button class="btn primary sm" id="btn-lpac-dl" onclick="installLpacAuto()">⬇️ 一键下载安装 lpac (${esc(d.arch)})</button>` : ''}
        <input id="lpac-mirror" placeholder="可选：GitHub 加速前缀（留空直连）" style="max-width:260px;padding:5px 8px;font-size:12px">
        <button class="btn ghost sm" onclick="document.getElementById('lpac-upload-file').click()">📤 手动上传 lpac.zip</button>
        <input type="file" id="lpac-upload-file" class="hidden" onchange="uploadLpacFile(this)">
      </div>
    </div>`;
  }
}

async function installLpacAuto() {
  const btn = $('btn-lpac-dl');
  if (btn) { btn.disabled = true; btn.textContent = '下载安装中…'; }
  const mirror = ($('lpac-mirror')?.value || '').trim();
  try {
    const d = await api('/api/esim/lpac/install', { method: 'POST', body: JSON.stringify({ mirror }) });
    if (d && d.ok) {
      toast('lpac 下载安装成功！', 'ok');
      await checkLpacStatus();
      loadEsim(true);
    } else {
      toast('安装失败: ' + (d?.error || '未知错误'), 'err');
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '⬇️ 一键下载安装 lpac'; }
  }
}

async function uploadLpacFile(input) {
  const f = input.files[0];
  if (!f) return;
  const fd = new FormData();
  fd.append('file', f);
  toast('正在上传并安装 lpac…');
  const r = await fetch('/api/esim/lpac/upload', { method: 'POST', body: fd });
  const d = await r.json();
  if (d && d.ok) {
    toast('lpac 上传安装成功！', 'ok');
    await checkLpacStatus();
    loadEsim(true);
  } else {
    toast('安装失败: ' + (d?.error || '未知错误'), 'err');
  }
  input.value = '';
}

let _esimLoadSeq = 0;
let _esimCardCtx = null;
const _esimBusy = new Set();
const _pendingEsimTasks = new Map();
let _esimFormState = {
  boundImei: '',
  boundEid: '',
  boundAid: '',
  parsedSmdp: '',
  parsedMid: '',
  parseSeq: 0,
  parsing: false,
  parseFailed: false,
  confirmRequired: false,
  oid: '',
  allowEmptyMid: false,
  parsedRaw: '',
};

function resetEsimDownloadForm(hide = false) {
  _esimFormState.parseSeq += 1;
  _esimFormState.parsing = false;
  _esimFormState.parseFailed = false;
  _esimFormState.confirmRequired = false;
  _esimFormState.oid = '';
  _esimFormState.allowEmptyMid = false;
  _esimFormState.parsedRaw = '';
  _esimFormState.boundImei = '';
  _esimFormState.boundEid = '';
  _esimFormState.boundAid = '';
  _esimFormState.parsedSmdp = '';
  _esimFormState.parsedMid = '';
  if ($('esim-lpa-raw')) $('esim-lpa-raw').value = '';
  if ($('esim-smdp')) $('esim-smdp').value = '';
  if ($('esim-mid')) $('esim-mid').value = '';
  if ($('esim-confirm')) $('esim-confirm').value = '';
  if ($('esim-confirm-lbl')) $('esim-confirm-lbl').textContent = '确认码（可选）';
  if ($('btn-esim-dl')) {
    $('btn-esim-dl').disabled = hide;
    $('btn-esim-dl').textContent = '开始下载写入';
  }
  if (hide && $('esim-download-card')) {
    $('esim-download-card').classList.add('hidden');
  }
}

function setEsimButtonsDisabled(disabled) {
  document.querySelectorAll('#esim-profiles button, #esim-chip-info button, #btn-esim-new, #esim-download-card button, #esim-download-card input')
    .forEach((b) => { b.disabled = disabled; });
  if ($('btn-esim-dl')) $('btn-esim-dl').disabled = disabled || _esimFormState.parsing;
}

function clearEsimTarget() {
  ++_esimLoadSeq;
  _esimCardCtx = null;
  resetEsimDownloadForm(true);
  setEsimButtonsDisabled(true);
  showEsimOpBar('');
  if ($('esim-chip-info')) $('esim-chip-info').innerHTML = '';
  if ($('esim-profiles')) $('esim-profiles').innerHTML = '';
}

function esimTargetReady(ctx) {
  return ctx && ctx === _esimCardCtx && ctx.imei === currentMod()?.imei &&
    !!ctx.imei && !!ctx.eid && !!ctx.aid && !_esimBusy.has(ctx.imei) &&
    state.tab === 'devices' && state.devSub === 'esim' && !isViewer();
}

function esimFormReady() {
  return esimTargetReady(_esimCardCtx) && _esimFormState.boundImei === _esimCardCtx.imei &&
    _esimFormState.boundEid === _esimCardCtx.eid && _esimFormState.boundAid === _esimCardCtx.aid &&
    !$('esim-download-card')?.classList.contains('hidden');
}

function esimTargetPayload(ctx) {
  return { module: ctx.imei, eid: ctx.eid, aid: ctx.aid };
}

async function runEsimWrite(ctx, operation) {
  if (!esimTargetReady(ctx)) return toast('当前目标不可写，请先核实卡片状态', 'err');
  _esimBusy.add(ctx.imei);
  setEsimButtonsDisabled(true);
  try {
    await operation();
  } finally {
    _esimBusy.delete(ctx.imei);
    if (state.selectedImei === ctx.imei && state.tab === 'devices' && state.devSub === 'esim') {
      await loadEsim(true, ctx === _esimCardCtx ? ctx.aid : '');
    }
  }
}

function showEsimOpBar(html) {
  const bar = $('esim-op-bar');
  if (!bar) return;
  if (!html) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
  } else {
    bar.innerHTML = html;
    bar.classList.remove('hidden');
  }
}

async function syncEsimNotifications(ctx = _esimCardCtx) {
  return runEsimWrite(ctx, async () => {
    showEsimOpBar('⏳ 正在向运营商同步待发回执…');
    const d = await api('/api/esim/notifications/sync', { method: 'POST', body: JSON.stringify(esimTargetPayload(ctx)) });
    if (!d?.ok || d.list_ok === false || d.status === 'list_failed') {
      return toast(d?.error || '回执同步未核实，请重新探测', 'err');
    }
    const pending = d.remaining || d.remove_pending || d.status === 'partial';
    toast(`回执已上报 ${d.sent || 0} 条，剩余 ${d.remaining ?? '未知'} 条，已送待清理 ${d.remove_pending || 0} 条`,
      pending ? 'err' : 'ok');
  });
}

async function loadEsim(force, preferredAid = '') {
  const m = currentMod();
  if (!m || state.tab !== 'devices' || state.devSub !== 'esim') return;
  const targetImei = m.imei;
  if (_esimBusy.has(targetImei)) {
    showEsimOpBar('⏳ 正在处理当前模块的 eSIM 任务，请勿重复提交…');
    return;
  }
  clearEsimTarget();
  const seq = _esimLoadSeq;
  const profBox = $('esim-profiles');
  const chipBox = $('esim-chip-info');
  if (chipBox) chipBox.innerHTML = `<span class="muted">正在读取 <b>${esc(m.alias)}</b> (${esc(m.port)}) 的 eUICC 信息…</span>`;
  const pending = !isViewer() && readEsimTask(targetImei);
  if (pending) {
    showEsimOpBar('⏳ 正在查询上次 eSIM 操作结果…');
    const result = await queryEsimTask(pending);
    if (seq !== _esimLoadSeq) return;
    reportEsimTask(pending, result);
    if (result.status === 'in_progress' || result.transportError) {
      showEsimOpBar('上次任务尚未核实，请稍后重新探测，切勿重复提交。');
      return;
    }
    showEsimOpBar('');
    force = true;
  }
  const aidParam = preferredAid ? '&aid=' + encodeURIComponent(preferredAid) : '';
  const d = await api(`/api/esim/overview?module=${encodeURIComponent(targetImei)}${force ? '&force=1' : ''}${aidParam}`,
    { timeoutMs: 120000, cache: 'no-store' });
  if (seq !== _esimLoadSeq || state.selectedImei !== targetImei) return;
  if (!preferredAid && Array.isArray(d?.aid_candidates) && d.aid_candidates.length > 1) {
    const choices = d.aid_candidates.map((c, i) => `${i + 1}. ${c.brand || ''} ${c.aid}`);
    const n = Number(prompt('发现多个 eSIM 应用，请输入目标序号：\n' + choices.join('\n')));
    const selected = Number.isInteger(n) && d.aid_candidates[n - 1];
    if (selected?.aid) return loadEsim(true, selected.aid);
    if (chipBox) chipBox.textContent = '未选择目标应用，请重新探测卡槽';
    return;
  }
  if (!d?.ok) {
    if (chipBox) chipBox.innerHTML = `<div class="banner warn"><b>[${esc(m.alias)}]</b> ${esc(d?.error || '读取失败')}</div>`;
    return;
  }
  if (!d.has_esim) {
    if (chipBox) chipBox.innerHTML = `<div class="banner info">
      <b>[${esc(m.alias)}] 当前卡槽未检测到 eSIM 实体卡</b>（普通物理 SIM 卡无需切卡）
      <span class="muted" style="margin-left:8px">${d.cached_at ? '探测于 ' + esc(d.cached_at) : ''}</span>
    </div>`;
    return;
  }
  const list = d.profiles;
  if (typeof d.eid !== 'string' || !d.eid.trim() || typeof d.aid !== 'string' || !d.aid.trim() ||
      (preferredAid && d.aid !== preferredAid) || !Array.isArray(list) ||
      list.some(p => typeof p?.iccid !== 'string' || !p.iccid.trim()) ||
      new Set(list.map(p => p.iccid.trim())).size !== list.length) {
    if (chipBox) chipBox.textContent = '卡片身份或 Profile 列表不完整或重复，已禁写，请重新探测';
    return;
  }
  const ctx = _esimCardCtx = { imei: targetImei, eid: d.eid, aid: d.aid, alias: m.alias };
  setEsimButtonsDisabled(isViewer());
  const freeKb = d.free_nvram_bytes != null ? Math.round(d.free_nvram_bytes / 1024) + ' KB' : '-';
  const pendingCnt = d.notification_list_ok === false || d.pending_notifications == null ? null : Number(d.pending_notifications);
  const pendingHtml = (!isViewer() && (pendingCnt === null || pendingCnt > 0))
    ? ` <button class="btn ghost sm" style="margin-left:8px" data-sync>📨 同步待发回执 (${pendingCnt ?? '未知'})</button>`
    : '';
  if (chipBox) chipBox.innerHTML = `
    <dl class="kv">
      <dt>识别卡型</dt><dd><span class="badge info">${esc(d.card_brand || 'eUICC')}</span> <span class="muted">${d.cached ? '缓存秒开' : '实时探测'} · ${esc(d.cached_at || '')}</span>${pendingHtml}</dd>
      <dt>EID</dt><dd><code>${esc(d.eid || '-')}</code></dd>
      <dt>剩余空间</dt><dd>${esc(freeKb)}</dd>
    </dl>`;
  const syncButton = chipBox?.querySelector?.('[data-sync]');
  if (syncButton) syncButton.onclick = () => syncEsimNotifications(ctx);
  if (!list.length) {
    if (profBox) profBox.innerHTML = '<div class="empty-tip">卡内暂无 eSIM Profile，可点击右上角「写入新 eSIM」</div>';
    return;
  }
  if (profBox) profBox.innerHTML = `<table>
    <tr><th>名称 / 运营商</th><th>ICCID</th><th>状态</th>${isViewer() ? '' : '<th>操作</th>'}</tr>
    ${list.map((p, index) => {
      const profileState = String(p.profileState || p.state || '').toLowerCase();
      const enabled = profileState === 'enabled';
      const name = p.profileNickname || p.profileName || p.serviceProviderName || '(未命名)';
      const ops = isViewer() ? '' : `<td class="row" data-profile="${index}">
          ${enabled
            ? '<button class="btn ghost sm" data-op="disable">禁用</button>'
            : '<button class="btn primary sm" data-op="enable">启用切卡</button>'}
          <button class="btn ghost sm" data-op="rename">备注</button>
          <button class="btn danger sm" data-op="delete">删除</button>
        </td>`;
      return `<tr>
        <td><b>${esc(name)}</b><div class="muted">${esc(p.serviceProviderName || '')}</div></td>
        <td><code>${esc(p.iccid)}</code></td>
        <td>${enabled ? '<span class="badge ok">已启用</span>' : profileState === 'disabled'
          ? '<span class="badge warn">已停用</span>' : '<span class="badge warn">状态未知</span>'}</td>
        ${ops}
      </tr>`;
    }).join('')}
  </table>`;
  profBox?.querySelectorAll?.('[data-profile]').forEach(cell => {
    const p = list[Number(cell.dataset.profile)];
    const name = p.profileNickname || p.profileName || p.serviceProviderName || '(未命名)';
    const enabled = String(p.profileState || p.state || '').toLowerCase() === 'enabled';
    cell.querySelectorAll('button[data-op]').forEach(button => {
      button.onclick = () => {
        if (!esimTargetReady(ctx)) return;
        const action = button.dataset.op;
        if (action === 'delete') return deleteEsim(p.iccid, name, enabled, ctx);
        if (action === 'rename') return renameEsim(p.iccid, name, ctx);
        return switchEsim(p.iccid, action, name, ctx);
      };
    });
  });
}

async function switchEsim(iccid, action, name = '', ctx = _esimCardCtx) {
  if (!esimTargetReady(ctx)) return;
  const verb = action === 'enable' ? '启用' : '禁用';
  if (!confirm(`确认${verb} Profile「${name || iccid}」(${iccid})？\n本模块将短暂重载 SIM（Asterisk 语音中断约 5~15 秒）。`)) return;
  return runEsimWrite(ctx, async () => {
    showEsimOpBar(`⏳ 正在${verb} <b>${esc(name || iccid)}</b> 并重载 SIM…`);
    const d = await api('/api/esim/switch', {
      method: 'POST',
      body: JSON.stringify({ ...esimTargetPayload(ctx), iccid, action, soft_reset: true }),
    });
    if (!d?.ok || !d.card_switched) {
      toast(d?.error || d?.warning || '卡内切换未核实，请重新探测', 'err');
    } else if (d.warning || !d.reloaded || (action === 'enable' && !d.modem_iccid_verified)) {
      toast(`卡内已${verb}，${d.warning || '模组状态待核实'}`, 'err');
    } else {
      toast(action === 'enable' ? '卡内已启用，模组 ICCID 已核实，入网状态请查看设备概况' : '卡内已停用，模组已重载', 'ok');
    }
    setTimeout(loadDashboard, 2000);
  });
}

async function renameEsim(iccid, cur, ctx = _esimCardCtx) {
  if (!esimTargetReady(ctx)) return;
  const nickname = prompt('设置 Profile 备注名：', cur);
  if (nickname == null) return;
  return runEsimWrite(ctx, async () => {
    showEsimOpBar('⏳ 正在写入 Profile 备注…');
    const d = await api('/api/esim/nickname', {
      method: 'POST',
      body: JSON.stringify({ ...esimTargetPayload(ctx), iccid, nickname }),
    });
    if (d?.ok) toast('已更新备注', 'ok');
    else toast(d?.error || '备注写入未核实', 'err');
  });
}

// Store only the opaque task reference. Recover by GET, never by replaying a write.
function readEsimTask(imei) {
  let saved;
  try { saved = JSON.parse(window.localStorage.getItem('scc:esim:' + imei)); } catch {}
  const task = saved || _pendingEsimTasks.get(imei);
  if (task && /^(download|delete)$/.test(task.action) && /^esim-dl-[a-f0-9]{32}$/.test(task.task_id)) {
    return { imei, action: task.action, task_id: task.task_id };
  }
}

async function queryEsimTask(task) {
  for (let i = 0; i < 4; i++) {
    if (i) await new Promise(resolve => setTimeout(resolve, 1500));
    const d = await api('/api/esim/download/task/' + task.task_id, { timeoutMs: 10000, cache: 'no-store' });
    const result = d?.task;
    if (result?.task_id === task.task_id && result.status !== 'in_progress' &&
        (!result.kind || result.kind === task.action) && (!result.module || result.module === task.imei)) return result;
    if (d?.ok === false && !d.transportError && i === 3) {
      return { status: 'verification_required', warning: d.error };
    }
  }
  return { status: 'in_progress' };
}

function reportEsimTask(task, result) {
  const { imei, action, task_id } = task;
  const verb = action === 'delete' ? '删除' : '写入';
  const prefix = `[模块 …${imei.slice(-4)}] `;
  if (result.status === 'in_progress') {
    return toast(prefix + verb + '任务尚未核实，请稍后重新探测，切勿重复提交。任务号 ' + task_id, 'err');
  }
  if (readEsimTask(imei)?.task_id === task_id) {
    try { window.localStorage.removeItem('scc:esim:' + imei); } catch {}
  }
  _pendingEsimTasks.delete(imei);
  if (result.status === 'failed') return toast(prefix + (result.error || result.warning || verb + '失败'), 'err');
  if (result.status !== (action === 'delete' ? 'deleted_confirmed' : 'installed_confirmed')) {
    return toast(prefix + verb + '结果待核实，请勿重复提交。' + (result.warning || result.error || '') + ' 任务号 ' + task_id, 'err');
  }
  const ns = result.notification_status || result.notification?.status;
  const receipt = (result.remove_pending || result.notification?.remove_pending) ? '回执已送待清理'
    : ns === 'sent' ? '回执已送达' : '回执送达未确认';
  toast(prefix + '卡内已核实' + verb + '，' + receipt + (result.warning ? '。' + result.warning : ''),
    result.warning || ns !== 'sent' ? 'info' : 'ok');
}

async function submitEsimTask(ctx, action, fields) {
  if (!esimTargetReady(ctx)) return;
  if (readEsimTask(ctx.imei)) return loadEsim(true);
  if (!window.crypto?.getRandomValues) return toast('无法生成任务号，请升级浏览器后操作', 'err');
  const id = window.crypto.getRandomValues(new Uint8Array(16));
  const task_id = 'esim-dl-' + Array.from(id, n => n.toString(16).padStart(2, '0')).join('');
  const task = { imei: ctx.imei, action, task_id };
  return runEsimWrite(ctx, async () => {
    _pendingEsimTasks.set(ctx.imei, task);
    try { window.localStorage.setItem('scc:esim:' + ctx.imei, JSON.stringify({ action, task_id })); } catch {}
    resetEsimDownloadForm(true);
    showEsimOpBar(action === 'delete' ? '⏳ 正在删除并核实卡内状态…' : '⏳ 正在下载写入，请勿重复提交…');
    let result = await api('/api/esim/' + action, {
      method: 'POST', timeoutMs: 315000,
      body: JSON.stringify({ ...esimTargetPayload(ctx), ...fields, task_id }),
    });
    if (!result || result.transportError || result.status === 'in_progress' ||
        (result.task_id && result.task_id !== task_id)) {
      result = await queryEsimTask(task);
    }
    if (result.ok === false && !result.status) result.status = 'failed';
    reportEsimTask(task, result);
    if (result.status === 'deleted_confirmed') loadDashboard();
  });
}

async function deleteEsim(iccid, name = '', isEnabled = false, ctx = _esimCardCtx) {
  if (!esimTargetReady(ctx)) return;
  const label = name ? `${name} (${iccid})` : iccid;
  const activeTip = isEnabled ? '\n（该卡当前处于启用状态，将先尝试停用再删除）' : '';
  if (!confirm(`确认删除 eSIM「${label}」？${activeTip}`)) return;
  if (!confirm(`⚠️ 再次确认从模块「${ctx.alias}」删除「${label}」？\n删除后不可恢复。回执送达不代表运营商已解绑或允许重新下载。`)) return;
  await submitEsimTask(ctx, 'delete', { iccid });
}

function toggleEsimDownload(show) {
  const card = $('esim-download-card');
  if (!card) return;
  const willShow = show === undefined ? card.classList.contains('hidden') : !!show;
  if (!willShow) {
    resetEsimDownloadForm(true);
    return;
  }
  if (!esimTargetReady(_esimCardCtx)) return toast('请先重新探测卡槽并核实目标', 'err');
  resetEsimDownloadForm(false);
  _esimFormState.boundImei = _esimCardCtx.imei;
  _esimFormState.boundEid = _esimCardCtx.eid;
  _esimFormState.boundAid = _esimCardCtx.aid;
  card.classList.remove('hidden');
}

function cancelEsimParse() {
  _esimFormState.parseSeq++;
  _esimFormState.parsing = false;
  if ($('btn-esim-dl')) $('btn-esim-dl').disabled = !esimFormReady();
}

function onLpaRawInput() {
  cancelEsimParse();
  const raw = ($('esim-lpa-raw')?.value || '').trim();
  if (raw !== _esimFormState.parsedRaw) {
    _esimFormState.parseFailed = false;
    _esimFormState.confirmRequired = false;
    _esimFormState.oid = '';
    _esimFormState.allowEmptyMid = false;
    _esimFormState.parsedRaw = '';
    if ($('esim-smdp')) $('esim-smdp').value = '';
    if ($('esim-mid')) $('esim-mid').value = '';
    if ($('esim-confirm')) $('esim-confirm').value = '';
    if ($('esim-confirm-lbl')) $('esim-confirm-lbl').textContent = '确认码（可选）';
  }
}

async function parseLpaInput() {
  if (!esimFormReady()) return false;
  const raw = ($('esim-lpa-raw')?.value || '').trim();
  const m = currentMod();
  if (!raw) {
    onLpaRawInput();
    return false;
  }
  const changedRaw = raw !== _esimFormState.parsedRaw;
  // Invalidate any stale derived fields immediately before async request starts
  if ($('esim-smdp')) $('esim-smdp').value = '';
  if ($('esim-mid')) $('esim-mid').value = '';
  if (changedRaw && $('esim-confirm')) $('esim-confirm').value = '';
  if ($('esim-confirm-lbl')) $('esim-confirm-lbl').textContent = '确认码（可选）';
  _esimFormState.parsedRaw = '';
  _esimFormState.parseFailed = false;
  _esimFormState.confirmRequired = false;
  _esimFormState.oid = '';
  _esimFormState.allowEmptyMid = false;

  const mySeq = ++_esimFormState.parseSeq;
  const myImei = m ? m.imei : '';
  _esimFormState.parsing = true;
  if ($('btn-esim-dl')) $('btn-esim-dl').disabled = true;

  try {
    const d = await api('/api/esim/parse_lpa', { method: 'POST', body: JSON.stringify({ lpa: raw }) });
    // Drop out-of-order response or response after module switched
    if (mySeq !== _esimFormState.parseSeq || (currentMod()?.imei || '') !== myImei) {
      return false;
    }
    if (d && d.ok) {
      if ($('esim-smdp')) $('esim-smdp').value = d.smdp || '';
      if ($('esim-mid')) $('esim-mid').value = d.matching_id || '';
      _esimFormState.confirmRequired = !!d.confirm_required;
      _esimFormState.oid = d.oid || '';
      _esimFormState.allowEmptyMid = !!d.allow_empty_mid;
      _esimFormState.parsedRaw = raw;
      _esimFormState.parsedSmdp = d.smdp || '';
      _esimFormState.parsedMid = d.matching_id || '';
      _esimFormState.parseFailed = false;
      if ($('esim-confirm-lbl')) {
        $('esim-confirm-lbl').textContent = d.confirm_required ? '确认码（必填 · 运营商要求确认码）' : '确认码（可选）';
      }
      toast('已解析 LPA 激活码，请核对后点击下载', 'ok');
      return true;
    }
    _esimFormState.parseFailed = true;
    _esimFormState.parsedRaw = '';
    if ($('esim-smdp')) $('esim-smdp').value = '';
    if ($('esim-mid')) $('esim-mid').value = '';
    if ($('esim-confirm')) $('esim-confirm').value = '';
    toast(d?.error || '激活码格式无法识别', 'err');
    return false;
  } finally {
    if (mySeq === _esimFormState.parseSeq) {
      _esimFormState.parsing = false;
      if ($('btn-esim-dl')) $('btn-esim-dl').disabled = false;
    }
  }
}

async function decodeQrImage(blob) {
  if (!esimFormReady()) return;
  const seq = ++_esimFormState.parseSeq;
  _esimFormState.parsing = true;
  $('btn-esim-dl').disabled = true;
  $('esim-lpa-raw').value = '';
  $('esim-smdp').value = '';
  $('esim-mid').value = '';
  $('esim-confirm').value = '';
  _esimFormState.parsedRaw = '';
  _esimFormState.allowEmptyMid = false;
  _esimFormState.confirmRequired = false;
  _esimFormState.oid = '';
  $('esim-confirm-lbl').textContent = '确认码（可选）';
  const valid = () => seq === _esimFormState.parseSeq && esimFormReady();
  let bmp;
  try {
    if (!('BarcodeDetector' in window)) {
      return toast('当前浏览器不支持原生二维码识别，请直接粘贴 LPA:1$... 字符串', 'err');
    }
    bmp = await createImageBitmap(blob);
    if (!valid()) return;
    const detector = new BarcodeDetector({ formats: ['qr_code'] });
    const codes = await detector.detect(bmp);
    if (!valid()) return;
    if (codes.length !== 1) return toast('请提供仅包含一个二维码的图片', 'err');
    $('esim-lpa-raw').value = codes[0].rawValue;
    await parseLpaInput();
  } catch (e) {
    if (valid()) toast('二维码识别失败: ' + e.message, 'err');
  } finally {
    bmp?.close?.();
    if (valid()) cancelEsimParse();
  }
}

function chooseEsimQrFile() {
  if (!esimFormReady()) return;
  cancelEsimParse();
  const input = $('esim-qr-file');
  input.dataset.formSeq = String(_esimFormState.parseSeq);
  input.click();
}

function decodeQrFile(input) {
  if (input.files[0] && input.dataset.formSeq === String(_esimFormState.parseSeq)) {
    decodeQrImage(input.files[0]);
  }
  delete input.dataset.formSeq;
  input.value = '';
}

document.addEventListener('paste', (e) => {
  if (state.tab !== 'devices' || state.devSub !== 'esim' || $('esim-download-card')?.classList.contains('hidden')) return;
  const items = e.clipboardData?.items || [];
  for (const it of items) {
    if (it.type.startsWith('image/')) {
      e.preventDefault();
      decodeQrImage(it.getAsFile());
      break;
    }
  }
});

async function downloadEsim() {
  const m = currentMod(); if (!m) return;
  if (_esimFormState.parsing) {
    return toast('激活码正在解析中，请稍候再点击写入', 'err');
  }
  if (_esimFormState.boundImei !== m.imei || !esimFormReady()) {
    return toast('请先重新探测卡片并核对目标', 'err');
  }

  const rawLpa = ($('esim-lpa-raw')?.value || '').trim();
  if (rawLpa) {
    if (_esimFormState.parseFailed || rawLpa !== _esimFormState.parsedRaw) {
      return toast('请先完成最新激活码解析并确认格式无误后再提交', 'err');
    }
  }

  const smdp = ($('esim-smdp')?.value || '').trim();
  const matching_id = ($('esim-mid')?.value || '').trim();
  const confirm_code = ($('esim-confirm')?.value || '').trim();
  if (rawLpa && (smdp !== _esimFormState.parsedSmdp || matching_id !== _esimFormState.parsedMid)) {
    return toast('手动信息与激活码不一致，请重新解析或清空激活码后手动录入', 'err');
  }
  if (!smdp || (!matching_id && !_esimFormState.allowEmptyMid)) {
    return toast('SM-DP+ 和 Matching ID 必填', 'err');
  }
  if (_esimFormState.oid) {
    return toast('该激活码要求 SM-DP+ OID 证书校验，当前内置 lpac 不支持，已安全阻断', 'err');
  }
  if (_esimFormState.confirmRequired && !confirm_code) {
    return toast('该激活码要求填写确认码 (Confirmation Code)', 'err');
  }

  const payload = {
    smdp,
    matching_id,
    confirm_code,
    confirm_required: _esimFormState.confirmRequired,
    allow_empty_mid: _esimFormState.allowEmptyMid,
  };
  if (rawLpa) payload.lpa = rawLpa;

  await submitEsimTask(_esimCardCtx, 'download', payload);
}

// ==================== QMI Data & 7-Layer Diagnostics ====================
async function loadModuleData() {
  const m = currentMod(); if (!m) return;
  const seq = ++_dataSeq;
  const apn = $('data-apn');
  if (apn) apn.disabled = true;
  _apnImei = '';
  const d = await api('/api/data?module=' + encodeURIComponent(m.imei));
  if (seq !== _dataSeq || state.selectedImei !== m.imei) return;
  if (!d?.ok) {
    if (apn) apn.value = '';
    $('data-status-kv').textContent = d?.error || '读取数据状态失败';
    return;
  }
  _apnImei = m.imei;
  $('data-status-kv').innerHTML = `
    <dl class="kv">
      <dt>状态</dt><dd>${d.connected ? '<span class="badge ok">已连接</span>' : (d.dialing ? '<span class="badge warn">拨号中…</span>' : '<span class="badge bad">未连接</span>')}</dd>
      <dt>QMI / 网卡</dt><dd>${esc(d.qmi_dev)} · ${esc(d.iface)}</dd>
      <dt>IPv4</dt><dd>${esc(d.ipv4 || '-')}</dd>
      <dt>IPv6</dt><dd>${(d.ipv6 || []).map(esc).join('<br>') || '-'}</dd>
      <dt>DNS</dt><dd>${(d.dns || []).map(esc).join(', ') || '-'}</dd>
    </dl>`;
  if ($('data-toggle')) $('data-toggle').checked = !!d.connected;
  if ($('data-toggle-lbl')) $('data-toggle-lbl').textContent = d.connected ? '已连接' : (d.dialing ? '拨号中…' : '未连接');
  if (apn) {
    apn.value = d.apn || '';
    apn.disabled = false;
  }
  if ($('data-oplog')) $('data-oplog').textContent = (d.logs || []).join('\n') || '(暂无拨号记录)';
  renderTrafficMini(d.traffic);
}

async function toggleModuleData(on) {
  const m = currentMod(); if (!m) return;
  toast(on ? '正在启动后台 QMI 拨号…' : '正在断开 QMI 连接…');
  const d = await api(on ? '/api/data/on' : '/api/data/off', { method: 'POST', body: JSON.stringify({ module: m.imei }) });
  if (d && d.ok) {
    const refresh = () => loadDashboard().then(() => { if (state.tab === 'cellular') loadCellularPage(); });
    setTimeout(refresh, on ? 2500 : 1200);
    if (on) setTimeout(refresh, 6000);
  } else {
    toast(d?.error || '操作失败', 'err');
    if (state.selectedImei === m.imei && $('data-toggle')) $('data-toggle').checked = !on;
  }
}

async function saveModuleApn() {
  const m = currentMod(); if (!m) return;
  if (_apnImei !== m.imei) return toast('请等当前模块的数据读取完成再设置 APN', 'err');
  const apn = $('data-apn').value.trim();
  const d = await api('/api/data/apn', { method: 'POST', body: JSON.stringify({ module: m.imei, apn }) });
  if (d?.ok && d.saved && d.applied) toast(`[${m.alias}] APN 已保存并下发`, 'ok');
  else toast(`[${m.alias}] ${d?.saved ? 'APN 已保存，未确认生效' : 'APN 保存未确认'} ${d?.error || ''}`, 'err');
}

async function pingModuleData() {
  const m = currentMod(); if (!m) return;
  const target = $('data-ping-target').value.trim();
  $('data-ping-out').innerHTML = '<span class="muted">正在 Ping 测试…</span>';
  const d = await api('/api/data/ping', { method: 'POST', body: JSON.stringify({ module: m.imei, target }) });
  if (d && state.selectedImei === m.imei) {
    $('data-ping-out').innerHTML = `${d.ok ? '<span class="badge ok">通</span>' : '<span class="badge bad">不通</span>'} 目标 ${esc(d.target)} · 延迟 ${d.avg_ms}ms · 丢包 ${d.loss_pct}%`;
  }
}

async function loadDataLog() {
  const m = currentMod(); if (!m) return;
  const d = await api('/api/data/oplog?module=' + encodeURIComponent(m.imei));
  if (d && state.selectedImei === m.imei) $('data-oplog').textContent = (d.logs || []).join('\n') || '(暂无记录)';
}

async function clearDataLog() {
  const m = currentMod(); if (!m) return;
  const d = await api('/api/data/oplog/clear', { method: 'POST', body: JSON.stringify({ module: m.imei }) });
  if (!d?.ok) return toast(d?.error || '清空日志失败', 'err');
  if (state.selectedImei === m.imei) $('data-oplog').textContent = '(已清空)';
}

async function runDataDiagnose() {
  const m = currentMod(); if (!m) return;
  const targetImei = m.imei;
  const btn = $('btn-diag');
  btn.disabled = true;
  btn.textContent = '诊断中…';
  $('diag-checks').innerHTML = `<div class="empty-tip">正在对 <b>${esc(m.alias)}</b> 逐层检测硬件/SIM/信号/注册/APN/IMS/连通性/频段兼容…</div>`;
  $('diag-suggestions').innerHTML = '';
  try {
    const d = await api('/api/data/diagnose', { method: 'POST', body: JSON.stringify({ module: targetImei }) });
    if (state.selectedImei !== targetImei) return;
    if (!Array.isArray(d?.checks) || !d.checks.length) {
      $('diag-checks').textContent = d?.error || '未执行有效检查';
      return;
    }
    const icon = { ok: '✅', warn: '⚠️', fail: '❌' };
    $('diag-checks').innerHTML = (d.checks || []).map((c) => `
      <div class="diag-item">
        <div class="diag-dot">${icon[c.status] || '•'}</div>
        <div>
          <b>${esc(c.step)}：${esc(c.summary)}</b>
          ${c.detail ? `<div class="muted">${esc(c.detail)}</div>` : ''}
        </div>
      </div>`).join('');
    const sugs = [...(d.suggestions || [])];
    if (d.error) sugs.unshift(d.error);
    if (!sugs.length && (!d.ok || d.checks.length !== 8 || d.checks.some(c => c.status !== 'ok'))) {
      sugs.push('诊断未全部通过，请查看各项检查结果');
    }
    $('diag-suggestions').innerHTML = sugs.length
      ? `<div class="banner warn"><b>排查建议：</b><ul>${sugs.map((s) => `<li>${esc(s)}</li>`).join('')}</ul></div>`
      : '<div class="banner info">✅ 所有 8 层关键链路与硬件兼容性检查正常！</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = '🩺 重新诊断';
  }
}

// ==================== AT & USSD ====================
async function sendAt() {
  const m = currentMod(); if (!m) return;
  const cmd = $('at-cmd').value.trim();
  if (!cmd) return;
  $('at-out').textContent = '执行中…';
  const d = await api('/api/at', { method: 'POST', body: JSON.stringify({ module: m.imei, cmd }) });
  if (state.selectedImei === m.imei) $('at-out').textContent = d ? (d.lines || [d.error]).join('\n') : '执行失败';
}

async function sendUssd() {
  const m = currentMod(); if (!m) return;
  const code = $('ussd-code').value.trim();
  if (!code) return;
  $('ussd-out').textContent = '发送中…';
  const d = await api('/api/ussd', { method: 'POST', body: JSON.stringify({ module: m.imei, code }) });
  if (state.selectedImei === m.imei) $('ussd-out').textContent = d && d.ok ? d.response : '❌ ' + (d?.error || '失败');
}

async function cancelUssd() {
  const m = currentMod(); if (!m) return;
  const d = await api('/api/ussd/cancel', { method: 'POST', body: JSON.stringify({ module: m.imei }) });
  if (state.selectedImei === m.imei) $('ussd-out').textContent = d?.ok ? '已取消 USSD 会话' : (d?.error || '取消 USSD 失败');
}

function toggleAtCheat() {
  const box = $('at-cheat-box');
  box.classList.toggle('hidden');
  if (!box.classList.contains('hidden')) loadAtdoc();
}

async function loadAtdoc() {
  const q = $('atdoc-q').value.trim();
  const d = await api('/api/atdoc?q=' + encodeURIComponent(q));
  if (!d) return;
  $('atdoc-list').innerHTML = `<table><tr><th>指令</th><th>说明</th><th>示例</th></tr>${
    (d.commands || []).slice(0, 30).map((c) => `<tr><td><code>${esc(c.cmd)}</code></td><td>${esc(c.desc)}</td><td><code>${esc(c.example)}</code></td></tr>`).join('')
  }</table>`;
}

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(2)} MB`;
  return `${(n / 1073741824).toFixed(2)} GB`;
}

// ==================== 3.5 Cellular Network (Left List + Right Detail, Unified Style) ====================
async function loadCellularPage() {
  const listEl = $('cell-list');
  if (!state.modules.length) {
    if (listEl) listEl.innerHTML = '<div class="empty-tip">暂未发现 4G 模块</div>';
    $('cell-empty')?.classList.remove('hidden');
    $('cell-content')?.classList.add('hidden');
    return;
  }
  if (!state.selectedImei || !currentMod()) {
    setSelectedModule(state.modules[0].imei);
  }
  if (listEl) {
    listEl.innerHTML = state.modules.map((m) => {
      const conn = !!m.data?.connected;
      const isEg = !!m.is_egress;
      return `
        <div class="list-item ${m.imei === state.selectedImei ? 'active' : ''} ${isEg ? 'egress-active' : ''}" onclick="selectCellularMod('${esc(m.imei)}')">
          <div>
            <div class="title">${esc(m.alias)} ${isEg ? '<span class="badge ok xs">📡 出口</span>' : ''}</div>
            <div class="sub">${esc(m.wwan_iface || 'wwan0')} · ${conn ? esc(m.data.ipv4 || 'IPv6') : '未连接'}</div>
          </div>
          <span class="badge ${conn ? 'ok' : 'ghost'}">${conn ? '已连接' : '未连'}</span>
        </div>`;
    }).join('');
  }
  $('cell-empty')?.classList.add('hidden');
  $('cell-content')?.classList.remove('hidden');

  const m = currentMod();
  if ($('cell-card-title') && m) {
    $('cell-card-title').textContent = `${m.alias} · QMI 蜂窝数据 (${m.wwan_iface || 'wwan0'})`;
  }
  $('egress-test-out').innerHTML = '';
  await loadModuleData();
  await loadCellularEgress();
}

function selectCellularMod(imei) {
  setSelectedModule(imei);
  loadCellularPage();
}

function jumpToCurrentDiag() {
  const m = currentMod();
  if (m) jumpToModule(m.imei, 'diag');
}

async function loadCellularEgress() {
  const m = currentMod();
  if (!m) return;
  const d = await api('/api/data/egress');
  if (!d || !d.ok) return;

  const isThisEgress = !!(d.notify_via_cellular && d.active_egress && d.active_egress.imei === m.imei);
  const conn = !!$('data-toggle')?.checked;
  const tog = $('egress-toggle');
  const badge = $('egress-status-badge');
  const card = $('cell-egress-card');
  const qmiCard = $('cell-qmi-card');
  const testBtn = $('btn-egress-test');

  if (tog) {
    tog.checked = isThisEgress;
    tog.disabled = !conn && !isThisEgress;
  }
  if (testBtn) testBtn.disabled = !conn;
  card?.classList.toggle('egress-active', isThisEgress);
  qmiCard?.classList.toggle('egress-active', isThisEgress);

  if (badge) {
    if (isThisEgress) {
      badge.innerHTML = `<span class="badge ok">已生效 · 经 ${esc(d.active_egress.iface)} (${esc(d.active_egress.ipv4)})</span>`;
    } else if (!conn) {
      badge.innerHTML = '<span class="muted">请先开启左侧「QMI 蜂窝数据」后再启用</span>';
    } else if (d.active_egress) {
      badge.innerHTML = `<span class="muted">当前出口为 ${esc(d.active_egress.alias)}（打开开关可切换至本模块）</span>`;
    } else {
      badge.innerHTML = '<span class="muted">未启用（当前走系统默认网络）</span>';
    }
  }
}

async function toggleCellularEgress(enable) {
  const m = currentMod();
  if (!m) return;
  const d = await api('/api/data/egress', {
    method: 'POST',
    body: JSON.stringify({ notify_via_cellular: enable, notify_module: enable ? m.imei : '' }),
  });
  if (d && d.ok) {
    toast(d.msg || (enable ? '已设为机器人推送出口' : '已关闭推送出口'), 'ok');
    await loadDashboard();
    await loadCellularPage();
  } else {
    toast(d?.error || '操作失败', 'err');
    if ($('egress-toggle')) $('egress-toggle').checked = !enable;
  }
}

async function testCellularEgress() {
  const m = currentMod();
  if (!m) return;
  const btn = $('btn-egress-test');
  const out = $('egress-test-out');
  if (btn) { btn.disabled = true; btn.textContent = '测试中…'; }
  out.innerHTML = '<span class="muted">正在通过本模块独立 4G 出口检测 QQ / Bark / Telegram 连通性…</span>';
  try {
    const d = await api('/api/data/egress/test', { method: 'POST', body: JSON.stringify({ module: m.imei }) });
    if (!d || !d.results) {
      out.innerHTML = `<span class="badge bad">失败</span> ${esc(d?.error || '测试异常')}`;
      return;
    }
    out.innerHTML = d.results.map((r) => {
      const b = r.ok
        ? '<span class="badge ok xs">通</span>'
        : (r.optional ? '<span class="badge warn xs">受限(国内卡正常)</span>' : '<span class="badge bad xs">不通</span>');
      return `<div style="margin-top:4px">${b} <b>${esc(r.name)}</b> <span class="muted">${esc(r.detail)}</span></div>`;
    }).join('');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🚀 测试出口连通性'; }
  }
}

function renderTrafficMini(tr) {
  if (!tr) return;
  if ($('tm-last-lbl')) $('tm-last-lbl').textContent = tr.last_active ? '本次拨号已用' : '上次拨号消耗';
  if ($('tm-last-val')) $('tm-last-val').textContent = `${fmtBytes(tr.last_total)} (↑${fmtBytes(tr.last_tx)} / ↓${fmtBytes(tr.last_rx)})`;
  if ($('tm-month-val')) $('tm-month-val').textContent = `${fmtBytes(tr.month_total)} (${tr.month || ''})`;
}

const TRAFFIC_PAGE_SIZE = 20;

function renderTrafficPagedTable(tabKey) {
  const data = state.trafficData || {};
  const list = data[tabKey] || [];
  const box = $('traffic-tab-' + tabKey);
  if (!box) return;
  if (!list.length) {
    const emptyMap = { sessions: '暂无拨号流量记录', daily: '暂无按天统计记录', monthly: '暂无月度汇总记录' };
    box.innerHTML = `<div class="empty-tip">${emptyMap[tabKey] || '暂无记录'}</div>`;
    return;
  }
  const totalPages = Math.max(1, Math.ceil(list.length / TRAFFIC_PAGE_SIZE));
  const curPage = Math.min(totalPages, Math.max(1, (state.trafficPages?.[tabKey]) || 1));
  if (!state.trafficPages) state.trafficPages = {};
  state.trafficPages[tabKey] = curPage;
  const start = (curPage - 1) * TRAFFIC_PAGE_SIZE;
  const pageItems = list.slice(start, start + TRAFFIC_PAGE_SIZE);

  let tbl = '';
  if (tabKey === 'sessions') {
    tbl = `<table><tr><th>开始时间</th><th>状态/结束</th><th>网卡</th><th>上行</th><th>下行</th><th>合计</th></tr>${pageItems.map((s) => `
      <tr>
        <td>${esc(s.started_at)}</td>
        <td>${s.active ? '<span class="badge ok xs">在线中</span>' : esc(s.ended_at || '-')}</td>
        <td class="muted">${esc(s.iface)}</td>
        <td>${fmtBytes(s.tx_bytes)}</td>
        <td>${fmtBytes(s.rx_bytes)}</td>
        <td><b>${fmtBytes(s.total_bytes)}</b></td>
      </tr>`).join('')}</table>`;
  } else if (tabKey === 'daily') {
    tbl = `<table><tr><th>日期</th><th>拨号次数</th><th>上行</th><th>下行</th><th>当日合计</th></tr>${pageItems.map((x) => `
      <tr>
        <td><b>${esc(x.date)}</b></td>
        <td>${x.sessions} 次</td>
        <td>${fmtBytes(x.tx_bytes)}</td>
        <td>${fmtBytes(x.rx_bytes)}</td>
        <td><b>${fmtBytes(x.total_bytes)}</b></td>
      </tr>`).join('')}</table>`;
  } else {
    tbl = `<table><tr><th>月份</th><th>拨号次数</th><th>上行</th><th>下行</th><th>月度总计</th></tr>${pageItems.map((x) => `
      <tr>
        <td><b>${esc(x.month)}</b></td>
        <td>${x.sessions} 次</td>
        <td>${fmtBytes(x.tx_bytes)}</td>
        <td>${fmtBytes(x.rx_bytes)}</td>
        <td><b>${fmtBytes(x.total_bytes)}</b></td>
      </tr>`).join('')}</table>`;
  }

  const pager = totalPages > 1
    ? `<div class="pager-bar">
        <span class="muted">共 ${list.length} 条 · 第 ${curPage} / ${totalPages} 页</span>
        <div class="row">
          <button class="btn ghost sm" ${curPage <= 1 ? 'disabled' : ''} onclick="goTrafficPage('${tabKey}', ${curPage - 1})">上一页</button>
          <button class="btn ghost sm" ${curPage >= totalPages ? 'disabled' : ''} onclick="goTrafficPage('${tabKey}', ${curPage + 1})">下一页</button>
        </div>
      </div>`
    : `<div class="pager-bar"><span class="muted">共 ${list.length} 条记录</span></div>`;
  box.innerHTML = tbl + pager;
}

function goTrafficPage(tabKey, page) {
  if (!state.trafficPages) state.trafficPages = {};
  state.trafficPages[tabKey] = page;
  renderTrafficPagedTable(tabKey);
}

async function openTrafficModal(explicitImei = '', explicitAlias = '') {
  const m = explicitImei ? state.modules.find((x) => x.imei === explicitImei) : currentMod();
  const imei = explicitImei || m?.imei;
  const alias = explicitAlias || m?.alias || imei?.slice(-4) || '';
  if (!imei) return;
  state.trafficModalImei = imei;
  state.trafficModalAlias = alias;
  state.trafficPages = { sessions: 1, daily: 1, monthly: 1 };
  $('traffic-modal-title').textContent = `📊 ${alias} · 蜂窝流量明细`;
  $('modal-traffic').classList.remove('hidden');
  $('traffic-tab-sessions').innerHTML = '<div class="muted">加载中…</div>';
  if ($('traffic-tab-daily')) $('traffic-tab-daily').innerHTML = '<div class="muted">加载中…</div>';
  $('traffic-tab-monthly').innerHTML = '<div class="muted">加载中…</div>';
  const d = await api('/api/data/traffic?module=' + encodeURIComponent(imei));
  if (!d || !d.ok) return;
  state.trafficData = d;
  renderTrafficMini(d.summary);
  renderTrafficPagedTable('sessions');
  renderTrafficPagedTable('daily');
  renderTrafficPagedTable('monthly');
}

async function clearTrafficHistory() {
  const imei = state.trafficModalImei;
  if (!imei) return;
  if (!confirm(`确认清空模块「${state.trafficModalAlias || imei}」的所有历史流量统计记录？`)) return;
  const d = await api('/api/data/traffic/clear', { method: 'POST', body: JSON.stringify({ module: imei }) });
  if (d && d.ok) {
    toast('已清空该模块的流量统计记录', 'ok');
    openTrafficModal(imei, state.trafficModalAlias);
    if (state.tab === 'cellular') loadModuleData();
    if (state.tab === 'failover') loadFailoverPage();
  } else {
    toast(d?.error || '清空失败', 'err');
  }
}

function switchTrafficTab(sub, btn) {
  document.querySelectorAll('#traffic-subtabs button').forEach((b) => b.classList.toggle('active', b === btn));
  $('traffic-tab-sessions').classList.toggle('hidden', sub !== 'sessions');
  $('traffic-tab-daily')?.classList.toggle('hidden', sub !== 'daily');
  $('traffic-tab-monthly').classList.toggle('hidden', sub !== 'monthly');
}

// ==================== 4. Multi-Bot Notifications ====================
const BOT_TYPE_LABELS = {
  qq: '🐧 QQ 机器人',
  telegram: '✈️ Telegram Bot',
  bark: '🍎 Bark (iOS)',
  wecom: '💼 企业微信群机器人',
  dingtalk: '🔔 钉钉群机器人',
  feishu: '🐦 飞书群机器人',
  webhook: '🔗 Webhook (通用)',
};

const BOT_GUIDES = {
  qq: {
    tag: '🌟 国内双向指令首选 · 无需公网域名/端口（内置 WebSocket 主动外连）',
    links: [
      ['🔗 打开 QQ 开放平台 (q.qq.com)', 'https://q.qq.com'],
      ['📘 官方文档', 'https://bot.q.qq.com/wiki/'],
    ],
    steps: [
      {
        title: '创建机器人拿凭证',
        desc: '登录 q.qq.com 注册开发者 → 创建「机器人」→ 在「开发管理」复制 AppID 与重置生成 AppSecret。',
        mock: '🏢 q.qq.com → 机器人 → 开发管理<br>复制 <code>AppID</code> + <code>AppSecret</code>',
      },
      {
        title: '配 IP 白名单与沙箱',
        desc: '在「开发管理 → IP 白名单」填入本机出口公网 IP；在「沙箱配置」添加你的个人 QQ 号并扫码加机器人好友。',
        mock: '🛡️ IP白名单：<code>必填出口公网IP</code><br>👤 沙箱配置：添加你的 QQ 号并扫码私聊',
      },
      {
        title: '两步法自动抓 OpenID',
        desc: '先只填 AppID + AppSecret 点保存 → 用手机 QQ 给机器人发句「你好」→ 点编辑「🔍 查看已抓到的 OpenID」一键填入！',
        mock: '📱 QQ私聊发 <code>你好</code> → 弹窗点 <code>🔍 抓 OpenID</code> → 一键填入保存',
      },
    ],
    tip: '⚠️ <b>最常见踩坑</b>：① OpenID 不是你的 QQ 号，必须按第 ③ 步自动抓取；② QQ 开放平台强制校验 <b>IP 白名单</b>，若你开启了 4G 蜂窝出口或家庭宽带重拨换了公网 IP，需同步更新白名单（不想维护 IP 白名单可改用企业微信/钉钉/飞书/Bark）。',
  },
  telegram: {
    tag: '🌍 海外网络/国际漫游 eSIM 首选 · 支持完整 /sms /send /switch 双向指令',
    links: [
      ['🤖 打开 @BotFather 创建机器人', 'https://t.me/BotFather'],
      ['🆔 打开 @userinfobot 查 ID', 'https://t.me/userinfobot'],
    ],
    steps: [
      {
        title: '找 @BotFather 建机器人',
        desc: '在 Telegram 打开 @BotFather 发送 /newbot，按提示输入名称与 _bot 结尾的用户名，获得 Bot Token。',
        mock: '✈️ @BotFather → 发 <code>/newbot</code><br>获得 <code>12345678:AAF...</code>',
      },
      {
        title: '点开新机器人按 Start',
        desc: '点击 @BotFather 回复里的 t.me/你的机器人 链接，点击底部 Start（未点 Start 前 TG 禁止机器人主动发消息）。',
        mock: '👆 打开你的新机器人对话框<br>点击底部 <code>Start / 开始</code>',
      },
      {
        title: '一键自动获取 Chat ID',
        desc: '将 Token 粘贴到本系统弹窗 → 点击「🔍 自动获取 Chat ID」即可直接识别你的账号并填入！',
        mock: '🔍 粘贴 Token → 点 <code>自动获取 Chat ID</code> → 点测试收到推送即完成',
      },
    ],
    tip: '💡 <b>国内网络提示</b>：国内宽带或国内 SIM 卡直连 <code>api.telegram.org</code> 通常受阻；若宿主机无代理，可在「🌐 蜂窝网络」开启一张海外漫游 eSIM（如 Eskimo/giffgaff/DITO）并打开「📡 推送出口」，Telegram 即可走 4G 独立出口稳定双向收发！',
  },
  bark: {
    tag: '🍎 iPhone / iPad 苹果生态极简首选 · 零注册、免白名单、30 秒搞定',
    links: [
      ['📲 App Store 下载 Bark', 'https://apps.apple.com/cn/app/bark-customed-notifications/id1403753865'],
      ['📘 Bark 官网与自建服务端指南', 'https://bark.day.app'],
    ],
    steps: [
      {
        title: 'iPhone 安装打开 Bark',
        desc: '在 App Store 搜索安装免费的「Bark」，首次打开允许通知权限。',
        mock: '📱 iPhone 安装打开 <code>Bark</code><br>点击「允许发送通知」',
      },
      {
        title: '复制首页测试链接或 Key',
        desc: 'App 首页第一行会显示专属链接 https://api.day.app/你的Key/...，直接点击复制整条链接即可。',
        mock: 'https://api.day.app/<code>AbCdEfGh123</code>/内容<br>↑ 直接整条复制即可！',
      },
      {
        title: '粘贴自动识别并测试',
        desc: '粘贴到本系统 Bark Key 输入框，系统会自动拆解出 Device Key 与服务器地址，点测试秒推到锁屏！',
        mock: '✨ 粘贴整条 URL → 自动拆出 <code>Key</code> 与 <code>Server</code>',
      },
    ],
    tip: '💡 <b>隐私进阶</b>：Bark 默认走作者公益苹果 APNs 网关 <code>https://api.day.app</code>（国内直连极快、免 IP 白名单）；如对隐私要求极高，也可按官网文档用 Docker 自建 Bark Server 后修改服务器地址。',
  },
  wecom: {
    tag: '💼 国内微信生态最省心方案 · 免 IP 白名单、普通个人微信也能在电脑/手机收消息',
    links: [
      ['🏢 企业微信官网注册/下载', 'https://work.weixin.qq.com'],
    ],
    steps: [
      {
        title: '电脑端建一个内部群',
        desc: '用企业微信电脑客户端新建一个群聊（无需企业认证，个人免费注册个团队即可建满 3 人小群，建完可踢回 1 人自用）。',
        mock: '💻 企微电脑端 → 新建内部群聊<br>（无需企业认证，个人免费可用）',
      },
      {
        title: '右上角添加群机器人',
        desc: '点击群聊右上角「···」→「添加群机器人」→「新建一个机器人」，起个名字如「短信网关」。',
        mock: '⚙️ 群右上角 <code>···</code> → <code>添加群机器人</code> → 新建',
      },
      {
        title: '复制 Webhook 地址填入',
        desc: '复制生成的 https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=... 填入下方即可！',
        mock: '🔗 复制 <code>https://qyapi.weixin.qq.com/...</code> 粘贴即用',
      },
    ],
    tip: '✅ <b>优势</b>：国内网络 100% 秒达、<b>完全不需要配置 IP 白名单</b>（4G 动态 IP 随便切换都不受影响）！注意：企业微信官方仅在<b>内部群</b>提供群机器人入口（外部互通微信群无此菜单）。',
  },
  dingtalk: {
    tag: '🔔 国内免白名单稳定直推 · 原生支持 SEC 加签安全校验（无需凑关键词）',
    links: [
      ['🔔 钉钉电脑端下载', 'https://www.dingtalk.com'],
      ['📘 钉钉自定义机器人官方文档', 'https://open.dingtalk.com/document/robots/custom-robot-access'],
    ],
    steps: [
      {
        title: '打开钉钉群智能群助手',
        desc: '在钉钉电脑客户端打开任意你自己的群 → 右上角「群设置」→「机器人 / 智能群助手」→「添加机器人」。',
        mock: '💻 钉钉群设置 → <code>机器人</code> → 添加 → 选择 <code>自定义</code>',
      },
      {
        title: '安全设置勾选「加签」',
        desc: '在安全设置中强烈推荐勾选「加签」，复制以 SEC 开头的加签密钥（这样无需担心短信不含关键词被拒收）。',
        mock: '🔐 安全设置勾选 <code>加签</code><br>复制 <code>SEC...</code> 密钥',
      },
      {
        title: '复制 Webhook 与密钥',
        desc: '点击完成后复制 Webhook 地址（oapi.dingtalk.com/...）和 SEC 密钥一并填入本系统，点测试即通！',
        mock: '🔗 填入 <code>Webhook URL</code> + <code>SEC加签密钥</code>',
      },
    ],
    tip: '💡 <b>防拒收贴士</b>：钉钉强制要求至少选一种安全设置——强烈建议选<b>「加签（SEC...）」</b>（本系统已内置官方 HMAC-SHA256 自动签名），比「自定义关键词」或「IP 地址段」省心百倍！',
  },
  feishu: {
    tag: '🐦 飞书 / Lark 极简群推送 · 免白名单、原生支持 HMAC 签名校验',
    links: [
      ['🐦 飞书官网', 'https://www.feishu.cn'],
      ['📘 飞书自定义机器人指南', 'https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot'],
    ],
    steps: [
      {
        title: '飞书群添加自定义机器人',
        desc: '在飞书电脑端打开目标群组 → 右上角「··· 设置」→「群机器人」→「添加机器人」→ 选择「自定义机器人」。',
        mock: '💻 飞书群设置 → <code>群机器人</code> → <code>自定义机器人</code>',
      },
      {
        title: '复制 Webhook 与可选签名',
        desc: '复制 open.feishu.cn/open-apis/bot/v2/hook/... 地址；如需安全加固可勾选「签名校验」并复制密钥。',
        mock: '🔗 复制 <code>.../bot/v2/hook/xxx</code><br>🔐 可选复制 <code>签名校验密钥</code>',
      },
      {
        title: '粘贴测试一键保存',
        desc: '填入本系统弹窗（若未勾签名校验，密钥留空即可），点击「🧪 先测试一下」立刻在飞书群收到通知！',
        mock: '🧪 点击 <code>先测试一下</code> → 飞书群秒收通知',
      },
    ],
    tip: '✅ <b>兼容国际版 Lark</b>：无论是国内飞书（<code>open.feishu.cn</code>）还是海外 Lark（<code>open.larksuite.com</code>）的自定义机器人链接均可直接使用。',
  },
  webhook: {
    tag: '🔗 开发者万能自定义接口 · 轻松对接 HomeAssistant / n8n / 自建脚本',
    links: [],
    steps: [
      {
        title: '准备 HTTP(S) 接收地址',
        desc: '提供任意可接收 HTTP POST (application/json) 请求的 URL（内网或公网地址均可）。',
        mock: 'POST <code>https://your-host/hook</code><br>Content-Type: <code>application/json</code>',
      },
      {
        title: '配置可选签名头验证',
        desc: '填写 Secret 后，每次请求会自动携带请求头 X-SCC-Secret: <你的Secret> 供接收端验签。',
        mock: 'Header: <code>X-SCC-Secret: your-key</code>',
      },
      {
        title: '按标准 JSON 字段解析',
        desc: '返回 HTTP 2xx 即视为投递成功；失败会自动进入转发队列指数退避重试。',
        mock: '<code>{"title":"...","body":"...","sender":"10086","sim_label":"..."}</code>',
      },
    ],
    tip: '📦 <b>完整 JSON 载荷字段</b>：<code>{"title": "📩 短信 [主卡]", "body": "...", "source": "scc-plus", "type": "sms", "sender": "10086", "sim_label": "138...", "imsi": "460...", "module_id": "866...", "time": "2026-..."}</code>。',
  },
};

function openBotGuideModal(initialTab = 'qq') {
  const t = BOT_GUIDES[initialTab] ? initialTab : 'qq';
  switchBotGuideTab(t);
  $('modal-bot-guide').classList.remove('hidden');
}

function switchBotGuideTab(tabKey) {
  const g = BOT_GUIDES[tabKey] || BOT_GUIDES.qq;
  document.querySelectorAll('#bot-guide-tabs button').forEach((b) => {
    b.classList.toggle('active', b.dataset.gtab === tabKey);
  });
  const linksHtml = (g.links || []).length
    ? `<div class="guide-links">${g.links.map(([lbl, url]) => `<a class="guide-link-btn" href="${esc(url)}" target="_blank" rel="noopener">${esc(lbl)} ↗</a>`).join('')}</div>`
    : '';
  const stepsHtml = g.steps.map((s, idx) => `
    <div class="guide-step">
      <div class="guide-step-head"><span class="guide-step-num">${idx + 1}</span><span>${esc(s.title)}</span></div>
      <div class="muted" style="line-height:1.5">${esc(s.desc)}</div>
      <div class="guide-mock">${s.mock}</div>
    </div>`).join('');

  $('bot-guide-body').innerHTML = `
    <div class="row" style="justify-content:space-between">
      <span class="badge info">${esc(g.tag)}</span>
      ${linksHtml}
    </div>
    <div class="guide-flow">${stepsHtml}</div>
    <div class="guide-tip">${g.tip}</div>
    <div class="guide-foot">
      <span class="muted">支持同一渠道创建多个实例，并可按 4G 模块独立勾选转发范围</span>
      <button type="button" class="btn primary" onclick="closeModal('modal-bot-guide');openBotModal('', '${esc(tabKey)}')">＋ 立即配置 ${esc(BOT_TYPE_LABELS[tabKey] || tabKey)}</button>
    </div>
  `;
}

// 点击空白处自动收起已展开的转发模块下拉框
document.addEventListener('click', (e) => {
  document.querySelectorAll('details.scope-dd[open]').forEach((dd) => {
    if (!dd.contains(e.target)) dd.removeAttribute('open');
  });
});

function scopeSummaryText(checkedImeis) {
  if (!checkedImeis.length) return '全部模块';
  const names = checkedImeis.map((id) => {
    const hit = state.modules.find((m) => m.imei === id);
    return hit ? hit.alias : id + '（已离线）';
  });
  return `仅 ${names.join(' / ')}`;
}

function buildScopeDropdownHtml(scopeIds, { cid = '', block = false } = {}) {
  const isAll = !Array.isArray(scopeIds) || scopeIds.length === 0;
  const effectiveSet = new Set(isAll ? state.modules.map(m => m.imei) : scopeIds);
  const modules = state.modules.slice();
  for (const id of effectiveSet) {
    if (!modules.some(m => m.imei === id)) modules.push({ imei: id, alias: id + '（已离线）' });
  }
  const summaryTxt = scopeSummaryText(isAll ? [] : Array.from(effectiveSet));
  const cidAttr = cid ? `data-cid="${esc(cid)}"` : '';
  return `
    <details class="scope-dd ${block ? 'scope-dd-block' : ''}" ${cidAttr}>
      <summary title="点击勾选/取消转发来源模块"><span>📡 <span data-scope-summary>${esc(summaryTxt)}</span></span> <span>▾</span></summary>
      <div class="scope-dd-menu" onclick="event.stopPropagation()">
        <label class="check-row scope-dd-all">
          <input type="checkbox" data-scope-all ${isAll ? 'checked' : ''} onchange="onScopeSelectAll(this)">
          <span>全选（全部模块）</span>
        </label>
        ${modules.map((m) => `
          <label class="check-row" style="margin:4px 0">
            <input type="checkbox" data-scope-item value="${esc(m.imei)}" ${effectiveSet.has(m.imei) ? 'checked' : ''} onchange="onScopeItemChange(this)">
            <span>${esc(m.alias)}${block ? ` <span class="muted">(${esc(m.sim_number || m.carrier || m.imei.slice(-4))})</span>` : ''}</span>
          </label>`).join('')}
      </div>
    </details>`;
}

function _syncScopeDropdown(ddEl) {
  const items = Array.from(ddEl.querySelectorAll('input[data-scope-item]'));
  const checked = items.filter((el) => el.checked).map((el) => el.value);
  const allCb = ddEl.querySelector('input[data-scope-all]');
  // Only the dedicated all-modules control includes future modules.
  const isAll = allCb?.checked === true && checked.length === items.length;
  if (!isAll && !checked.length) return null;
  const scope = isAll ? [] : checked;
  const sumEl = ddEl.querySelector('[data-scope-summary]');
  if (sumEl) sumEl.textContent = scopeSummaryText(scope);
  return scope;
}

async function _persistScopeIfInline(ddEl, scope) {
  const cid = ddEl.dataset.cid;
  if (!cid || scope === null) return;
  const inputs = ddEl.querySelectorAll('input');
  inputs.forEach(el => { el.disabled = true; });
  const d = await api(`/api/notify/channels/${encodeURIComponent(cid)}/toggle`, {
    method: 'POST',
    body: JSON.stringify({ scope }),
  });
  inputs.forEach(el => { el.disabled = false; });
  if (d && d.ok) {
    const ch = state.channels.find((x) => x.id === cid);
    if (ch) ch.scope = scope;
    toast(scope.length ? '已更新该机器人转发模块' : '已设为转发全部模块', 'ok');
  } else {
    toast('更新失败: ' + (d?.error || ''), 'err');
    loadBotChannels();
  }
}

function onScopeSelectAll(allCb) {
  const ddEl = allCb.closest('details.scope-dd');
  if (!ddEl) return;
  const items = ddEl.querySelectorAll('input[data-scope-item]');
  if (!allCb.checked && !items.length) {
    allCb.checked = true;
    toast('暂无可选模块，如需暂停转发请关闭开关', 'warn');
    return;
  }
  if (allCb.checked) items.forEach(el => { el.checked = true; });
  const scope = _syncScopeDropdown(ddEl);
  _persistScopeIfInline(ddEl, scope);
}

function onScopeItemChange(itemCb) {
  const ddEl = itemCb.closest('details.scope-dd');
  if (!ddEl) return;
  const checkedCount = ddEl.querySelectorAll('input[data-scope-item]:checked').length;
  if (checkedCount === 0) {
    // 方案 A：至少保留 1 个模块
    itemCb.checked = true;
    toast('至少保留 1 个模块，如需暂停推送请关闭右上角开关', 'warn');
    return;
  }
  ddEl.querySelector('input[data-scope-all]').checked = false;
  const scope = _syncScopeDropdown(ddEl);
  _persistScopeIfInline(ddEl, scope);
}

async function loadBotChannels() {
  const d = await api('/api/notify/channels');
  if (!d || !d.ok) return;
  state.channels = d.channels || [];
  const box = $('bot-list');
  if (!state.channels.length) {
    box.innerHTML = '<div class="card empty-tip">尚未添加任何推送机器人。点击右上角「＋ 添加机器人 / 渠道」，支持同一平台添加多个机器人！</div>';
    return;
  }
  box.innerHTML = state.channels.map((ch) => {
    const c = ch.config || {};
    const supportsCmd = ch.type === 'telegram' || ch.type === 'qq';
    let summary = '';
    if (ch.type === 'telegram') summary = `Chat ID: ${c.chat_id || '未填'}`;
    else if (ch.type === 'qq') summary = `AppID: ${c.app_id || '未填'} · OpenID: ${c.openid ? c.openid.slice(0, 10) + '…' : '未填'}`;
    else if (ch.type === 'bark') summary = `Key: ${c.key ? c.key.slice(0, 8) + '…' : '未填'} · ${c.server || 'api.day.app'}`;
    else if (ch.type === 'wecom') summary = c.url ? '企微群 Webhook 已配置' : '未填 Webhook';
    else if (ch.type === 'dingtalk') summary = `${c.url ? '钉钉 Webhook' : '未填'}${c.secret ? ' · 已加签' : ''}`;
    else if (ch.type === 'feishu') summary = `${c.url ? '飞书 Webhook' : '未填'}${c.secret ? ' · 已验签' : ''}`;
    else if (ch.type === 'webhook') summary = c.url || '未填 URL';

    const scopeDropdown = buildScopeDropdownHtml(ch.scope, { cid: ch.id, block: false });

    return `
      <div class="card mod-card">
        <div class="card-head">
          <div style="min-width:0">
            <b>${esc(ch.name)}</b>
            <div class="muted">${BOT_TYPE_LABELS[ch.type] || esc(ch.type)}</div>
          </div>
          <label class="ios-switch" title="启用/停用">
            <input type="checkbox" ${ch.enabled ? 'checked' : ''} onchange="toggleBotChannel('${esc(ch.id)}','enabled',this.checked)">
            <span class="slider"></span>
          </label>
        </div>
        <div class="muted mb-12" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${esc(summary)}">${esc(summary)}</div>
        <div class="row mb-12">
          ${ch.enabled ? '<span class="badge ok">推送已开启</span>' : '<span class="badge warn">已停用</span>'}
          ${scopeDropdown}
          ${supportsCmd ? (ch.allow_commands ? '<span class="badge info">指令: 开</span>' : '<span class="badge warn">仅单向</span>') : ''}
        </div>
        <div class="mod-actions cols-3">
          <button class="btn ghost sm" onclick="testBotChannel('${esc(ch.id)}')">🚀 测试</button>
          <button class="btn ghost sm" onclick="openBotModal('${esc(ch.id)}')">✏️ 编辑</button>
          <button class="btn danger sm" onclick="deleteBotChannel('${esc(ch.id)}')">🗑️ 删除</button>
        </div>
      </div>`;
  }).join('');
}

function openBotModal(cid, presetType = '') {
  const ch = cid ? state.channels.find((x) => x.id === cid) : null;
  $('bot-modal-title').textContent = ch ? '编辑推送机器人 / 渠道' : '添加推送机器人 / 渠道';
  $('bot-id').value = ch ? ch.id : '';
  $('bot-type').value = ch ? ch.type : (presetType || 'qq');
  $('bot-type').disabled = !!ch;
  $('bot-name').value = ch ? ch.name : '';
  $('bot-enabled').checked = ch ? !!ch.enabled : true;
  $('bot-allow-cmd').checked = ch ? !!ch.allow_commands : true;
  const inlineGuide = $('bot-inline-guide');
  if (inlineGuide) {
    if (!ch) inlineGuide.setAttribute('open', '');
    else inlineGuide.removeAttribute('open');
  }
  const scopeBox = $('bot-scope-list');
  if (scopeBox) {
    scopeBox.innerHTML = buildScopeDropdownHtml(ch?.scope, { block: true });
  }
  renderBotFields(ch ? ch.config : {});
  $('modal-bot').classList.remove('hidden');
}

function renderBotFields(cfg = {}) {
  const t = $('bot-type').value;
  $('bot-cmd-row').classList.toggle('hidden', !(t === 'telegram' || t === 'qq'));

  // Sync dynamic inline guide inside modal
  const g = BOT_GUIDES[t] || BOT_GUIDES.qq;
  if ($('bot-inline-guide-title')) {
    $('bot-inline-guide-title').textContent = `💡 ${BOT_TYPE_LABELS[t] || t} · 3 步快速开通指引`;
  }
  if ($('bot-inline-guide-body')) {
    const lnk = (g.links || []).map(([lbl, url]) => `<a href="${esc(url)}" target="_blank" rel="noopener" style="color:var(--primary);font-weight:600;margin-right:10px">${esc(lbl)} ↗</a>`).join('');
    $('bot-inline-guide-body').innerHTML = `
      ${lnk ? `<div style="margin-bottom:4px">${lnk}</div>` : ''}
      <ol>${g.steps.map((s) => `<li><b>${esc(s.title)}</b>：${esc(s.desc)}</li>`).join('')}</ol>
      <div class="muted">${g.tip}</div>
    `;
  }

  const fieldsMap = {
    telegram: [
      ['bot_token', 'Bot Token (从 @BotFather 获取)', '123456:ABC-DEF...'],
      ['chat_id', '管理员 Chat ID（填好 Token 给机器人发 /start 后可点下方自动获取）', '如 123456789'],
    ],
    qq: [
      ['app_id', '机器人 AppID', '如 102030405'],
      ['app_secret', '机器人 AppSecret', '在 q.qq.com 开发管理中重置获取'],
      ['openid', '接收者 OpenID（先只填上面两项保存，用 QQ 给机器人发条消息即可抓取）', '非 QQ 号，点下方按钮自动抓'],
    ],
    bark: [
      ['key', 'Bark Device Key（支持直接粘贴整条 https://api.day.app/xxx/... 链接自动识别）', '粘贴整条 Bark 链接或 Device Key'],
      ['server', 'Bark 服务器地址', 'https://api.day.app'],
    ],
    wecom: [
      ['url', '企业微信群机器人 Webhook 地址（或直接填 key）', 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...'],
    ],
    dingtalk: [
      ['url', '钉钉群自定义机器人 Webhook 地址', 'https://oapi.dingtalk.com/robot/send?access_token=...'],
      ['secret', '加签密钥 SEC...（推荐在钉钉安全设置勾选「加签」后填入，留空则不加签）', 'SEC...'],
    ],
    feishu: [
      ['url', '飞书 / Lark 自定义机器人 Webhook 地址', 'https://open.feishu.cn/open-apis/bot/v2/hook/...'],
      ['secret', '签名校验密钥（可选，若飞书勾选了签名校验请填入）', '可选'],
    ],
    webhook: [
      ['url', 'Webhook URL (HTTP POST JSON)', 'https://...'],
      ['secret', 'Secret (可选，请求头 X-SCC-Secret)', ''],
    ],
  };
  const fields = fieldsMap[t] || [];
  let html = fields.map(([k, lbl, ph]) => `
    <div class="field">
      <label>${lbl}</label>
      <input data-bf="${k}" value="${esc(cfg[k] ?? (k === 'server' ? 'https://api.day.app' : ''))}" placeholder="${ph}" ${t === 'bark' && k === 'key' ? 'oninput="onBarkKeyPaste(this)"' : ''}>
    </div>`).join('');

  if (t === 'qq') {
    html += `
      <div class="row mb-12">
        <button type="button" class="btn ghost sm" onclick="loadQQOpenidsModal()">🔍 查看已抓到的 OpenID</button>
        <button type="button" class="btn ghost sm" onclick="checkBotEgressIpModal()">📍 查当前出口公网IP (填白名单)</button>
      </div>
      <div id="qq-oid-box" class="muted mb-12"></div>`;
  } else if (t === 'telegram') {
    html += `
      <div class="row mb-12">
        <button type="button" class="btn ghost sm" onclick="loadTgChatsModal()">🔍 自动获取最近发过 /start 的 Chat ID</button>
      </div>
      <div id="tg-cid-box" class="muted mb-12"></div>`;
  }
  $('bot-fields').innerHTML = html;
}

function onBarkKeyPaste(inp) {
  const v = (inp.value || '').trim();
  const m = v.match(/^(https?:\/\/[^/]+)\/([A-Za-z0-9_-]{12,64})(?:\/.*)?$/);
  if (m) {
    inp.value = m[2];
    const srv = document.querySelector('#bot-fields [data-bf="server"]');
    if (srv) srv.value = m[1];
    toast(`已自动从链接提取 Bark Key 与服务器 (${m[1]})`, 'ok');
  }
}

async function checkBotEgressIpModal() {
  const box = $('qq-oid-box');
  if (box) box.textContent = '正在查询当前机器人实际出口公网 IP…';
  const d = await api('/api/system/public-ip', { method: 'POST' });
  const ip = d?.bot?.ok ? d.bot.ip : (d?.system?.ok ? d.system.ip : '');
  if (ip) {
    if (box) {
      box.innerHTML = `当前机器人出口公网 IP：<code>${esc(ip)}</code> <button type="button" class="btn ghost sm" onclick="copyText('${esc(ip)}')">复制去填 QQ 白名单</button>`;
    }
  } else if (box) {
    box.textContent = '查询公网 IP 失败，请检查网络连接';
  }
}

async function loadTgChatsModal() {
  const tokInp = document.querySelector('#bot-fields [data-bf="bot_token"]');
  const token = (tokInp?.value || '').trim();
  const box = $('tg-cid-box');
  if (!token) return toast('请先在上方填写 Bot Token', 'warn');
  if (box) box.textContent = '正在从 Telegram 获取最近互动账号…';
  const d = await api('/api/notify/tg_chats', { method: 'POST', body: JSON.stringify({ bot_token: token }) });
  if (!d || !d.ok) {
    if (box) box.textContent = d?.error || '获取失败';
    return;
  }
  const chats = d.chats || [];
  if (!chats.length) {
    if (box) box.textContent = '暂未发现互动记录：请先在 Telegram 打开你的机器人点一次 Start（或发条消息），再点此按钮！';
    return;
  }
  if (box) {
    box.innerHTML = chats.map((c) => {
      const label = [c.name, c.username ? '@' + c.username : ''].filter(Boolean).join(' ') || c.type;
      return `<code>${esc(c.chat_id)}</code> (${esc(label)}) <button type="button" class="btn ghost sm" onclick="fillTgChatModal('${esc(c.chat_id)}')">填入</button>`;
    }).join(' · ');
  }
}

function fillTgChatModal(chatId) {
  const inp = document.querySelector('#bot-fields [data-bf="chat_id"]');
  if (inp) { inp.value = chatId; toast('已填入 Chat ID', 'ok'); }
}

async function testBotDraft() {
  const cfg = {};
  document.querySelectorAll('#bot-fields [data-bf]').forEach((el) => { cfg[el.dataset.bf] = el.value.trim(); });
  const btn = $('btn-bot-test-draft');
  if (btn) { btn.disabled = true; btn.textContent = '测试发送中…'; }
  try {
    const d = await api('/api/notify/test_draft', {
      method: 'POST',
      body: JSON.stringify({
        type: $('bot-type').value,
        name: $('bot-name').value.trim() || BOT_TYPE_LABELS[$('bot-type').value] || '未命名',
        config: cfg,
      }),
    });
    if (d && d.ok) toast('🎉 测试推送发送成功！请查看手机/群聊是否收到消息', 'ok');
    else toast('测试未通过: ' + (d?.error || '请核对凭证或开通指南'), 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '🧪 先测试一下'; }
  }
}

async function saveBotModal() {
  const cfg = {};
  document.querySelectorAll('#bot-fields [data-bf]').forEach((el) => { cfg[el.dataset.bf] = el.value.trim(); });
  const modalDd = document.querySelector('#bot-scope-list details.scope-dd');
  const scope = modalDd ? _syncScopeDropdown(modalDd) : null;
  if (scope === null) return toast('请选择转发来源模块或明确全选', 'err');
  const payload = {
    id: $('bot-id').value.trim(),
    type: $('bot-type').value,
    name: $('bot-name').value.trim(),
    enabled: $('bot-enabled').checked,
    allow_commands: $('bot-allow-cmd').checked,
    scope,
    config: cfg,
  };
  const d = await api('/api/notify/channels', { method: 'POST', body: JSON.stringify(payload) });
  if (d && d.ok) {
    toast(d.msg || '已保存并立即生效', 'ok');
    closeModal('modal-bot');
    loadBotChannels();
  } else {
    toast('保存失败: ' + (d?.error || ''), 'err');
  }
}

async function toggleBotChannel(cid, field, val) {
  const d = await api(`/api/notify/channels/${encodeURIComponent(cid)}/toggle`, {
    method: 'POST',
    body: JSON.stringify({ [field]: val }),
  });
  if (d && d.ok) { toast('已更新并立即生效', 'ok'); loadBotChannels(); }
}

async function deleteBotChannel(cid) {
  if (!confirm('确认删除这个推送机器人/渠道？')) return;
  await api(`/api/notify/channels/${encodeURIComponent(cid)}`, { method: 'DELETE' });
  toast('已删除', 'ok');
  loadBotChannels();
}

async function testBotChannel(cid) {
  toast('正在发送测试推送…');
  const d = await api(`/api/notify/channels/${encodeURIComponent(cid)}/test`, { method: 'POST' });
  if (d && d.ok) toast('测试推送成功！', 'ok');
  else toast('测试失败: ' + (d?.error || '未知错误'), 'err');
}

async function loadQQOpenidsModal() {
  const d = await api('/api/qq/openids');
  if (!d || !d.ok) return;
  const c2c = Object.entries(d.openids?.c2c || {});
  if (!c2c.length) { $('qq-oid-box').textContent = '暂无记录（先保存启用 QQ 机器人，再给机器人发条消息后刷新）'; return; }
  $('qq-oid-box').innerHTML = c2c.map(([id, v]) => `<code>${esc(id)}</code> (${esc(v.name || '')}) <button type="button" class="btn ghost sm" onclick="fillQQModal('${esc(id)}')">填入</button>`).join(' ');
}

function fillQQModal(id) {
  const inp = document.querySelector('#bot-fields [data-bf="openid"]');
  if (inp) { inp.value = id; toast('已填入 OpenID，点保存生效', 'ok'); }
}

async function loadForwardQueue() {
  const d = await api('/api/notify/queue');
  if (!d || !d.ok) return;
  const rows = d.queue || [];
  if (!rows.length) { $('fwd-queue').innerHTML = '<div class="muted">暂无转发记录</div>'; return; }
  $('fwd-queue').innerHTML = `<table>
    <tr><th>渠道</th><th>发件人</th><th>内容预览</th><th>状态</th><th>操作</th></tr>
    ${rows.map((r) => `<tr>
      <td>${esc(r.channel)}</td>
      <td>${esc(r.sender || '-')}</td>
      <td>${esc(r.body_preview || '')}</td>
      <td><span class="badge ${r.status === 'sent' ? 'ok' : r.status === 'failed' ? 'bad' : 'warn'}">${esc(r.status)}</span> <span class="muted">${esc(r.last_error || '')}</span></td>
      <td>${r.status === 'failed' ? `<button class="btn ghost sm" data-channel="${esc(r.channel)}" onclick="retryFwd(${r.id}, this)">重推</button>` : ''}</td>
    </tr>`).join('')}
  </table>`;
}

async function retryFwd(id, button) {
  if (button.disabled || !confirm(`将按「${button.dataset.channel}」当前配置重新转发此短信。请确认目标收件人有权接收，且允许可能重复送达。继续吗？`)) return;
  button.disabled = true;
  const d = await api(`/api/notify/queue/${id}/retry`, { method: 'POST' });
  if (d?.ok) toast('已重新入队', 'ok');
  else toast(d?.error || '重新入队未确认', 'err');
  await loadForwardQueue();
  button.disabled = false;
}

async function loadAlerts() {
  const d = await api('/api/alerts');
  if (!d || !d.ok) return;
  const a = d.alerts || {};
  $('al-enabled').checked = !!a.enabled;
  $('al-offline').checked = !!a.module_offline;
  $('al-sim').checked = !!a.sim_drop;
  $('al-nosig').checked = !!a.no_signal;
  $('al-cooldown').value = a.cooldown_sec ?? 600;
  const logs = d.logs || [];
  $('alert-log-list').innerHTML = logs.length
    ? `<table><tr><th>时间</th><th>事件</th><th>详情</th></tr>${logs.map((l) => `<tr><td>${esc(l.created_at)}</td><td><span class="badge warn">${esc(l.event_type)}</span></td><td>${esc(l.message)}</td></tr>`).join('')}</table>`
    : '<div class="muted">暂无告警记录</div>';
}

async function saveAlerts() {
  const d = await api('/api/alerts', {
    method: 'POST',
    body: JSON.stringify({
      enabled: $('al-enabled').checked,
      module_offline: $('al-offline').checked,
      sim_drop: $('al-sim').checked,
      no_signal: $('al-nosig').checked,
      cooldown_sec: parseInt($('al-cooldown').value, 10) || 600,
    }),
  });
  if (d && d.ok) toast('告警配置已保存', 'ok');
}

async function loadSimsPage() {
  const d = await api('/api/sim_numbers');
  if (!d || !d.ok) return;
  const allSims = d.sim_numbers || [];
  state.allSims = allSims;
  state.simUnassigned = d.unassigned || 0;

  // Group SIMs by their latest module (online module takes precedence, then last_module_imei)
  const modSet = new Set(state.modules.map((m) => m.imei));
  const groups = {};
  state.modules.forEach((m) => { groups[m.imei] = []; });
  const orphans = [];

  allSims.forEach((s) => {
    const curImei = (s.current && s.current.online && s.current.imei) ? s.current.imei : '';
    const targetImei = curImei || (s.last_module_imei || '');
    if (targetImei && modSet.has(targetImei)) {
      groups[targetImei].push(s);
    } else {
      orphans.push(s);
    }
  });

  // Sort each group: online SIM first, then most recently seen
  const sortFn = (a, b) => {
    const ao = a.current && a.current.online ? 1 : 0;
    const bo = b.current && b.current.online ? 1 : 0;
    if (ao !== bo) return bo - ao;
    return String(b.last_seen_at || b.updated_at || '').localeCompare(String(a.last_seen_at || a.updated_at || ''));
  };
  Object.values(groups).forEach((arr) => arr.sort(sortFn));
  orphans.sort(sortFn);

  // Choose active selection
  const validKeys = state.modules.map((m) => m.imei);
  if (orphans.length) validKeys.push('__orphan__');
  if (!state.selectedSimMod || !validKeys.includes(state.selectedSimMod)) {
    state.selectedSimMod = validKeys[0] || '';
  }

  // Render left module list (unified with Device Management & Cellular Network)
  const listEl = $('sim-mod-list');
  if (listEl) {
    let html = state.modules.map((m) => {
      const list = groups[m.imei] || [];
      const onlineSim = list.find((s) => s.current && s.current.online);
      const histCount = list.length - (onlineSim ? 1 : 0);
      const subTxt = onlineSim
        ? `${onlineSim.number || onlineSim.profile_name || onlineSim.imsi.slice(-6)}${histCount ? ` · 历史 ${histCount}` : ''}`
        : (list.length ? `未插卡 · 历史 ${list.length} 张` : '暂无号码记录');
      return `
        <div class="list-item ${m.imei === state.selectedSimMod ? 'active' : ''}" onclick="selectSimMod('${esc(m.imei)}')">
          <div>
            <div class="title">${esc(m.alias)}</div>
            <div class="sub">${esc(subTxt)}</div>
          </div>
          <span class="badge ${onlineSim ? 'ok' : (m.online ? 'warn' : 'ghost')}">${onlineSim ? '有卡' : (m.online ? '无卡' : '离线')}</span>
        </div>`;
    }).join('');

    if (orphans.length) {
      html += `
        <div class="list-item ${state.selectedSimMod === '__orphan__' ? 'active' : ''}" onclick="selectSimMod('__orphan__')">
          <div>
            <div class="title">📦 未归属 / 历史旧卡</div>
            <div class="sub">共 ${orphans.length} 张未关联当前模块</div>
          </div>
          <span class="badge ghost">${orphans.length}</span>
        </div>`;
    }
    listEl.innerHTML = html || '<div class="empty-tip">暂无模块或号码记录</div>';
  }

  // Unassigned legacy SMS banner
  const assignBox = $('sim-assign-box');
  if (assignBox) {
    assignBox.innerHTML = d.unassigned
      ? `<div class="banner warn">⚠️ 有 ${d.unassigned} 条未归属老短信：<select id="assign-imsi" class="inline-select">${allSims.map((s) => `<option value="${esc(s.imsi)}">${esc(s.number || s.profile_name || s.imsi)}</option>`).join('')}</select> <button class="btn primary sm" onclick="assignUnassigned()">一键归属</button></div>`
      : '';
  }

  // Render right pane for selected module / orphan group
  const isOrphan = state.selectedSimMod === '__orphan__';
  const selMod = isOrphan ? null : state.modules.find((m) => m.imei === state.selectedSimMod);
  const rows = isOrphan ? orphans : (groups[state.selectedSimMod] || []);
  const onlineSim = !isOrphan ? rows.find((s) => s.current && s.current.online) : null;

  // Top focused card for currently online SIM on this module
  const curCard = $('sim-online-card');
  if (curCard) {
    if (onlineSim) {
      state.quickSimImsi = onlineSim.imsi;
      curCard.classList.remove('hidden');
      $('sim-online-title').textContent = `🟢 ${selMod ? selMod.alias + ' · ' : ''}当前在线 ${onlineSim.is_esim ? 'eSIM' : 'SIM'}`;
      $('sim-online-meta').textContent = `IMSI: ${onlineSim.imsi}${onlineSim.carrier ? ' · ' + onlineSim.carrier : ''}${onlineSim.sms_count ? ' · 短信 ' + onlineSim.sms_count + ' 条' : ''}`;
      $('sim-cur-num').value = onlineSim.number || '';
      $('sim-cur-alias').value = onlineSim.alias || '';
      $('sim-cur-type').value = onlineSim.is_esim ? '1' : '0';
      $('sim-cur-profile').value = onlineSim.profile_name || '';
    } else {
      state.quickSimImsi = '';
      curCard.classList.add('hidden');
    }
  }

  if ($('sim-list-title')) {
    $('sim-list-title').textContent = isOrphan
      ? `📦 未归属 / 历史旧卡 (${rows.length})`
      : `${selMod ? selMod.alias + ' · ' : ''}全部号码与历史记录 (${rows.length})`;
  }

  const mgrList = $('sim-mgr-list');
  if (mgrList) {
    mgrList.innerHTML = rows.length
      ? `<table><tr><th>卡信息 / 状态</th><th>手机号</th><th>备注</th><th>短信</th><th>操作</th></tr>${rows.map((s) => {
        const online = !!(s.current && s.current.online);
        const stBadge = online
          ? '<span class="badge ok xs">在线</span>'
          : '<span class="badge ghost xs">未插卡</span>';
        const typeBadge = s.is_esim
          ? '<span class="badge info xs">eSIM</span>'
          : '<span class="badge ghost xs">SIM</span>';
        const titleParts = [];
        if (s.profile_name) titleParts.push(s.profile_name);
        if (s.carrier && s.carrier !== s.profile_name) titleParts.push(s.carrier);
        const cardTitle = titleParts.join(' · ') || (s.is_esim ? '未命名 eSIM' : '物理卡');
        const subParts = [s.imsi];
        if (!online && s.last_seen_at) subParts.push('最近 ' + s.last_seen_at);
        return `
        <tr>
          <td>
            <div class="sim-meta-top">${stBadge}${typeBadge}<span class="sim-meta-name">${esc(cardTitle)}</span></div>
            <div class="sim-meta-sub">${esc(subParts.join(' · '))}</div>
          </td>
          <td><input id="sn-${esc(s.imsi)}" value="${esc(s.number || '')}" placeholder="如 +86138..." style="padding:5px 8px;font-size:13px"></td>
          <td><input id="sa-${esc(s.imsi)}" value="${esc(s.alias || '')}" placeholder="备注" style="padding:5px 8px;font-size:13px"></td>
          <td class="muted">${s.sms_count || 0}</td>
          <td>
            <div class="row" style="flex-wrap:nowrap">
              <button class="btn primary sm" onclick="saveSim('${esc(s.imsi)}')">保存</button>
              <button class="btn danger sm" onclick="deleteSim('${esc(s.imsi)}', ${online ? 'true' : 'false'}, ${s.sms_count || 0})">删除</button>
            </div>
          </td>
        </tr>`;
      }).join('')}</table>`
      : '<div class="empty-tip">该模块暂无历史或在线号码记录，插卡后自动发现，或点击右上角「＋ 新增映射」。</div>';
  }
}

function loadSimManager() { return loadSimsPage(); }

function selectSimMod(key) {
  state.selectedSimMod = key;
  loadSimsPage();
}

async function saveOnlineSimQuick() {
  const imsi = state.quickSimImsi;
  if (!imsi) return;
  const payload = {
    imsi,
    number: ($('sim-cur-num')?.value || '').trim(),
    alias: ($('sim-cur-alias')?.value || '').trim(),
    is_esim: $('sim-cur-type')?.value === '1',
    profile_name: ($('sim-cur-profile')?.value || '').trim(),
  };
  const d = await api('/api/sim_numbers', { method: 'POST', body: JSON.stringify(payload) });
  if (d && d.ok) {
    toast('已保存当前在线卡号码配置', 'ok');
    loadSimsPage();
    loadDashboard();
  } else {
    toast(d?.error || '保存失败', 'err');
  }
}

function toggleSimAdd(show) {
  const box = $('sim-add-box');
  if (!box) return;
  if (show === undefined) box.classList.toggle('hidden');
  else box.classList.toggle('hidden', !show);
}

async function addSimMapping() {
  const imsi = ($('sim-new-imsi')?.value || '').trim();
  if (!/^\d{15}$/.test(imsi)) {
    return toast('请输入标准 15 位数字 IMSI', 'err');
  }
  const number = ($('sim-new-num')?.value || '').trim();
  const alias = ($('sim-new-alias')?.value || '').trim();
  const is_esim = $('sim-new-type')?.value === '1';
  const profile_name = ($('sim-new-profile')?.value || '').trim();
  const module_imei = (state.selectedSimMod && state.selectedSimMod !== '__orphan__') ? state.selectedSimMod : '';
  const d = await api('/api/sim_numbers', {
    method: 'POST',
    body: JSON.stringify({ imsi, number, alias, is_esim, profile_name, module_imei }),
  });
  if (d && d.ok) {
    toast('已新增号码映射', 'ok');
    $('sim-new-imsi').value = '';
    $('sim-new-num').value = '';
    $('sim-new-alias').value = '';
    $('sim-new-profile').value = '';
    toggleSimAdd(false);
    loadSimManager();
  } else {
    toast(d?.error || '添加失败', 'err');
  }
}

async function saveSim(imsi) {
  const number = $('sn-' + imsi).value.trim();
  const alias = $('sa-' + imsi).value.trim();
  const d = await api('/api/sim_numbers', { method: 'POST', body: JSON.stringify({ imsi, number, alias }) });
  if (d && d.ok) { toast('已保存号码映射', 'ok'); loadSimManager(); }
}

async function deleteSim(imsi, inserted, smsCount) {
  let msg = `确认删除 IMSI ${imsi} 的号码映射？`;
  if (smsCount > 0) msg += `\n（注：不会删除已保存的 ${smsCount} 条历史短信）`;
  if (inserted) msg += `\n提示：该卡当前仍插在在线模块中，下次轮询时会自动重新发现。`;
  if (!confirm(msg)) return;
  const d = await api(`/api/sim_numbers/${encodeURIComponent(imsi)}`, { method: 'DELETE' });
  if (d && d.ok) {
    toast('已删除号码映射', 'ok');
    loadSimManager();
  } else {
    toast(d?.error || '删除失败', 'err');
  }
}

async function assignUnassigned() {
  const imsi = $('assign-imsi').value;
  if (!imsi) return;
  const d = await api('/api/sim_numbers/assign', { method: 'POST', body: JSON.stringify({ imsi }) });
  if (d && d.ok) { toast(`已归属 ${d.count} 条历史短信`, 'ok'); loadSimManager(); }
}

// ==================== Network Listen Settings ====================
let _netSaved = { host: '0.0.0.0', port: 7578 };

async function loadNetworkSettings() {
  const d = await api('/api/settings/network');
  if (!d || !d.ok) return;
  const run = d.running || {};
  const sav = d.saved || {};
  _netSaved = { host: sav.host, port: sav.port };
  $('net-host').value = sav.host || '0.0.0.0';
  $('net-port').value = sav.port || 7578;
  $('net-err').textContent = '';

  const pendingHtml = d.pending_restart
    ? ` <span class="badge warn">已保存 ${esc(sav.host)}:${esc(sav.port)}，待重启生效</span>`
    : ' <span class="badge ok">已生效</span>';
  $('net-status-box').innerHTML = `当前运行监听：<code>${esc(run.host)}:${esc(run.port)}</code>${pendingHtml}`;

  const ips = d.local_ips || [];
  $('net-ip-chips').innerHTML = ips.map((x) =>
    `<button type="button" class="btn ghost sm" onclick="pickListenIp('${esc(x.ip)}')">${esc(x.label)}</button>`
  ).join('');
}

function pickListenIp(ip) {
  $('net-host').value = ip;
  $('net-err').textContent = '';
}

async function saveNetworkSettings(silentToast = false) {
  $('net-err').textContent = '';
  const host = ($('net-host').value || '').trim();
  const port = parseInt($('net-port').value, 10);
  if (!host) {
    $('net-err').textContent = '监听 IP 不能为空';
    return false;
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    $('net-err').textContent = '端口必须是 1 ~ 65535 的整数';
    return false;
  }
  const d = await api('/api/settings/network', {
    method: 'POST',
    body: JSON.stringify({ host, port }),
  });
  if (!d || !d.ok) {
    $('net-err').textContent = d?.error || '校验失败';
    return false;
  }
  _netSaved = { host: d.saved.host, port: d.saved.port };
  if (!silentToast) toast(d.msg || '已保存', 'ok');
  await loadNetworkSettings();
  return true;
}

async function saveAndRestartNetwork() {
  const ok = await saveNetworkSettings(true);
  if (!ok) return;
  await restartNetworkService();
}

async function restartNetworkService() {
  const th = _netSaved.host || ($('net-host').value || '').trim();
  const tp = _netSaved.port || parseInt($('net-port').value, 10) || 7578;
  let warn = `确认重启 SCC-plus 并启用新监听地址 ${th}:${tp}？\n重启后将自动退出当前登录，需按新地址重新登录。`;
  if (th === '127.0.0.1' || th === '::1') {
    const curHost = location.hostname;
    if (curHost !== '127.0.0.1' && curHost !== 'localhost' && curHost !== '::1') {
      warn += `\n\n⚠️ 注意：你正在将监听改为仅本机 (${th})，重启后当前局域网地址 (${location.host}) 将无法直接访问，请确认已配置好 Cloudflare Tunnel 或本机反代！`;
    }
  }
  if (!confirm(warn)) return;

  const d = await api('/api/settings/network/restart', { method: 'POST' });
  if (!d || !d.ok) {
    toast(d?.error || '触发重启失败', 'err');
    return;
  }

  const targetHost = d.target_host || th;
  const targetPort = d.target_port || tp;
  const isWildcard = targetHost === '0.0.0.0' || targetHost === '::';
  const isLoopback = targetHost === '127.0.0.1' || targetHost === '::1';
  const curIsLocal = location.hostname === '127.0.0.1' || location.hostname === 'localhost' || location.hostname === '::1';

  const box = $('net-restart-box');
  box.classList.remove('hidden');

  if (isLoopback && !curIsLocal) {
    box.innerHTML = `✅ 服务正在重启并切换为仅本机监听 <code>${esc(targetHost)}:${esc(targetPort)}</code>，已自动退出登录。<br>请通过你的 <b>Cloudflare Tunnel 域名</b> 或本机 <code>http://127.0.0.1:${esc(targetPort)}/login</code> 重新登录。`;
    return;
  }

  const navHost = isWildcard ? location.hostname : (targetHost.includes(':') ? `[${targetHost}]` : targetHost);
  const targetOrigin = `${location.protocol}//${navHost}:${targetPort}`;
  const targetUrl = `${targetOrigin}/login`;
  const healthUrl = `${targetOrigin}/healthz`;

  let elapsed = 0;
  let polling = false;
  const renderWait = () => {
    box.innerHTML = `🔄 服务正在重启并切换至 <code>${esc(targetHost)}:${esc(targetPort)}</code>（已退出登录），正在探测新端口就绪状态… 已等待 <b>${elapsed}s</b>（就绪后自动跳转到 <a href="${esc(targetUrl)}">${esc(targetUrl)}</a>）`;
  };
  renderWait();

  const probeReady = async () => {
    if (polling) return;
    polling = true;
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), 1500);
      await fetch(healthUrl + '?t=' + Date.now(), { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal });
      clearTimeout(t);
      clearInterval(iv);
      box.innerHTML = `✅ 新服务已就绪！正在跳转到 <a href="${esc(targetUrl)}">${esc(targetUrl)}</a>…`;
      location.href = targetUrl;
    } catch {
      // Server still restarting; wait for next tick
    } finally {
      polling = false;
    }
  };

  const iv = setInterval(() => {
    elapsed += 1;
    renderWait();
    if (elapsed >= 2) probeReady();
    if (elapsed >= 45) {
      clearInterval(iv);
      box.innerHTML = `⚠️ 等待超过 45s 仍未探测到新服务，请手工访问 <a href="${esc(targetUrl)}">${esc(targetUrl)}</a> 或检查 N1 日志。`;
    }
  }, 1000);
}

async function loadLogs(isPoll = false) {
  const d = await api('/api/logs', isPoll ? { headers: { 'X-SCC-Poll': '1' } } : {});
  if (!d) return;
  const el = $('sys-logs');
  const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 50;
  el.textContent = d.logs || '(暂无日志)';
  if (nearBottom) el.scrollTop = el.scrollHeight;
}

async function loadAccount() {
  const d = await api('/api/account');
  if (!d || !d.ok) return;
  state.role = d.role || 'admin';
  const viewer = isViewer();
  document.body.classList.toggle('role-viewer', viewer);
  $('acc-user').value = d.username;
  $('acc-user').disabled = viewer;
  if ($('acc-card-title')) {
    $('acc-card-title').textContent = viewer ? '修改我的登录密码（普通只读账户）' : '修改系统管理员账户与密码';
  }
  $('whoami').textContent = viewer ? `👁️ ${d.username} (只读)` : `👑 ${d.username}`;
  $('default-pw-banner').classList.toggle('hidden', !d.default_pw);
  state.idleTimeoutMin = Number(d.idle_timeout_min ?? 30);
  const idleSel = $('idle-timeout-sel');
  if (idleSel) idleSel.value = String(state.idleTimeoutMin);
  if (!viewer) loadViewerUsers();
}

async function saveIdleTimeout() {
  const mins = parseInt($('idle-timeout-sel')?.value || '30', 10);
  const d = await api('/api/account/idle_timeout', {
    method: 'POST',
    body: JSON.stringify({ idle_timeout_min: mins }),
  });
  if (d && d.ok) {
    state.idleTimeoutMin = d.idle_timeout_min;
    _lastUserAction = Date.now();
    toast(d.msg || '已更新自动退出策略', 'ok');
  } else {
    toast(d?.error || '保存失败', 'err');
  }
}

function toggleUserAdd(show) {
  const box = $('user-add-box');
  if (!box) return;
  if (show === undefined) box.classList.toggle('hidden');
  else box.classList.toggle('hidden', !show);
}

async function loadViewerUsers() {
  const box = $('user-list');
  if (!box || isViewer()) return;
  const d = await api('/api/users');
  if (!d || !d.ok) return;
  const list = d.users || [];
  if (!list.length) {
    box.innerHTML = '<div class="muted">暂无普通只读用户。点击右上角「＋ 新建普通用户」创建。</div>';
    return;
  }
  box.innerHTML = `<table>
    <tr><th>用户名 / 备注</th><th>状态</th><th>最近登录</th><th>操作</th></tr>
    ${list.map((u) => `<tr>
      <td><b>${esc(u.username)}</b> <span class="badge ghost xs">只读</span><div class="muted">${esc(u.note || '')}</div></td>
      <td>${u.enabled ? '<span class="badge ok xs">启用</span>' : '<span class="badge warn xs">已停用</span>'}</td>
      <td class="muted">${esc(u.last_login || '从未')}</td>
      <td>
        <div class="row" style="flex-wrap:nowrap">
          <button class="btn ghost sm" onclick="toggleViewerUser(${u.id}, ${u.enabled ? 'false' : 'true'})">${u.enabled ? '停用' : '启用'}</button>
          <button class="btn ghost sm" onclick="resetViewerPw(${u.id}, '${esc(u.username)}')">改密</button>
          <button class="btn danger sm" onclick="deleteViewerUser(${u.id}, '${esc(u.username)}')">删除</button>
        </div>
      </td>
    </tr>`).join('')}
  </table>`;
}

async function createViewerUser() {
  const username = ($('u-new-name')?.value || '').trim();
  const password = $('u-new-pw')?.value || '';
  const note = ($('u-new-note')?.value || '').trim();
  const d = await api('/api/users', { method: 'POST', body: JSON.stringify({ username, password, note }) });
  if (d && d.ok) {
    toast(d.msg || '已创建', 'ok');
    $('u-new-name').value = '';
    $('u-new-pw').value = '';
    $('u-new-note').value = '';
    toggleUserAdd(false);
    loadViewerUsers();
  } else {
    toast(d?.error || '创建失败', 'err');
  }
}

async function toggleViewerUser(uid, enable) {
  const d = await api(`/api/users/${uid}/toggle`, { method: 'POST', body: JSON.stringify({ enabled: enable }) });
  if (d && d.ok) { toast(enable ? '已启用账户' : '已停用账户', 'ok'); loadViewerUsers(); }
}

async function resetViewerPw(uid, name) {
  const pw = prompt(`为普通用户「${name}」设置新密码（至少 6 位）：`);
  if (!pw) return;
  const d = await api(`/api/users/${uid}/reset`, { method: 'POST', body: JSON.stringify({ password: pw }) });
  if (d && d.ok) toast('密码已重置', 'ok');
  else toast(d?.error || '重置失败', 'err');
}

async function deleteViewerUser(uid, name) {
  if (!confirm(`确认删除普通只读用户「${name}」？`)) return;
  const d = await api(`/api/users/${uid}`, { method: 'DELETE' });
  if (d && d.ok) { toast('已删除', 'ok'); loadViewerUsers(); }
}

async function changeAccount() {
  const npw = $('acc-new').value;
  if (npw !== $('acc-new2').value) return toast('两次输入的新密码不一致', 'err');
  if (npw.length < 6) return toast('新密码至少 6 位', 'err');
  const d = await api('/api/account/change', {
    method: 'POST',
    body: JSON.stringify({ username: $('acc-user').value.trim(), old_password: $('acc-old').value, new_password: npw }),
  });
  if (d && d.ok) { toast(d.msg, 'ok'); setTimeout(() => location.href = '/login', 1000); }
  else toast(d?.error || '修改失败', 'err');
}

// ==================== Timers, Idle Auto-Logout & Bootstrap ====================
let _lastUserAction = Date.now();
let _idleWarned = false;
['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll'].forEach((ev) => {
  window.addEventListener(ev, () => {
    _lastUserAction = Date.now();
    _idleWarned = false;
  }, { passive: true });
});

setInterval(async () => {
  const mins = Number(state.idleTimeoutMin ?? 30);
  if (!mins || mins <= 0) return;
  const idleMs = Date.now() - _lastUserAction;
  const limitMs = mins * 60 * 1000;
  if (idleMs >= limitMs) {
    try { await fetch('/logout', { method: 'POST' }); } catch {}
    location.href = '/login?reason=idle';
  } else if (limitMs - idleMs <= 60000 && !_idleWarned) {
    _idleWarned = true;
    toast('即将因无操作自动退出（60秒内任意操作可取消）');
  }
}, 10000);

setInterval(() => {
  if (state.tab === 'dash') loadDashboard(true);
}, 15000);

setInterval(() => {
  if (state.tab === 'sms') {
    loadSmsContacts(true);
    if (state.currentSender) loadConversation(state.currentSender, false, true);
  }
}, 5000);

setInterval(() => {
  if (state.tab === 'settings' && state.setSub === 'logs' && $('log-auto')?.checked) {
    loadLogs(true);
  }
}, 4000);

setTheme(document.documentElement.dataset.theme || 'bento', true);
loadAccount().then(() => loadDashboard());
