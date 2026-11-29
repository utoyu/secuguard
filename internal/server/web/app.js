/* SecuGuard 管理台（零依赖） */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const ACTIONS = {
  ENCRYPT: { label: '文档加密', tone: 'ok' },
  OPEN_GRANT: { label: '授权打开', tone: 'info' },
  OPEN_DENY: { label: '拒绝打开', tone: 'danger' },
  FILE_READ: { label: '读取文件', tone: 'info' },
  FILE_WRITE: { label: '写入文件', tone: 'warn' },
  EFS_APPLY: { label: '透明加密', tone: 'ok' },
  POLICY_APPLY: { label: '策略生效', tone: 'neutral' },
  AGENT_ENROLL: { label: '终端接入', tone: 'ok' },
  AGENT_ERROR: { label: '终端异常', tone: 'danger' },
  SCAN_START: { label: '开始扫描', tone: 'neutral' },
  SCAN_DONE: { label: '扫描完成', tone: 'neutral' },
  ADMIN_LOGIN: { label: '管理员登录', tone: 'neutral' },
  ADMIN_POLICY_UPDATE: { label: '策略变更', tone: 'warn' },
  ADMIN_SCAN_REQUEST: { label: '下发扫描', tone: 'neutral' },
};

const RESULT = {
  success: { label: '成功', tone: 'ok' },
  denied: { label: '已拒绝', tone: 'warn' },
  failed: { label: '失败', tone: 'danger' },
};

const FILE_STATE = {
  ENCRYPTED: { label: '已加密', tone: 'ok' },
  EFS: { label: 'EFS 加密', tone: 'ok' },
  PLAINTEXT: { label: '明文', tone: 'danger' },
  UNKNOWN: { label: '未知', tone: 'neutral' },
};

const ICONS = {
  overview:
    '<rect x="3" y="3" width="7.5" height="7.5" rx="1.6"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.6"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.6"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.6"/>',
  agents:
    '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  audit:
    '<path d="M6 3.5h8.5L19 8v12.5H6z"/><path d="M14 3.5V8h4.5"/><path d="M9 12h7M9 15.5h7M9 18.5h4"/>',
  files:
    '<path d="M3.5 7.5A2 2 0 0 1 5.5 5.5h3.7l2 2h7.3a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2H5.5a2 2 0 0 1-2-2z"/>',
  policy:
    '<path d="M12 3l8 3v6c0 5-3.4 8.7-8 10-4.6-1.3-8-5-8-10V6z"/><path d="M8.8 12l2.3 2.3 4.3-4.6"/>',
  deploy:
    '<path d="M9 7V4M15 7V4M6 7h12v5.5a6 6 0 0 1-12 0z"/><path d="M12 18.5V21"/>',
};

const NAV = [
  { id: 'overview', label: '总览' },
  { id: 'agents', label: '终端管理' },
  { id: 'audit', label: '审计日志' },
  { id: 'files', label: '文件清单' },
  { id: 'policy', label: '加密策略' },
  { id: 'deploy', label: '终端接入' },
];

const TITLES = {
  overview: ['总览', '终端、文档与审计的整体运行情况'],
  agents: ['终端管理', '查看终端在线状态、策略版本，并下发即时扫描'],
  audit: ['审计日志', '加密、解密授权与文件访问的全量留痕'],
  files: ['文件清单', '终端上报的受控文档与加密状态'],
  policy: ['加密策略', '保护目录、审计开关与解密授权集中管理'],
  deploy: ['终端接入', '生成接入令牌，安装 Windows / macOS 终端'],
};

const state = {
  token: localStorage.getItem('sg_token') || '',
  username: localStorage.getItem('sg_user') || 'admin',
  view: 'overview',
  audit: { action: '', result: '', q: '' },
  files: { q: '' },
  deployToken: '',
  timer: null,
  clock: null,
};

const svgIcon = (name, size = 18) =>
  `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${ICONS[name] || ''}</svg>`;

const esc = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));

const pad = (n) => String(n).padStart(2, '0');

function fmt(ts) {
  if (!ts) return '—';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function relTime(ts) {
  if (!ts) return '—';
  const diff = Date.now() - Date.parse(ts);
  if (Number.isNaN(diff)) return '—';
  if (diff < 60e3) return '刚刚';
  if (diff < 3600e3) return `${Math.floor(diff / 60e3)} 分钟前`;
  if (diff < 86400e3) return `${Math.floor(diff / 3600e3)} 小时前`;
  return `${Math.floor(diff / 86400e3)} 天前`;
}

function bytes(n) {
  const size = Number(n) || 0;
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / 1024 / 1024).toFixed(2)} MB`;
  return `${(size / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function platformLabel(os, backend) {
  const value = `${os || ''} ${backend || ''}`.toLowerCase();
  if (value.includes('darwin') || value.includes('mac')) return 'macOS';
  if (value.includes('win')) return 'Windows';
  if (value.includes('linux')) return 'Linux';
  return os || '—';
}

function actionChip(action) {
  const meta = ACTIONS[action] || { label: action, tone: 'neutral' };
  return `<span class="chip ${meta.tone}">${esc(meta.label)}</span>`;
}

function resultChip(result) {
  const meta = RESULT[result] || { label: result || '—', tone: 'neutral' };
  return `<span class="chip ${meta.tone}">${esc(meta.label)}</span>`;
}

function emptyRow(colspan, text) {
  return `<tr><td colspan="${colspan}"><div class="empty">${esc(text)}</div></td></tr>`;
}

let toastTimer = null;
function toast(message, type = 'ok') {
  const el = $('#toast');
  if (!el) return;
  el.textContent = message;
  el.className = `toast${type === 'error' ? ' error' : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2600);
}

async function api(path, options = {}) {
  const headers = { 'content-type': 'application/json' };
  if (state.token) headers.authorization = `Bearer ${state.token}`;
  const res = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  if (res.status === 401 && path !== '/api/admin/login') {
    logout(true);
    throw new Error('登录已失效，请重新登录');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.message || data.error || `请求失败 (${res.status})`);
  return data;
}

/* ---------------- 登录与会话 ---------------- */

function showLogin() {
  $('#login-view').classList.remove('hidden');
  $('#app-view').classList.add('hidden');
  setTimeout(() => $('#login-pass')?.focus(), 30);
}

function showApp() {
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  startClock();
  startPolling();
}

function logout(silent = false) {
  state.token = '';
  localStorage.removeItem('sg_token');
  clearInterval(state.timer);
  state.timer = null;
  clearInterval(state.clock);
  $('#view').innerHTML = '';
  showLogin();
  if (!silent) toast('已退出登录');
}

function startClock() {
  clearInterval(state.clock);
  const tick = () => {
    const el = $('#clock');
    if (el) el.textContent = new Date().toLocaleString('zh-CN', { hour12: false });
  };
  tick();
  state.clock = setInterval(tick, 1000);
}

function startPolling() {
  clearInterval(state.timer);
  state.timer = setInterval(() => {
    if (!state.token) return;
    if (!['overview', 'agents', 'audit', 'files'].includes(state.view)) return;
    const active = document.activeElement;
    if (active && ['INPUT', 'TEXTAREA', 'SELECT'].includes(active.tagName)) return;
    render().catch(() => {});
  }, 6000);
}

async function onLogin(event) {
  event.preventDefault();
  const user = $('#login-user').value.trim() || 'admin';
  const pass = $('#login-pass').value;
  const errEl = $('#login-error');
  errEl.textContent = '';
  const btn = $('#login-form button[type="submit"]');
  btn.disabled = true;
  try {
    state.token = '';
    const data = await api('/api/admin/login', { method: 'POST', body: { username: user, password: pass } });
    state.token = data.token;
    state.username = data.username;
    localStorage.setItem('sg_token', data.token);
    localStorage.setItem('sg_user', data.username);
    $('#login-pass').value = '';
    showApp();
    state.view = 'overview';
    location.hash = '#/overview';
    await render();
    if (data.defaultPassword) toast('正在使用默认密码，请尽快通过 ADMIN_PASSWORD 覆盖');
  } catch (err) {
    errEl.textContent = err.message;
  } finally {
    btn.disabled = false;
  }
}

/* ---------------- 导航与渲染 ---------------- */

function buildNav() {
  $('#nav').innerHTML = NAV.map(
    (item) =>
      `<a class="nav-item ${state.view === item.id ? 'active' : ''}" href="#/${item.id}" data-view="${item.id}">${svgIcon(
        item.id,
      )}<span>${item.label}</span></a>`,
  ).join('');
}

function currentView() {
  const id = (location.hash || '').replace(/^#\/?/, '');
  return NAV.some((item) => item.id === id) ? id : 'overview';
}

let renderSeq = 0;

async function render() {
  if (!state.token) {
    showLogin();
    return;
  }
  const seq = ++renderSeq;
  const view = currentView();
  state.view = view;
  $$('.nav-item').forEach((el) => el.classList.toggle('active', el.dataset.view === view));
  const [title, desc] = TITLES[view];
  $('#page-title').textContent = title;
  $('#page-desc').textContent = desc;
  const el = $('#view');
  try {
    if (view === 'overview') await renderOverview(el, seq);
    else if (view === 'agents') await renderAgents(el, seq);
    else if (view === 'audit') await renderAudit(el, seq);
    else if (view === 'files') await renderFiles(el, seq);
    else if (view === 'policy') await renderPolicy(el, seq);
    else if (view === 'deploy') await renderDeploy(el, seq);
  } catch (err) {
    if (seq === renderSeq) {
      el.innerHTML = `<div class="alert warn"><b>加载失败</b>${esc(err.message)}</div>`;
    }
  }
}

function kpi(label, value, unit, foot, icon) {
  return `<div class="kpi">
    <div class="kpi-top"><span class="kpi-label">${esc(label)}</span><span class="kpi-icon">${svgIcon(icon, 19)}</span></div>
    <div class="kpi-value">${value}${unit ? `<span class="kpi-unit">${unit}</span>` : ''}</div>
    <div class="kpi-foot">${esc(foot)}</div>
  </div>`;
}

async function renderOverview(el, seq) {
  const d = await api('/api/admin/overview');
  if (seq !== renderSeq) return;
  const max = Math.max(...d.trend.map((t) => t.count), 1);
  const warn = d.security.defaultPassword
    ? '<div class="alert warn"><b>安全提示</b>当前使用默认管理员密码 admin123，请在部署前通过环境变量 ADMIN_PASSWORD 覆盖并重启服务。</div>'
    : '';

  el.innerHTML = `${warn}
  <div class="kpis">
    ${kpi('在线终端', String(d.agents.online), `/ ${d.agents.total}`, '最近 90 秒内上报过心跳', 'agents')}
    ${kpi('受控文档', String(d.files.encrypted), `/ ${d.files.total}`, '已加密 / 已入库文档', 'files')}
    ${kpi('今日审计', String(d.audit.today), '', `其中拒绝或失败 ${d.audit.denied} 条`, 'audit')}
    ${kpi('策略版本', `v${d.policy.version}`, '', `${d.policy.paths.length} 个保护目录`, 'policy')}
  </div>
  <div class="grid-2">
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">近 7 日审计事件</h3><p class="panel-sub">服务端累计入库 ${d.audit.total} 条记录</p></div>
      </div>
      <div class="chart">
        ${d.trend
          .map(
            (t) => `<div class="bar-wrap" title="${t.date}：${t.count} 条">
              <span class="bar-val">${t.count}</span>
              <div class="bar" style="height:${Math.max(3, Math.round((t.count / max) * 100))}%"></div>
              <span class="bar-label">${t.date}</span>
            </div>`,
          )
          .join('')}
      </div>
    </section>
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">当前策略</h3><p class="panel-sub">${esc(d.policy.name)} · 更新于 ${fmt(d.policy.updatedAt)}</p></div>
        <a class="panel-link" href="#/policy">调整策略</a>
      </div>
      <div class="panel-body">
        <div class="policy-flags">
          <span class="chip ${d.policy.allowDecrypt ? 'ok' : 'danger'}">${d.policy.allowDecrypt ? '允许授权解密' : '禁止解密'}</span>
          <span class="chip neutral">${d.policy.paths.length} 个保护目录</span>
        </div>
        <ul class="path-list">
          ${d.policy.paths.length ? d.policy.paths.map((p) => `<li class="mono">${esc(p)}</li>`).join('') : '<li class="muted">尚未配置保护目录</li>'}
        </ul>
      </div>
    </section>
  </div>
  <div class="grid-2">
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">最近审计</h3><p class="panel-sub">按时间倒序，最多显示 8 条</p></div>
        <a class="panel-link" href="#/audit">查看全部</a>
      </div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>时间</th><th>动作</th><th>终端</th><th>对象</th></tr></thead>
          <tbody>
            ${
              d.recent.length
                ? d.recent
                    .slice(0, 8)
                    .map(
                      (e) => `<tr>
                        <td class="nowrap">${fmt(e.ts)}</td>
                        <td>${actionChip(e.action)}</td>
                        <td>${esc(e.agentName)}</td>
                        <td class="mono ellipsis" title="${esc(e.path)}">${esc(e.path || '—')}</td>
                      </tr>`,
                    )
                    .join('')
                : emptyRow(4, '暂无审计事件')
            }
          </tbody>
        </table>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">终端状态</h3><p class="panel-sub">最近上报的终端</p></div>
        <a class="panel-link" href="#/agents">管理终端</a>
      </div>
      <div class="table-wrap">
        <table class="data">
          <thead><tr><th>终端</th><th>平台</th><th>最近心跳</th><th>文档</th></tr></thead>
          <tbody>
            ${
              d.agentList.length
                ? d.agentList
                    .slice(0, 6)
                    .map(
                      (a) => `<tr>
                        <td><span class="status ${a.online ? 'online' : 'offline'}"></span>${esc(a.name)}</td>
                        <td><span class="tag">${esc(platformLabel(a.os, a.backend))}</span></td>
                        <td>${relTime(a.lastSeen)}</td>
                        <td>${a.fileCount || 0}</td>
                      </tr>`,
                    )
                    .join('')
                : emptyRow(4, '暂无终端接入')
            }
          </tbody>
        </table>
      </div>
    </section>
  </div>`;
}

async function renderAgents(el, seq) {
  const data = await api('/api/admin/agents');
  if (seq !== renderSeq) return;
  el.innerHTML = `
  <section class="panel">
    <div class="panel-head">
      <div><h3 class="panel-title">终端列表</h3><p class="panel-sub">在线 ${data.online} / 共 ${data.items.length} 台</p></div>
      <div class="toolbar-right"><button class="btn ghost small" id="agents-refresh">刷新</button></div>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>终端</th><th>IP</th><th>平台</th><th>状态</th><th>策略版本</th><th>文档数</th><th>最近心跳</th><th>操作</th></tr></thead>
        <tbody>
          ${
            data.items.length
              ? data.items
                  .map(
                    (a) => `<tr>
                      <td><div class="cell-main">${esc(a.name)}</div><div class="cell-sub">${esc(a.hostname || '—')}</div></td>
                      <td class="mono">${esc(a.ip || '—')}</td>
                      <td><span class="tag">${esc(platformLabel(a.os, a.backend))}</span></td>
                      <td><span class="status ${a.online ? 'online' : 'offline'}"></span>${a.online ? '在线' : '离线'}</td>
                      <td>v${a.policyVersion || 0}</td>
                      <td>${a.fileCount || 0}</td>
                      <td>${relTime(a.lastSeen)}</td>
                      <td><button class="btn ghost small js-scan" data-id="${esc(a.id)}" data-name="${esc(a.name)}">立即扫描</button></td>
                    </tr>`,
                  )
                  .join('')
              : emptyRow(8, '暂无终端。请到「终端接入」生成令牌并安装客户端。')
          }
        </tbody>
      </table>
    </div>
  </section>`;

  $('#agents-refresh', el)?.addEventListener('click', () => render().catch(() => {}));
  $$('.js-scan', el).forEach((btn) =>
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await api(`/api/admin/agents/${encodeURIComponent(btn.dataset.id)}/scan`, { method: 'POST' });
        toast(`已向 ${btn.dataset.name} 下发扫描任务`);
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        btn.disabled = false;
      }
    }),
  );
}

async function renderAudit(el, seq) {
  const params = new URLSearchParams({ limit: '200' });
  if (state.audit.action) params.set('action', state.audit.action);
  if (state.audit.result) params.set('result', state.audit.result);
  if (state.audit.q) params.set('q', state.audit.q);
  const data = await api(`/api/admin/audit?${params.toString()}`);
  if (seq !== renderSeq) return;

  const actionOptions = ['', ...Object.keys(ACTIONS)]
    .map((a) => `<option value="${a}" ${state.audit.action === a ? 'selected' : ''}>${a ? ACTIONS[a].label : '全部动作'}</option>`)
    .join('');
  const resultOptions = ['', 'success', 'denied', 'failed']
    .map((r) => `<option value="${r}" ${state.audit.result === r ? 'selected' : ''}>${r ? RESULT[r].label : '全部结果'}</option>`)
    .join('');

  el.innerHTML = `
  <section class="panel">
    <div class="panel-head">
      <div><h3 class="panel-title">审计日志</h3><p class="panel-sub">匹配 ${data.total} 条，显示最近 ${data.items.length} 条</p></div>
      <div class="toolbar-right"><button class="btn ghost small" id="audit-export">导出 CSV</button></div>
    </div>
    <div class="toolbar">
      <div class="field"><label>动作</label><select id="f-action">${actionOptions}</select></div>
      <div class="field"><label>结果</label><select id="f-result">${resultOptions}</select></div>
      <div class="field grow"><label>关键字</label><input id="f-q" placeholder="路径 / 终端 / 进程 / 详情" value="${esc(state.audit.q)}"></div>
      <button class="btn primary small" id="f-apply">查询</button>
      <button class="btn ghost small" id="f-reset">重置</button>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>时间</th><th>终端</th><th>动作</th><th>对象路径 / 详情</th><th>进程</th><th>结果</th></tr></thead>
        <tbody>
          ${
            data.items.length
              ? data.items
                  .map(
                    (e) => `<tr>
                      <td class="nowrap">${fmt(e.ts)}</td>
                      <td>${esc(e.agentName)}</td>
                      <td>${actionChip(e.action)}</td>
                      <td>
                        <div class="mono ellipsis" title="${esc(e.path)}">${esc(e.path || '—')}</div>
                        ${e.detail ? `<div class="cell-sub" title="${esc(e.detail)}">${esc(e.detail)}</div>` : ''}
                      </td>
                      <td class="mono ellipsis">${esc(e.process || '—')}</td>
                      <td>${resultChip(e.result)}</td>
                    </tr>`,
                  )
                  .join('')
              : emptyRow(6, '没有匹配的审计记录')
          }
        </tbody>
      </table>
    </div>
  </section>`;

  const apply = () => {
    state.audit.action = $('#f-action', el).value;
    state.audit.result = $('#f-result', el).value;
    state.audit.q = $('#f-q', el).value.trim();
    renderAudit(el, seq).catch((err) => toast(err.message, 'error'));
  };
  $('#f-apply', el)?.addEventListener('click', apply);
  $('#f-reset', el)?.addEventListener('click', () => {
    state.audit = { action: '', result: '', q: '' };
    renderAudit(el, seq).catch((err) => toast(err.message, 'error'));
  });
  $('#f-q', el)?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') apply();
  });
  $('#audit-export', el)?.addEventListener('click', exportAudit);
}

async function exportAudit() {
  try {
    const res = await fetch('/api/admin/audit/export.csv', {
      headers: { authorization: `Bearer ${state.token}` },
    });
    if (!res.ok) throw new Error('导出失败');
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secuguard-audit-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    toast('审计日志已导出');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function renderFiles(el, seq) {
  const params = new URLSearchParams({ limit: '500' });
  if (state.files.q) params.set('q', state.files.q);
  const data = await api(`/api/admin/files?${params.toString()}`);
  if (seq !== renderSeq) return;

  el.innerHTML = `
  <section class="panel">
    <div class="panel-head">
      <div><h3 class="panel-title">文件清单</h3><p class="panel-sub">共 ${data.total} 个受控文档</p></div>
    </div>
    <div class="toolbar">
      <div class="field grow"><label>搜索</label><input id="files-q" placeholder="路径 / 终端名称" value="${esc(state.files.q)}"></div>
      <button class="btn primary small" id="files-search">查询</button>
      <button class="btn ghost small" id="files-clear">清空</button>
    </div>
    <div class="table-wrap">
      <table class="data">
        <thead><tr><th>文件路径</th><th>终端</th><th>状态</th><th>大小</th><th>SM3 摘要</th><th>更新时间</th></tr></thead>
        <tbody>
          ${
            data.items.length
              ? data.items
                  .map((f) => {
                    const meta = FILE_STATE[f.state] || FILE_STATE.UNKNOWN;
                    return `<tr>
                      <td><div class="mono ellipsis" title="${esc(f.path)}">${esc(f.path)}</div></td>
                      <td>${esc(f.agentName)}</td>
                      <td><span class="chip ${meta.tone}">${meta.label}</span></td>
                      <td class="nowrap">${bytes(f.size)}</td>
                      <td class="mono ellipsis" title="${esc(f.digest)}">${esc(f.digest ? `${f.digest.slice(0, 16)}…` : '—')}</td>
                      <td class="nowrap">${fmt(f.updatedAt)}</td>
                    </tr>`;
                  })
                  .join('')
              : emptyRow(6, '暂无文件上报')
          }
        </tbody>
      </table>
    </div>
  </section>`;

  const search = () => {
    state.files.q = $('#files-q', el).value.trim();
    renderFiles(el, seq).catch((err) => toast(err.message, 'error'));
  };
  $('#files-search', el)?.addEventListener('click', search);
  $('#files-q', el)?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') search();
  });
  $('#files-clear', el)?.addEventListener('click', () => {
    state.files.q = '';
    renderFiles(el, seq).catch((err) => toast(err.message, 'error'));
  });
}

function switchRow(id, title, desc, checked) {
  return `<label class="switch-row">
    <span><b>${esc(title)}</b><small>${esc(desc)}</small></span>
    <input type="checkbox" id="${id}" ${checked ? 'checked' : ''}>
    <i class="switch"></i>
  </label>`;
}

async function renderPolicy(el, seq) {
  const { policy } = await api('/api/admin/policy');
  if (seq !== renderSeq) return;
  el.innerHTML = `
  <div class="grid-2 policy-grid">
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">策略编辑</h3><p class="panel-sub">保存后版本 +1，终端在下次心跳（≤20 秒）内生效</p></div>
        <span class="chip neutral">v${policy.version}</span>
      </div>
      <div class="panel-body form">
        <div class="field">
          <label>策略名称</label>
          <input id="p-name" value="${esc(policy.name)}">
        </div>
        <div class="field">
          <label>保护目录（每行一个）</label>
          <textarea id="p-paths" rows="6" placeholder="例如 /Users/xxx/加密文档 或 D:/SecureDocs">${esc(policy.paths.join('\n'))}</textarea>
          <small>Windows 建议填写反斜杠绝对路径；MVP 阶段不做目录存在性校验，终端会跳过不存在的路径。</small>
        </div>
        <div class="switches">
          ${switchRow('p-encrypt', '新文件自动加密', '保护目录内新建或复制的文档落盘即加密', policy.encryptNewFiles)}
          ${switchRow('p-read', '审计文件读取', '记录受控文档的读取行为；Windows 依赖安全日志 4663 事件', policy.auditRead)}
          ${switchRow('p-write', '审计文件写入', '记录受控文档的写入行为', policy.auditWrite)}
          ${switchRow('p-allow', '允许授权解密', '关闭后，终端所有打开请求都会被拒绝并记为审计事件', policy.allowDecrypt)}
        </div>
        <div class="field">
          <label>策略备注</label>
          <textarea id="p-note" rows="3">${esc(policy.note || '')}</textarea>
        </div>
        <div class="form-actions">
          <button class="btn primary" id="p-save">保存并下发</button>
          <button class="btn ghost" id="p-reload">重新加载</button>
        </div>
      </div>
    </section>
    <aside class="panel">
      <div class="panel-head"><div><h3 class="panel-title">策略说明</h3></div></div>
      <div class="panel-body copy">
        <p>当前版本 <b>v${policy.version}</b>，更新于 ${fmt(policy.updatedAt)}。</p>
        <p>终端每次心跳都会拉取策略；版本变化时写入「策略生效」审计，并按新的保护目录重新扫描。</p>
        <p>Windows 终端使用 NTFS EFS 做落盘透明加密；macOS 终端使用 SM4-CTR + HMAC-SM3 加密容器（.sgc），通过授权打开。</p>
        <p>终端与服务的密钥交换使用 SM2；文件密钥由服务端主密钥包裹保存，终端不落盘明文密钥。</p>
        <p class="muted">关闭「允许授权解密」后，审计中会持续出现「拒绝打开」记录，可用于验证管控链路是否生效。</p>
      </div>
    </aside>
  </div>`;

  $('#p-reload', el)?.addEventListener('click', () => render().catch(() => {}));
  $('#p-save', el)?.addEventListener('click', async () => {
    const btn = $('#p-save', el);
    btn.disabled = true;
    try {
      const body = {
        name: $('#p-name', el).value.trim(),
        paths: $('#p-paths', el)
          .value.split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        note: $('#p-note', el).value,
        encryptNewFiles: $('#p-encrypt', el).checked,
        auditRead: $('#p-read', el).checked,
        auditWrite: $('#p-write', el).checked,
        allowDecrypt: $('#p-allow', el).checked,
      };
      const res = await api('/api/admin/policy', { method: 'PUT', body });
      toast(`策略已更新到 v${res.policy.version}`);
      renderPolicy(el, renderSeq).catch(() => {});
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });
}

async function renderDeploy(el, seq) {
  const { items: tokens } = await api('/api/admin/enroll-tokens');
  if (seq !== renderSeq) return;
  const serverUrl = location.origin;
  const token = state.deployToken || (tokens[0] && tokens[0].token) || '<接入令牌>';

  el.innerHTML = `
  <div class="alert info"><b>本期范围</b>Windows（NTFS EFS 落盘透明加密）+ macOS（容器加密 / 授权打开）双客户端；服务端与管理台统一 Go 技术栈，默认国密算法。Windows 端的透明加密与安全日志采集需在 Windows 机器上验证。</div>
  <div class="grid-2">
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">接入令牌</h3><p class="panel-sub">终端首次注册使用，可重复使用</p></div>
      </div>
      <div class="panel-body">
        ${state.deployToken ? `<div class="alert info" style="margin-bottom:14px">最新令牌：<span class="mono">${esc(state.deployToken)}</span></div>` : ''}
        <div class="inline-form">
          <input id="tk-name" placeholder="令牌名称，如 财务部批次-01">
          <button class="btn primary small" id="tk-create">生成令牌</button>
        </div>
        <div class="table-wrap">
          <table class="data">
            <thead><tr><th>名称</th><th>令牌</th><th>使用次数</th><th>创建时间</th></tr></thead>
            <tbody>
              ${
                tokens.length
                  ? tokens
                      .map(
                        (t) => `<tr>
                          <td>${esc(t.name)}</td>
                          <td class="mono ellipsis" title="${esc(t.token)}">${esc(t.token)}</td>
                          <td>${t.usedCount || 0}</td>
                          <td>${fmt(t.createdAt)}</td>
                        </tr>`,
                      )
                      .join('')
                  : emptyRow(4, '还没有接入令牌，先生成一个')
              }
            </tbody>
          </table>
        </div>
      </div>
    </section>
    <section class="panel">
      <div class="panel-head">
        <div><h3 class="panel-title">Windows 终端安装</h3><p class="panel-sub">Windows 10/11 专业版 · NTFS · 以目标登录用户身份运行（EFS 密钥随用户绑定）</p></div>
      </div>
      <div class="panel-body steps">
        <div class="step">
          <h4>1. 在开发机交叉编译终端</h4>
          <div class="code"><pre id="cmd-win-0"></pre><button class="copy-btn js-copy" data-target="cmd-win-0">复制</button></div>
        </div>
        <div class="step">
          <h4>2. 拷贝 dist/ 与 scripts/ 到 Windows，以管理员 PowerShell 安装</h4>
          <div class="code"><pre id="cmd-win-1"></pre><button class="copy-btn js-copy" data-target="cmd-win-1">复制</button></div>
        </div>
        <div class="step">
          <h4>3. 验证透明加密</h4>
          <p class="muted">在资源管理器中对保护目录内的文档右键「属性 → 高级」，「加密内容以便保护数据」应处于勾选状态；用 Office 打开文档应无感解密，审计页出现「读取文件」事件。</p>
        </div>
        <p class="hint">安装脚本会为当前用户注册登录自启动任务，并启用文件系统审计策略与 SACL。多人共用电脑需逐用户安装。二期将改为内核 minifilter + 系统服务，支持集中密钥托管、进程白名单与外发管控。</p>
      </div>
    </section>
  </div>
  <section class="panel">
    <div class="panel-head">
      <div><h3 class="panel-title">macOS 客户端</h3><p class="panel-sub">本机即可完整验证接入、国密加密、授权打开与审计闭环</p></div>
    </div>
    <div class="panel-body steps">
      <div class="step">
        <h4>1. 构建并接入</h4>
        <div class="code"><pre id="cmd-mac-build"></pre><button class="copy-btn js-copy" data-target="cmd-mac-build">复制</button></div>
        <div class="code" style="margin-top:8px"><pre id="cmd-mac-1"></pre><button class="copy-btn js-copy" data-target="cmd-mac-1">复制</button></div>
      </div>
      <div class="step">
        <h4>2. 运行代理（每 20 秒心跳并扫描保护目录）</h4>
        <div class="code"><pre id="cmd-mac-2"></pre><button class="copy-btn js-copy" data-target="cmd-mac-2">复制</button></div>
      </div>
      <div class="step">
        <h4>3. 授权打开加密文档</h4>
        <div class="code"><pre id="cmd-mac-3"></pre><button class="copy-btn js-copy" data-target="cmd-mac-3">复制</button></div>
      </div>
      <p class="hint">macOS 采用「加密容器 + 授权打开」：受控目录内文件落盘为 .sgc 容器，打开需服务端授权并写审计，应用退出后自动清理临时明文。内核级无感透明加密将在后续以 FSKit / EndpointSecurity 方案实现。</p>
    </div>
  </section>`;

  $('#cmd-win-0', el).textContent = 'GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/secuguard-agent.exe ./cmd/agent';
  $('#cmd-win-1', el).textContent = String.raw`cd <仓库目录>
powershell -ExecutionPolicy Bypass -File .\scripts\install-agent-windows.ps1 ` + `-ServerUrl ${serverUrl} -EnrollToken ${token} -AgentName PC-001`;
  $('#cmd-mac-build', el).textContent = 'go build -trimpath -o dist/secuguard-agent ./cmd/agent';
  $('#cmd-mac-1', el).textContent = `./dist/secuguard-agent enroll --server ${serverUrl} --token ${token} --name MAC-001`;
  $('#cmd-mac-2', el).textContent = './dist/secuguard-agent run --config agent.json';
  $('#cmd-mac-3', el).textContent = './dist/secuguard-agent open --view "<受控文档>.sgc"';

  $('#tk-create', el)?.addEventListener('click', async () => {
    const btn = $('#tk-create', el);
    btn.disabled = true;
    try {
      const name = $('#tk-name', el).value.trim() || '未命名令牌';
      const res = await api('/api/admin/enroll-tokens', { method: 'POST', body: { name } });
      state.deployToken = res.token.token;
      toast('接入令牌已生成');
      renderDeploy(el, renderSeq).catch(() => {});
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  $$('.js-copy', el).forEach((btn) =>
    btn.addEventListener('click', async () => {
      const target = document.getElementById(btn.dataset.target);
      if (!target) return;
      try {
        await navigator.clipboard.writeText(target.textContent.trim());
        toast('已复制到剪贴板');
      } catch {
        toast('复制失败，请手动选择文本', 'error');
      }
    }),
  );
}

/* ---------------- 启动 ---------------- */

function boot() {
  buildNav();
  $('#login-form').addEventListener('submit', onLogin);
  $('#logout-btn').addEventListener('click', () => logout());
  $('#refresh-btn').addEventListener('click', () => render().catch(() => {}));
  window.addEventListener('hashchange', () => {
    if (!state.token) return;
    render().catch(() => {});
  });

  if (state.token) {
    state.view = currentView();
    showApp();
    render().catch(() => {});
  } else {
    showLogin();
  }
}

boot();
