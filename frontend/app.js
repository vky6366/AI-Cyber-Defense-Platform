/* Kavach AI console — dependency-free vanilla JS.
 * All untrusted data (logs, reports, names) is escaped before touching innerHTML.
 */
'use strict';

const state = {
  token: localStorage.getItem('kavach_token') || null,
  user: null,
  org: null,
  role: null,
  view: 'overview',
  selectedFiles: [],
  currentIncident: null,
  usage: null,
  clients: [],
};

const $ = (id) => document.getElementById(id);

function esc(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toast(message, kind) {
  const el = $('toast');
  el.textContent = message;
  el.className = 'toast show ' + (kind || '');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => { el.className = 'toast'; }, 3500);
}

// --------------------------------------------------------------------------- API helper
async function api(path, options) {
  const opts = Object.assign({ method: 'GET' }, options || {});
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers['Authorization'] = 'Bearer ' + state.token;
  let body = opts.body;
  if (opts.formData) {
    body = opts.formData;
  } else if (body && !(body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const res = await fetch(path, { method: opts.method, headers, body });
  let data = null;
  const text = await res.text();
  try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
  if (res.status === 401) {
    if (!opts.ignore401) logout();
    throw new Error((data && data.detail) || 'Session expired. Please sign in again.');
  }
  if (!res.ok) {
    let detail = data && data.detail;
    if (detail && typeof detail === 'object') detail = 'Invalid request.';
    throw new Error(detail || ('Request failed (' + res.status + ')'));
  }
  return data;
}

// --------------------------------------------------------------------------- markdown (safe)
function inlineMd(text) {
  const codes = [];
  let s = text.replace(/`([^`]+)`/g, (m, c) => {
    codes.push('<code>' + c + '</code>');
    return '\u0000' + (codes.length - 1) + '\u0000';
  });
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, '$1<em>$2</em>');
  s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  s = s.replace(/\u0000(\d+)\u0000/g, (m, i) => codes[Number(i)]);
  return s;
}

function renderMarkdown(md) {
  if (!md) return '';
  const lines = String(md).replace(/\r\n/g, '\n').split('\n');
  const out = [];
  let i = 0;
  const isTableLine = (l) => /^\s*\|.*\|\s*$/.test(l);
  const isTableSep = (l) => /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(l) && l.indexOf('-') !== -1;

  while (i < lines.length) {
    const line = lines[i];

    if (/^\s*```/.test(line)) {
      i++;
      const buf = [];
      while (i < lines.length && !/^\s*```/.test(lines[i])) { buf.push(lines[i]); i++; }
      i++;
      out.push('<pre><code>' + esc(buf.join('\n')) + '</code></pre>');
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      const level = Math.min(h[1].length + 1, 5);
      out.push('<h' + level + '>' + inlineMd(esc(h[2].trim())) + '</h' + level + '>');
      i++;
      continue;
    }
    if (/^\s*---+\s*$/.test(line)) { out.push('<hr />'); i++; continue; }
    if (isTableLine(line) && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      const splitRow = (l) => l.trim().replace(/^\|/, '').replace(/\|$/, '')
        .split(/(?<!\\)\|/).map((c) => c.trim().replace(/\\\|/g, '|'));
      const head = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && isTableLine(lines[i])) { rows.push(splitRow(lines[i])); i++; }
      let html = '<div class="table-wrap"><table><thead><tr>';
      head.forEach((c) => { html += '<th>' + inlineMd(esc(c)) + '</th>'; });
      html += '</tr></thead><tbody>';
      rows.forEach((r) => {
        html += '<tr>';
        for (let c = 0; c < head.length; c++) html += '<td>' + inlineMd(esc(r[c] || '')) + '</td>';
        html += '</tr>';
      });
      html += '</tbody></table></div>';
      out.push(html);
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ''));
        i++;
      }
      out.push('<ul>' + items.map((it) => '<li>' + inlineMd(esc(it)) + '</li>').join('') + '</ul>');
      continue;
    }
    if (/^\s*\d+\.\s+/.test(line)) {
      const items = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*\d+\.\s+/, ''));
        i++;
      }
      out.push('<ol>' + items.map((it) => '<li>' + inlineMd(esc(it)) + '</li>').join('') + '</ol>');
      continue;
    }
    if (!line.trim()) { i++; continue; }
    const para = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4})\s+/.test(lines[i]) && !/^\s*[-*]\s+/.test(lines[i])
      && !/^\s*\d+\.\s+/.test(lines[i]) && !/^\s*```/.test(lines[i]) && !isTableLine(lines[i])) {
      para.push(lines[i]);
      i++;
    }
    out.push('<p>' + inlineMd(esc(para.join(' '))) + '</p>');
  }
  return out.join('\n');
}

// --------------------------------------------------------------------------- auth
function showAuth() {
  $('app-view').classList.add('hidden');
  $('auth-view').classList.remove('hidden');
}

function logout() {
  localStorage.removeItem('kavach_token');
  state.token = null;
  state.user = null;
  state.org = null;
  state.role = null;
  $('login-password').value = '';
  $('signup-result').classList.add('hidden');
  $('signup-form').classList.add('hidden');
  $('login-form').classList.remove('hidden');
  $('tab-login').classList.add('active');
  $('tab-signup').classList.remove('active');
  showAuth();
}

function switchAuthTab(tab) {
  const isLogin = tab === 'login';
  $('login-form').classList.toggle('hidden', !isLogin);
  $('signup-form').classList.toggle('hidden', isLogin);
  $('signup-result').classList.add('hidden');
  $('tab-login').classList.toggle('active', isLogin);
  $('tab-signup').classList.toggle('active', !isLogin);
  $('login-error').textContent = '';
  $('signup-error').textContent = '';
}

async function enterApp() {
  const me = await api('/api/v1/auth/me');
  state.org = me.org;
  state.role = me.principal.role;
  state.user = me.user || { name: me.principal.name || 'API key', email: me.principal.email || '' };
  $('nav-audit').classList.toggle('hidden', state.role !== 'owner');
  $('nav-leads').classList.toggle('hidden', state.role !== 'owner');
  // Viewers are read-only: hide creation forms.
  const canWrite = state.role !== 'viewer';
  ['client-form', 'suppression-form', 'rule-form', 'notify-form'].forEach((id) => {
    const el = $(id);
    if (el) el.classList.toggle('hidden', !canWrite);
  });
  $('auth-view').classList.add('hidden');
  $('app-view').classList.remove('hidden');
  $('org-name').textContent = state.org.name;
  $('user-line').textContent = (state.user.name || state.user.email || '') + ' · ' + state.role;
  await loadClients();
  switchView('overview');
}

// --------------------------------------------------------------------------- navigation
const VIEW_TITLES = {
  overview: 'Overview',
  incidents: 'Incidents',
  clients: 'Clients',
  tuning: 'Tuning',
  notifications: 'Alerts',
  'api-keys': 'API keys',
  team: 'Team',
  leads: 'Leads',
  audit: 'Audit log',
};
const ALL_VIEWS = ['overview', 'incidents', 'clients', 'tuning', 'notifications', 'api-keys', 'team', 'leads', 'audit'];

function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  ALL_VIEWS.forEach((v) => {
    const el = $('view-' + v);
    if (el) el.classList.toggle('hidden', v !== view);
  });
  $('view-title').textContent = VIEW_TITLES[view] || view;
  if (view === 'overview') loadOverview();
  if (view === 'incidents') loadIncidents();
  if (view === 'clients') loadClients();
  if (view === 'tuning') { loadSuppressions(); loadCustomRules(); }
  if (view === 'notifications') loadNotifications();
  if (view === 'api-keys') loadApiKeys();
  if (view === 'team') loadTeam();
  if (view === 'leads') loadLeads();
  if (view === 'audit') loadAudit();
}

// --------------------------------------------------------------------------- clients
function fillClientSelects() {
  const ingest = $('ingest-client');
  const filter = $('filter-client');
  const ingestValue = ingest.value;
  const filterValue = filter.value;
  const active = state.clients.filter((c) => c.is_active);
  ingest.innerHTML = '<option value="">— Unassigned / internal —</option>' +
    active.map((c) => '<option value="' + esc(c.id) + '">' + esc(c.name) + '</option>').join('');
  filter.innerHTML = '<option value="">All clients</option>' +
    state.clients.map((c) => '<option value="' + esc(c.id) + '">' + esc(c.name) + (c.is_active ? '' : ' (archived)') + '</option>').join('');
  ingest.value = active.some((c) => c.id === ingestValue) ? ingestValue : '';
  filter.value = state.clients.some((c) => c.id === filterValue) ? filterValue : '';
}

async function loadClients() {
  try {
    const data = await api('/api/v1/clients');
    state.clients = data.items || [];
    fillClientSelects();
    const el = $('clients-table');
    if (!el) return;
    if (!state.clients.length) {
      el.innerHTML = '<p class="muted empty">No clients yet. Add your first end client above (optional for single-company teams).</p>';
      return;
    }
    const canWrite = state.role !== 'viewer';
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Client</th><th>Contact</th><th>Incidents</th><th>Status</th><th></th></tr></thead><tbody>' +
      state.clients.map((c) =>
        '<tr><td><strong>' + esc(c.name) + '</strong>' + (c.notes ? '<div class="muted tiny">' + esc(c.notes) + '</div>' : '') + '</td>' +
        '<td>' + esc(c.contact_email || '—') + '</td>' +
        '<td>' + esc(c.incident_count || 0) + '</td>' +
        '<td>' + (c.is_active ? '<span class="badge st-approved">active</span>' : '<span class="badge st-rejected">archived</span>') + '</td>' +
        '<td>' + (canWrite ? '<button class="btn small" type="button" data-toggle-client="' + esc(c.id) + '" data-active="' + (c.is_active ? '1' : '0') + '">' + (c.is_active ? 'Archive' : 'Restore') + '</button>' : '') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
    el.querySelectorAll('[data-toggle-client]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/v1/clients/' + encodeURIComponent(btn.dataset.toggleClient), {
            method: 'PATCH', body: { is_active: btn.dataset.active !== '1' },
          });
          toast(btn.dataset.active === '1' ? 'Client archived' : 'Client restored', 'success');
          loadClients();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
  } catch (e) { /* non-fatal for overview */ }
}

// --------------------------------------------------------------------------- overview
async function loadUsage() {
  try {
    const u = await api('/api/v1/usage', { ignore401: true });
    state.usage = u;
    $('usage-chip').textContent = (u.plan_label || u.plan) + ' · ' + u.incidents_used + '/' + u.incident_limit + ' incidents this month';
  } catch (e) { /* non fatal */ }
}

function sevClass(sev) {
  const s = String(sev || '').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(s) ? 'sev-' + s : 'sev-low';
}

function statusClass(status) {
  const s = String(status || '');
  if (['open', 'pending_approval', 'approved', 'rejected', 'closed'].includes(s)) return 'st-' + s;
  return 'st-open';
}

function incidentRow(inc) {
  const mitre = (inc.mitre || []).slice(0, 4).map((m) => esc(m.technique)).join(' ');
  const clientBadge = inc.client_name ? '<span class="badge st-open">' + esc(inc.client_name) + '</span>' : '';
  return (
    '<button class="incident-row" type="button" data-incident="' + esc(inc.id) + '">' +
      '<div class="ir-main">' +
        '<div class="ir-title">' + esc(inc.title) + '</div>' +
        '<div class="ir-sub">' + esc((inc.created_at || '').replace('T', ' ').replace('Z', ' UTC')) +
          (inc.source_ips && inc.source_ips.length ? ' · ' + esc(inc.source_ips.join(', ')) : '') +
          ' · ' + esc(inc.event_count) + ' events' +
          (mitre ? ' · ' + mitre : '') +
        '</div>' +
      '</div>' +
      '<div class="ir-badges">' + clientBadge +
        '<span class="badge ' + sevClass(inc.severity) + '">' + esc(inc.severity) + '</span>' +
        '<span class="badge ' + statusClass(inc.status) + '">' + esc(String(inc.status).replace('_', ' ')) + '</span>' +
      '</div>' +
    '</button>'
  );
}

function bindIncidentRows(container) {
  container.querySelectorAll('[data-incident]').forEach((el) => {
    el.addEventListener('click', () => openIncident(el.dataset.incident));
  });
}

async function loadOverview() {
  loadUsage();
  try {
    const s = await api('/api/v1/stats');
    $('stat-open-high').textContent = s.open_high_severity;
    $('stat-pending').textContent = s.pending_approval;
    $('stat-month').textContent = s.incidents_this_month;
    $('stat-total').textContent = s.total_incidents;
    const b = s.by_severity || {};
    $('stat-sev-breakdown').textContent = 'Critical ' + (b.Critical || 0) + ' · High ' + (b.High || 0) + ' · Med ' + (b.Medium || 0) + ' · Low ' + (b.Low || 0);
    const recent = $('recent-list');
    if (!s.recent || !s.recent.length) {
      recent.innerHTML = '<p class="muted empty">No incidents yet. Upload logs or run the sample attack to see Kavach in action.</p>';
    } else {
      recent.innerHTML = s.recent.map(incidentRow).join('');
      bindIncidentRows(recent);
    }
  } catch (e) {
    toast(e.message, 'error');
  }
}

// --------------------------------------------------------------------------- ingest
function renderFileList() {
  const el = $('file-list');
  el.innerHTML = state.selectedFiles.map((f) => '<span class="file-chip">' + esc(f.name) + ' <em>' + Math.ceil(f.size / 1024) + ' KB</em></span>').join('');
}

function showIngestResult(data) {
  const box = $('ingest-message');
  box.classList.remove('hidden', 'error', 'success');
  if (!data) { box.classList.add('hidden'); return; }
  box.classList.add(data.stats.incidents_created ? 'success' : '');
  let html = '<div class="result-title">' + esc(data.message) + '</div>';
  html += '<div class="result-stats">Events: ' + esc(data.stats.events_parsed) +
    ' · Rules evaluated: ' + esc(data.stats.rules_evaluated) +
    ' · Incidents: ' + esc(data.stats.incidents_created) +
    ' · AI draft: ' + (data.stats.llm_used ? 'used' : 'not used (deterministic report)') + '</div>';
  if (data.incidents && data.incidents.length) {
    html += '<div class="result-incidents">' + data.incidents.map(incidentRow).join('') + '</div>';
  }
  box.innerHTML = html;
  bindIncidentRows(box);
  loadOverview();
}

async function analyzeLogs() {
  const btn = $('analyze-btn');
  btn.disabled = true;
  try {
    const pasted = $('json-logs').value.trim();
    const clientId = $('ingest-client').value;
    let data;
    if (state.selectedFiles.length) {
      const fd = new FormData();
      state.selectedFiles.forEach((f) => fd.append('files', f, f.name));
      if (clientId) fd.append('client_id', clientId);
      data = await api('/api/v1/ingest', { method: 'POST', formData: fd });
    } else if (pasted) {
      let parsed;
      try { parsed = JSON.parse(pasted); } catch (e) { throw new Error('Pasted logs are not valid JSON.'); }
      const logs = Array.isArray(parsed) ? parsed : (parsed && Array.isArray(parsed.logs) ? parsed.logs : null);
      if (!logs) throw new Error('Paste a JSON array of log objects.');
      const body = { logs, source_name: 'manual-paste' };
      if (clientId) body.client_id = clientId;
      data = await api('/api/v1/ingest/json', { method: 'POST', body });
    } else {
      throw new Error('Choose log files or paste JSON logs first.');
    }
    showIngestResult(data);
    state.selectedFiles = [];
    $('file-input').value = '';
    renderFileList();
    $('json-logs').value = '';
  } catch (e) {
    const box = $('ingest-message');
    box.classList.remove('hidden', 'success');
    box.classList.add('error');
    box.innerHTML = '<div class="result-title">' + esc(e.message) + '</div>';
    toast(e.message, 'error');
  } finally {
    btn.disabled = false;
  }
}

async function runSample() {
  const btn = $('sample-btn');
  btn.disabled = true;
  try {
    const clientId = $('ingest-client').value;
    const url = '/api/v1/demo/sample' + (clientId ? '?client_id=' + encodeURIComponent(clientId) : '');
    const data = await api(url, { method: 'POST' });
    showIngestResult(data);
    toast('Sample attack analysed', 'success');
  } catch (e) {
    toast(e.message, 'error');
  } finally {
    btn.disabled = false;
  }
}

// --------------------------------------------------------------------------- incidents
async function loadIncidents() {
  const params = new URLSearchParams();
  const sev = $('filter-severity').value;
  const st = $('filter-status').value;
  const client = $('filter-client').value;
  if (sev) params.set('severity', sev);
  if (st) params.set('status', st);
  if (client) params.set('client_id', client);
  params.set('limit', '100');
  try {
    const data = await api('/api/v1/incidents?' + params.toString());
    const list = $('incidents-list');
    $('incidents-count').textContent = (data.total || 0) + ' incident(s)';
    if (!data.items.length) {
      list.innerHTML = '<p class="muted empty">No incidents match these filters.</p>';
    } else {
      list.innerHTML = data.items.map(incidentRow).join('');
      bindIncidentRows(list);
    }
  } catch (e) { toast(e.message, 'error'); }
}

function renderIntel(intel) {
  if (!intel || !intel.length) return '<p class="muted">No threat intelligence rows.</p>';
  return '<div class="intel-grid">' + intel.map((row) => {
    const verdict = String(row.verdict || 'unknown');
    return '<div class="intel-card">' +
      '<div class="intel-ip">' + esc(row.indicator) + '</div>' +
      '<div class="intel-verdict v-' + esc(verdict.replace(/[^a-z_]/g, '')) + '">' + esc(verdict.replace('_', ' ')) + '</div>' +
      '<div class="muted tiny">' + esc(row.source || '') + (row.score !== null && row.score !== undefined ? ' · score ' + esc(row.score) : '') + (row.country ? ' · ' + esc(row.country) : '') + '</div>' +
    '</div>';
  }).join('') + '</div>';
}

function renderEvidence(events) {
  if (!events || !events.length) return '<p class="muted">No events recorded.</p>';
  let html = '<div class="table-wrap"><table class="evidence-table"><thead><tr>' +
    '<th>Time (UTC)</th><th>Source</th><th>Event</th><th>Source IP</th><th>User</th><th>Detail</th></tr></thead><tbody>';
  events.forEach((ev) => {
    const meta = ev.meta || {};
    let detail = '';
    if (meta.command) detail = meta.command;
    else if (meta.path) detail = (meta.method || '') + ' ' + meta.path + (meta.status !== undefined ? ' → ' + meta.status : '');
    else detail = ev.raw || '';
    html += '<tr>' +
      '<td class="mono">' + esc((ev.ts || 'unknown').replace('T', ' ').replace('Z', '')) + '</td>' +
      '<td>' + esc(ev.source) + '</td>' +
      '<td>' + esc(ev.event_type) + '</td>' +
      '<td class="mono">' + esc(ev.source_ip || '–') + '</td>' +
      '<td>' + esc(ev.username || '–') + '</td>' +
      '<td class="mono wrap">' + esc(detail) + '</td>' +
    '</tr>';
  });
  html += '</tbody></table></div>';
  html += '<details class="raw-evidence"><summary>Raw evidence (' + events.length + ' events)</summary>';
  events.forEach((ev) => {
    html += '<pre class="raw-line">' + esc(ev.raw || '') + '</pre>';
  });
  html += '</details>';
  return html;
}

async function openIncident(id) {
  try {
    const inc = await api('/api/v1/incidents/' + encodeURIComponent(id));
    state.currentIncident = inc;
    $('im-title').textContent = inc.title;
    const clientMeta = inc.client_name ? '<span class="meta-item">Client: ' + esc(inc.client_name) + '</span>' : '';
    $('im-meta').innerHTML =
      '<span class="badge ' + sevClass(inc.severity) + '">' + esc(inc.severity) + '</span>' +
      '<span class="badge ' + statusClass(inc.status) + '">' + esc(String(inc.status).replace('_', ' ')) + '</span>' +
      clientMeta +
      '<span class="meta-item">Risk ' + esc(inc.risk_score) + '/100</span>' +
      '<span class="meta-item">Confidence ' + Math.round((inc.confidence || 0) * 100) + '%</span>' +
      '<span class="meta-item">' + esc((inc.created_at || '').replace('T', ' ').replace('Z', ' UTC')) + '</span>';
    $('im-share-result').classList.add('hidden');
    $('im-share-result').innerHTML = '';

    let body = '';
    body += '<div class="summary-box"><div class="tiny muted">EXECUTIVE SUMMARY</div><p>' + esc(inc.executive_summary || '') + '</p></div>';
    if (inc.source_ips && inc.source_ips.length) {
      body += '<div class="meta-row"><span class="meta-label">Source IPs</span> ' + inc.source_ips.map((ip) => '<code>' + esc(ip) + '</code>').join(' ') + '</div>';
    }
    body += '<div class="report-md">' + renderMarkdown(inc.report_markdown || '') + '</div>';
    body += '<h3 class="section-title">Threat intelligence</h3>' + renderIntel(inc.intel);
    body += '<h3 class="section-title">Evidence timeline</h3>' + renderEvidence(inc.events);

    $('im-body').innerHTML = body;
    const actions = $('im-actions');
    if (inc.status === 'pending_approval' && state.role !== 'viewer') {
      actions.classList.remove('hidden');
      $('im-notes').value = '';
    } else {
      actions.classList.add('hidden');
      if (inc.analyst_notes) {
        $('im-body').insertAdjacentHTML('beforeend',
          '<div class="summary-box"><div class="tiny muted">ANALYST NOTES</div><p>' + esc(inc.analyst_notes) + '</p></div>');
      }
    }
    $('incident-modal').classList.remove('hidden');
  } catch (e) { toast(e.message, 'error'); }
}

function closeModal() {
  $('incident-modal').classList.add('hidden');
  state.currentIncident = null;
}

async function decideIncident(approved) {
  const inc = state.currentIncident;
  if (!inc) return;
  const notes = $('im-notes').value.trim();
  try {
    await api('/api/v1/incidents/' + encodeURIComponent(inc.id) + (approved ? '/approve' : '/reject'), {
      method: 'POST',
      body: { approved, notes },
    });
    toast(approved ? 'Incident approved' : 'Incident rejected', 'success');
    closeModal();
    if (state.view === 'overview') loadOverview();
    if (state.view === 'incidents') loadIncidents();
  } catch (e) { toast(e.message, 'error'); }
}

async function downloadPdf() {
  const inc = state.currentIncident;
  if (!inc) return;
  try {
    const res = await fetch('/api/v1/incidents/' + encodeURIComponent(inc.id) + '/report.pdf', {
      headers: { Authorization: 'Bearer ' + state.token },
    });
    if (!res.ok) throw new Error('Could not generate PDF (' + res.status + ')');
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'kavach-incident-' + inc.id.slice(0, 8) + '.pdf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  } catch (e) { toast(e.message, 'error'); }
}

async function createShareLink() {
  const inc = state.currentIncident;
  if (!inc) return;
  try {
    const days = Number($('im-share-expiry').value || 7);
    const data = await api('/api/v1/incidents/' + encodeURIComponent(inc.id) + '/share', {
      method: 'POST', body: { expires_in_days: days },
    });
    const fullUrl = window.location.origin + data.url;
    const box = $('im-share-result');
    box.classList.remove('hidden');
    box.innerHTML = '<strong>Read-only share link (expires ' + esc((data.expires_at || '').slice(0, 16).replace('T', ' ')) + ' UTC):</strong>' +
      '<code>' + esc(fullUrl) + '</code>' +
      '<button class="btn small" type="button" id="copy-share-link">Copy link</button>';
    $('copy-share-link').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(fullUrl); toast('Link copied', 'success'); }
      catch (e) { toast('Copy failed — select the link manually', 'error'); }
    });
  } catch (e) { toast(e.message, 'error'); }
}

// --------------------------------------------------------------------------- tuning: suppressions & custom rules
async function loadSuppressions() {
  try {
    const data = await api('/api/v1/suppressions');
    const el = $('suppressions-table');
    if (!data.items.length) { el.innerHTML = '<p class="muted empty">No suppressions yet. Findings fire for every matching rule.</p>'; return; }
    const canWrite = state.role !== 'viewer';
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Rule</th><th>Match</th><th>Expires</th><th></th></tr></thead><tbody>' +
      data.items.map((s) =>
        '<tr><td><strong>' + esc(s.name) + '</strong>' + (s.note ? '<div class="muted tiny">' + esc(s.note) + '</div>' : '') + '</td>' +
        '<td class="mono">' + esc(s.rule_id || 'all rules') + '</td>' +
        '<td class="mono wrap">' + esc(s.field) + ' ' + esc(s.match_type) + ' ' + esc(s.value) + '</td>' +
        '<td>' + esc(s.expires_at ? s.expires_at.slice(0, 10) : 'never') + '</td>' +
        '<td>' + (canWrite ? '<button class="btn small danger" type="button" data-del-suppression="' + esc(s.id) + '">Remove</button>' : '') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
    el.querySelectorAll('[data-del-suppression]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/v1/suppressions/' + encodeURIComponent(btn.dataset.delSuppression), { method: 'DELETE' });
          toast('Suppression removed', 'success');
          loadSuppressions();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
  } catch (e) { toast(e.message, 'error'); }
}

async function loadCustomRules() {
  try {
    const data = await api('/api/v1/custom-rules');
    const el = $('custom-rules-list');
    if (!data.items.length) { el.innerHTML = '<p class="muted empty">No custom rule packs yet.</p>'; return; }
    const canWrite = state.role !== 'viewer';
    el.innerHTML = data.items.map((pack) =>
      '<div class="rule-pack">' +
        '<div class="rule-pack-head"><strong>' + esc(pack.name) + '</strong>' +
        '<span class="muted tiny">' + (pack.rules || []).map((r) => esc(r.id + ' · ' + r.severity + ' · ' + r.technique)).join(' | ') + '</span>' +
        (canWrite ? '<button class="btn small danger" type="button" data-del-rule="' + esc(pack.id) + '">Delete</button>' : '') +
        '</div>' +
        '<details><summary>View YAML</summary><pre class="raw-line">' + esc(pack.yaml_text) + '</pre></details>' +
      '</div>'
    ).join('');
    el.querySelectorAll('[data-del-rule]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/v1/custom-rules/' + encodeURIComponent(btn.dataset.delRule), { method: 'DELETE' });
          toast('Rule pack deleted', 'success');
          loadCustomRules();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
  } catch (e) { toast(e.message, 'error'); }
}

// --------------------------------------------------------------------------- notifications
async function loadNotifications() {
  try {
    const data = await api('/api/v1/notifications');
    const el = $('notifications-table');
    if (!data.items.length) { el.innerHTML = '<p class="muted empty">No alert channels yet. Add Slack, Teams, webhook or email above.</p>'; return; }
    const canWrite = state.role !== 'viewer';
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Type</th><th>Target</th><th>Min severity</th><th>Last status</th><th></th></tr></thead><tbody>' +
      data.items.map((c) =>
        '<tr><td><strong>' + esc(c.name) + '</strong></td><td>' + esc(c.kind) + '</td>' +
        '<td class="mono wrap">' + esc(c.target) + '</td><td>' + esc(c.min_severity) + '</td>' +
        '<td>' + esc(c.last_status || 'never sent') + '</td>' +
        '<td>' + (canWrite ? '<button class="btn small" type="button" data-test-notify="' + esc(c.id) + '">Test</button> ' +
          '<button class="btn small danger" type="button" data-del-notify="' + esc(c.id) + '">Delete</button>' : '') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
    el.querySelectorAll('[data-test-notify]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const res = await api('/api/v1/notifications/' + encodeURIComponent(btn.dataset.testNotify) + '/test', { method: 'POST' });
          toast(res.ok ? 'Test notification delivered' : ('Test failed: ' + res.status), res.ok ? 'success' : 'error');
          loadNotifications();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
    el.querySelectorAll('[data-del-notify]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/v1/notifications/' + encodeURIComponent(btn.dataset.delNotify), { method: 'DELETE' });
          toast('Channel deleted', 'success');
          loadNotifications();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
  } catch (e) { toast(e.message, 'error'); }
}

// --------------------------------------------------------------------------- leads
async function loadLeads() {
  try {
    const data = await api('/api/v1/leads?limit=200');
    const el = $('leads-table');
    if (!data.items.length) { el.innerHTML = '<p class="muted empty">No demo requests yet.</p>'; return; }
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>When</th><th>Name</th><th>Email</th><th>Company</th><th>Role</th><th>Message</th></tr></thead><tbody>' +
      data.items.map((l) =>
        '<tr><td class="mono">' + esc((l.created_at || '').slice(0, 16).replace('T', ' ')) + '</td>' +
        '<td>' + esc(l.name) + '</td><td>' + esc(l.email) + '</td><td>' + esc(l.company || '—') + '</td>' +
        '<td>' + esc(l.role || '—') + '</td><td class="wrap">' + esc(l.message || '—') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
  } catch (e) { $('leads-table').innerHTML = '<p class="muted empty">' + esc(e.message) + '</p>'; }
}

// --------------------------------------------------------------------------- api keys
async function loadApiKeys() {
  try {
    const keys = await api('/api/v1/api-keys');
    const el = $('keys-table');
    if (!keys.length) { el.innerHTML = '<p class="muted empty">No API keys yet.</p>'; return; }
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last used</th><th>Status</th><th></th></tr></thead><tbody>' +
      keys.map((k) =>
        '<tr><td>' + esc(k.name) + '</td><td class="mono">' + esc(k.prefix) + '…</td>' +
        '<td>' + esc((k.created_at || '').slice(0, 10)) + '</td>' +
        '<td>' + esc(k.last_used_at ? k.last_used_at.slice(0, 16).replace('T', ' ') : 'never') + '</td>' +
        '<td>' + (k.revoked_at ? '<span class="badge st-rejected">revoked</span>' : '<span class="badge st-approved">active</span>') + '</td>' +
        '<td>' + (k.revoked_at ? '' : '<button class="btn small danger" type="button" data-revoke="' + esc(k.id) + '">Revoke</button>') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
    el.querySelectorAll('[data-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('/api/v1/api-keys/' + encodeURIComponent(btn.dataset.revoke), { method: 'DELETE' });
          toast('Key revoked', 'success');
          loadApiKeys();
        } catch (e) { toast(e.message, 'error'); }
      });
    });
  } catch (e) { toast(e.message, 'error'); }
}

// --------------------------------------------------------------------------- team
async function loadTeam() {
  try {
    const data = await api('/api/v1/team');
    $('seat-usage').textContent = data.members.length + ' / ' + data.seat_limit + ' seats used';
    const el = $('team-table');
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Last login</th></tr></thead><tbody>' +
      data.members.map((m) =>
        '<tr><td>' + esc(m.name) + '</td><td>' + esc(m.email) + '</td><td><span class="badge st-open">' + esc(m.role) + '</span></td>' +
        '<td>' + esc(m.last_login_at ? m.last_login_at.slice(0, 16).replace('T', ' ') : 'never') + '</td></tr>'
      ).join('') + '</tbody></table></div>';
    $('team-form').classList.toggle('hidden', state.role !== 'owner');
  } catch (e) { toast(e.message, 'error'); }
}

// --------------------------------------------------------------------------- audit
async function loadAudit() {
  try {
    const data = await api('/api/v1/audit-logs?limit=100');
    const el = $('audit-list');
    if (!data.items.length) { el.innerHTML = '<p class="muted empty">No audit events yet.</p>'; return; }
    el.innerHTML = '<div class="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead><tbody>' +
      data.items.map((r) =>
        '<tr><td class="mono">' + esc((r.created_at || '').slice(0, 19).replace('T', ' ')) + '</td>' +
        '<td class="mono">' + esc(String(r.actor_id || '').slice(0, 18)) + ' (' + esc(r.actor_type) + ')</td>' +
        '<td>' + esc(r.action) + '</td><td class="mono">' + esc(String(r.target || '').slice(0, 24)) + '</td>' +
        '<td class="mono wrap">' + esc(JSON.stringify(r.detail || {})) + '</td></tr>'
      ).join('') + '</tbody></table></div>';
  } catch (e) {
    $('audit-list').innerHTML = '<p class="muted empty">' + esc(e.message) + '</p>';
  }
}

// --------------------------------------------------------------------------- wiring
function wire() {
  $('tab-login').addEventListener('click', () => switchAuthTab('login'));
  $('tab-signup').addEventListener('click', () => switchAuthTab('signup'));

  $('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('login-error').textContent = '';
    try {
      const data = await api('/api/v1/auth/login', {
        method: 'POST',
        ignore401: true,
        body: { email: $('login-email').value.trim(), password: $('login-password').value },
      });
      state.token = data.token;
      localStorage.setItem('kavach_token', data.token);
      await enterApp();
    } catch (err) { $('login-error').textContent = err.message; }
  });

  $('signup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('signup-error').textContent = '';
    try {
      const data = await api('/api/v1/auth/signup', {
        method: 'POST',
        ignore401: true,
        body: {
          org_name: $('signup-org').value.trim(),
          name: $('signup-name').value.trim(),
          email: $('signup-email').value.trim(),
          password: $('signup-password').value,
        },
      });
      state.token = data.token;
      localStorage.setItem('kavach_token', data.token);
      $('signup-form').classList.add('hidden');
      $('new-api-key').textContent = data.api_key;
      $('signup-result').classList.remove('hidden');
      $('signup-password').value = '';
    } catch (err) { $('signup-error').textContent = err.message; }
  });

  $('continue-to-app').addEventListener('click', async () => {
    try { await enterApp(); } catch (err) { toast(err.message, 'error'); }
  });

  $('logout-btn').addEventListener('click', logout);

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  // upload controls
  const fileInput = $('file-input');
  const dropzone = $('dropzone');
  fileInput.addEventListener('change', () => {
    state.selectedFiles = Array.from(fileInput.files || []);
    renderFileList();
  });
  dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('drag'); });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('drag');
    state.selectedFiles = Array.from(e.dataTransfer.files || []).slice(0, 20);
    renderFileList();
  });
  $('analyze-btn').addEventListener('click', analyzeLogs);
  $('sample-btn').addEventListener('click', runSample);

  $('filter-severity').addEventListener('change', loadIncidents);
  $('filter-status').addEventListener('change', loadIncidents);
  $('filter-client').addEventListener('change', loadIncidents);
  $('refresh-incidents').addEventListener('click', loadIncidents);

  $('im-close').addEventListener('click', closeModal);
  $('incident-modal').addEventListener('click', (e) => { if (e.target === $('incident-modal')) closeModal(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });
  $('im-approve').addEventListener('click', () => decideIncident(true));
  $('im-reject').addEventListener('click', () => decideIncident(false));
  $('im-pdf').addEventListener('click', downloadPdf);
  $('im-share').addEventListener('click', createShareLink);

  // clients
  $('client-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/v1/clients', {
        method: 'POST',
        body: { name: $('client-name').value.trim(), contact_email: $('client-email').value.trim() || null },
      });
      $('client-name').value = '';
      $('client-email').value = '';
      toast('Client added', 'success');
      loadClients();
    } catch (err) { toast(err.message, 'error'); }
  });

  // suppressions
  $('suppression-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const body = {
        name: $('sup-name').value.trim(),
        rule_id: $('sup-rule').value.trim() || null,
        field: $('sup-field').value,
        match_type: $('sup-match').value,
        value: $('sup-value').value.trim(),
      };
      await api('/api/v1/suppressions', { method: 'POST', body });
      $('sup-name').value = '';
      $('sup-rule').value = '';
      $('sup-value').value = '';
      toast('Suppression added', 'success');
      loadSuppressions();
    } catch (err) { toast(err.message, 'error'); }
  });

  // custom rules
  $('rule-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/v1/custom-rules', {
        method: 'POST',
        body: { name: $('rule-name').value.trim(), yaml_text: $('rule-yaml').value },
      });
      $('rule-name').value = '';
      $('rule-yaml').value = '';
      toast('Saved ' + (data.rules || []).length + ' custom rule(s)', 'success');
      loadCustomRules();
    } catch (err) { toast(err.message, 'error'); }
  });

  // notifications
  $('notify-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/v1/notifications', {
        method: 'POST',
        body: {
          name: $('notify-name').value.trim(),
          kind: $('notify-kind').value,
          target: $('notify-target').value.trim(),
          min_severity: $('notify-sev').value,
        },
      });
      $('notify-name').value = '';
      $('notify-target').value = '';
      toast('Notification channel added', 'success');
      loadNotifications();
    } catch (err) { toast(err.message, 'error'); }
  });

  $('apikey-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('apikey-name').value.trim();
    if (!name) return;
    try {
      const data = await api('/api/v1/api-keys', { method: 'POST', body: { name } });
      const box = $('new-key-box');
      box.classList.remove('hidden');
      box.innerHTML = '<strong>Key created — copy it now, it will not be shown again:</strong><code>' + esc(data.api_key) + '</code>';
      $('apikey-name').value = '';
      loadApiKeys();
    } catch (err) { toast(err.message, 'error'); }
  });

  $('team-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/v1/team', {
        method: 'POST',
        body: { name: $('team-name').value.trim(), email: $('team-email').value.trim(), role: $('team-role').value },
      });
      const box = $('team-result');
      box.classList.remove('hidden');
      box.innerHTML = '<strong>Member added.</strong> Share this temporary password securely:<code>' + esc(data.temporary_password) + '</code>';
      $('team-name').value = '';
      $('team-email').value = '';
      loadTeam();
    } catch (err) { toast(err.message, 'error'); }
  });
}

async function boot() {
  wire();
  const params = new URLSearchParams(window.location.search);
  if (params.get('signup') === '1' || window.location.hash === '#signup') {
    switchAuthTab('signup');
  }
  if (state.token) {
    try { await enterApp(); } catch (e) { showAuth(); }
  } else {
    showAuth();
  }
}

document.addEventListener('DOMContentLoaded', boot);
