// CyberShield - Frontend Application Logic
let scanData = { processes: null, network: null, services: null, startup: null, system: null };
let currentFilter = 'all';
let currentNetFilter = 'all';

// Tab switching
function switchTab(tabId) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelector(`[data-tab="${tabId}"]`).classList.add('active');
  document.getElementById(`panel-${tabId}`).classList.add('active');
}

// Full scan
async function runFullScan() {
  const btn = document.getElementById('scanBtn');
  const btnText = document.getElementById('scanBtnText');
  const status = document.getElementById('statusText');
  btn.classList.add('scanning');
  btnText.textContent = 'Scanning...';
  status.textContent = 'Scanning...';
  status.parentElement.style.borderColor = 'rgba(59,130,246,0.5)';
  status.parentElement.style.color = '#60a5fa';

  try {
    // Run scans in parallel
    const [procRes, netRes, svcRes, startRes, sysRes] = await Promise.allSettled([
      fetch('/api/scan/processes').then(r => r.json()),
      fetch('/api/scan/network').then(r => r.json()),
      fetch('/api/scan/services').then(r => r.json()),
      fetch('/api/scan/startup').then(r => r.json()),
      fetch('/api/system/info').then(r => r.json()),
    ]);

    if (procRes.status === 'fulfilled' && procRes.value.status === 'success') {
      scanData.processes = procRes.value.data;
      renderProcesses();
      renderAIAgents();
    }
    if (netRes.status === 'fulfilled' && netRes.value.status === 'success') {
      scanData.network = netRes.value.data;
      renderNetwork();
    }
    if (svcRes.status === 'fulfilled' && svcRes.value.status === 'success') {
      scanData.services = svcRes.value.data;
      renderServices();
    }
    if (startRes.status === 'fulfilled' && startRes.value.status === 'success') {
      scanData.startup = startRes.value.data;
    }
    if (sysRes.status === 'fulfilled' && sysRes.value.status === 'success') {
      scanData.system = sysRes.value.data;
      renderSystem();
    }

    updateStats();
    status.textContent = 'Protected';
    status.parentElement.style.borderColor = 'rgba(16,185,129,0.3)';
    status.parentElement.style.color = '#10b981';
  } catch (err) {
    console.error('Scan failed:', err);
    status.textContent = 'Error';
    status.parentElement.style.borderColor = 'rgba(239,68,68,0.3)';
    status.parentElement.style.color = '#ef4444';
  } finally {
    btn.classList.remove('scanning');
    btnText.textContent = 'Run Deep Scan';
  }
}

// Update stats cards
function updateStats() {
  const p = scanData.processes;
  const n = scanData.network;
  if (p) {
    document.getElementById('statTotal').textContent = p.summary.total;
    document.getElementById('statAI').textContent = p.summary.ai_agents_count;
    document.getElementById('statHidden').textContent = p.summary.hidden_count;
    document.getElementById('statSuspicious').textContent = p.summary.suspicious_count;

    const badge = document.getElementById('tabBadgeProc');
    const critCount = p.summary.critical_count + p.summary.high_risk_count;
    if (critCount > 0) { badge.textContent = critCount; badge.style.display = 'inline'; }

    const aiBadge = document.getElementById('tabBadgeAI');
    if (p.summary.ai_agents_count > 0) { aiBadge.textContent = p.summary.ai_agents_count; aiBadge.style.display = 'inline'; }

    // Threat score
    const threat = p.summary.critical_count * 30 + p.summary.high_risk_count * 15 +
                   p.summary.suspicious_count * 20 + p.summary.hidden_count * 40;
    const el = document.getElementById('statThreat');
    el.textContent = threat;
    el.className = 'stat-value ' + (threat > 50 ? 'danger' : threat > 20 ? 'warning' : 'safe');

    // Threat banner
    const banner = document.getElementById('threatBanner');
    if (p.summary.ai_agents_count > 0 || p.summary.hidden_count > 0 || p.summary.suspicious_count > 0) {
      banner.classList.add('visible');
      const parts = [];
      if (p.summary.ai_agents_count > 0) parts.push(`${p.summary.ai_agents_count} AI agent(s)`);
      if (p.summary.hidden_count > 0) parts.push(`${p.summary.hidden_count} hidden process(es)`);
      if (p.summary.suspicious_count > 0) parts.push(`${p.summary.suspicious_count} suspicious process(es)`);
      document.getElementById('threatDesc').textContent = `Found: ${parts.join(', ')}`;
    } else {
      banner.classList.remove('visible');
    }
  }
  if (n) {
    document.getElementById('statNetwork').textContent = n.summary.total;
    const netBadge = document.getElementById('tabBadgeNet');
    if (n.summary.suspicious_count > 0) { netBadge.textContent = n.summary.suspicious_count; netBadge.style.display = 'inline'; }
  }
}

// Render processes table
function renderProcesses() {
  const container = document.getElementById('procTableContainer');
  const procs = scanData.processes?.processes || [];
  if (!procs.length) { container.innerHTML = '<div class="empty-state"><div class="icon">✅</div><h3>No processes found</h3></div>'; return; }

  document.getElementById('procCount').textContent = `${procs.length} processes`;

  let html = '<table class="process-table"><thead><tr>';
  html += '<th>PID</th><th>Name</th><th>Risk</th><th>CPU %</th><th>Memory %</th><th>Status</th><th>Tags</th>';
  html += '</tr></thead><tbody id="procTbody">';

  for (const p of procs) {
    const tags = [];
    if (p.is_ai_agent) tags.push(`<span class="ai-badge">🤖 ${p.ai_info?.name || 'AI'}</span>`);
    if (p.hidden) tags.push('<span class="hidden-badge">👻 HIDDEN</span>');

    html += `<tr class="risk-${p.risk_level}" data-risk="${p.risk_level}" data-cat="${p.category}" data-name="${(p.name||'').toLowerCase()}" data-hidden="${p.hidden}">`;
    html += `<td>${p.pid}</td>`;
    html += `<td title="${p.exe_path || ''}">${p.name}</td>`;
    html += `<td><span class="risk-badge ${p.risk_level}">${p.risk_level}</span></td>`;
    html += `<td>${(p.cpu_percent || 0).toFixed(1)}</td>`;
    html += `<td>${(p.memory_percent || 0).toFixed(1)}</td>`;
    html += `<td>${p.status || '—'}</td>`;
    html += `<td>${tags.join(' ') || '—'}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

// Render AI agents panel
function renderAIAgents() {
  const container = document.getElementById('aiAgentsContainer');
  const agents = scanData.processes?.ai_agents || [];
  if (!agents.length) {
    container.innerHTML = '<div class="empty-state"><div class="icon">✅</div><h3>No AI agents detected</h3><p>Your system appears clean of AI agent processes</p></div>';
    return;
  }

  let html = '<table class="process-table"><thead><tr><th>PID</th><th>Agent</th><th>Vendor</th><th>Process</th><th>Risk</th><th>Path</th></tr></thead><tbody>';
  for (const a of agents) {
    html += `<tr class="risk-${a.risk_level}">`;
    html += `<td>${a.pid}</td>`;
    html += `<td><span class="ai-badge">🤖 ${a.ai_info?.name || a.name}</span></td>`;
    html += `<td>${a.ai_info?.vendor || 'Unknown'}</td>`;
    html += `<td>${a.name}</td>`;
    html += `<td><span class="risk-badge ${a.risk_level}">${a.risk_level}</span></td>`;
    html += `<td title="${a.exe_path}">${(a.exe_path || 'N/A').slice(-50)}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

// Render network connections
function renderNetwork() {
  const container = document.getElementById('netContainer');
  const conns = scanData.network?.connections || [];
  if (!conns.length) { container.innerHTML = '<div class="empty-state"><div class="icon">✅</div><h3>No connections found</h3></div>'; return; }

  let html = '<table class="process-table"><thead><tr><th>Process</th><th>Local</th><th>Remote</th><th>Status</th><th>Risk</th><th>Info</th></tr></thead><tbody id="netTbody">';
  for (const c of conns) {
    const info = c.is_ai_connection ? `<span class="ai-badge">🤖 ${c.ai_service}</span>` :
                 c.hostname ? c.hostname : (c.risk_reasons.length ? c.risk_reasons[0] : '—');
    const statusClass = c.status === 'ESTABLISHED' ? 'established' : c.status === 'LISTEN' ? 'listen' : 'other';

    html += `<tr class="risk-${c.risk_level}" data-status="${c.status}" data-ai="${c.is_ai_connection}" data-name="${c.process_name.toLowerCase()}">`;
    html += `<td>${c.process_name} <span style="color:var(--text-muted)">(${c.pid})</span></td>`;
    html += `<td>${c.local_addr}</td>`;
    html += `<td>${c.remote_addr}</td>`;
    html += `<td><span class="conn-status ${statusClass}">${c.status}</span></td>`;
    html += `<td><span class="risk-badge ${c.risk_level}">${c.risk_level}</span></td>`;
    html += `<td>${info}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

// Render services
function renderServices() {
  const container = document.getElementById('servicesContainer');
  const svcs = scanData.services?.services || [];
  if (!svcs.length) { container.innerHTML = '<div class="empty-state"><div class="icon">⚙️</div><h3>Could not enumerate services</h3><p>Run as Administrator for full access</p></div>'; return; }

  let html = '<table class="process-table"><thead><tr><th>Name</th><th>Display Name</th><th>State</th><th>Start Mode</th><th>Risk</th></tr></thead><tbody>';
  for (const s of svcs.slice(0, 200)) {
    html += `<tr class="risk-${s.risk_level}">`;
    html += `<td>${s.name}</td>`;
    html += `<td>${s.display_name}</td>`;
    html += `<td><span class="conn-status ${s.state === 'Running' ? 'established' : 'other'}">${s.state}</span></td>`;
    html += `<td>${s.start_mode}</td>`;
    html += `<td><span class="risk-badge ${s.risk_level}">${s.risk_level}</span></td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  container.innerHTML = html;
}

// Render system info
function renderSystem() {
  const s = scanData.system;
  if (!s) return;
  const container = document.getElementById('systemContainer');
  const cpuColor = s.cpu_percent > 80 ? 'red' : s.cpu_percent > 50 ? 'yellow' : 'green';
  const memColor = s.memory_percent > 80 ? 'red' : s.memory_percent > 50 ? 'yellow' : 'green';
  const diskColor = s.disk_percent > 80 ? 'red' : s.disk_percent > 50 ? 'yellow' : 'green';

  container.innerHTML = `
    <div class="sys-grid">
      <div class="sys-item">
        <div class="sys-item-label">CPU Usage</div>
        <div class="sys-value" style="color:var(--accent-${cpuColor === 'green' ? 'green' : cpuColor === 'yellow' ? 'orange' : 'red'})">${s.cpu_percent}%</div>
        <div class="progress-bar"><div class="progress-fill ${cpuColor}" style="width:${s.cpu_percent}%"></div></div>
        <div class="stat-sub">${s.cpu_count} cores @ ${s.cpu_freq} MHz</div>
      </div>
      <div class="sys-item">
        <div class="sys-item-label">Memory Usage</div>
        <div class="sys-value" style="color:var(--accent-${memColor === 'green' ? 'green' : memColor === 'yellow' ? 'orange' : 'red'})">${s.memory_percent}%</div>
        <div class="progress-bar"><div class="progress-fill ${memColor}" style="width:${s.memory_percent}%"></div></div>
        <div class="stat-sub">${s.memory_used_gb} / ${s.memory_total_gb} GB</div>
      </div>
      <div class="sys-item">
        <div class="sys-item-label">Disk Usage</div>
        <div class="sys-value" style="color:var(--accent-${diskColor === 'green' ? 'green' : diskColor === 'yellow' ? 'orange' : 'red'})">${s.disk_percent}%</div>
        <div class="progress-bar"><div class="progress-fill ${diskColor}" style="width:${s.disk_percent}%"></div></div>
        <div class="stat-sub">${s.disk_used_gb} / ${s.disk_total_gb} GB</div>
      </div>
      <div class="sys-item">
        <div class="sys-item-label">Logged In Users</div>
        <div class="sys-value" style="color:var(--accent-cyan)">${s.users?.length || 0}</div>
        <div class="stat-sub">${(s.users || []).join(', ') || 'N/A'}</div>
      </div>
    </div>`;
}

// Process filtering
function setFilter(filter, el) {
  currentFilter = filter;
  document.querySelectorAll('[data-filter]').forEach(c => c.classList.remove('active'));
  el.classList.add('active');
  filterProcesses();
}

function filterProcesses() {
  const search = document.getElementById('procSearch').value.toLowerCase();
  const rows = document.querySelectorAll('#procTbody tr');
  rows.forEach(row => {
    const name = row.dataset.name || '';
    const risk = row.dataset.risk || '';
    const cat = row.dataset.cat || '';
    const hidden = row.dataset.hidden === 'true';
    let show = true;
    if (search && !name.includes(search) && !row.textContent.toLowerCase().includes(search)) show = false;
    if (currentFilter === 'critical' && risk !== 'critical') show = false;
    if (currentFilter === 'high' && risk !== 'high') show = false;
    if (currentFilter === 'ai_agent' && cat !== 'ai_agent') show = false;
    if (currentFilter === 'hidden' && !hidden) show = false;
    row.style.display = show ? '' : 'none';
  });
}

// Network filtering
function setNetFilter(filter, el) {
  currentNetFilter = filter;
  document.querySelectorAll('[data-nfilter]').forEach(c => c.classList.remove('active'));
  el.classList.add('active');
  filterConnections();
}

function filterConnections() {
  const search = document.getElementById('netSearch').value.toLowerCase();
  const rows = document.querySelectorAll('#netTbody tr');
  rows.forEach(row => {
    let show = true;
    if (search && !row.textContent.toLowerCase().includes(search)) show = false;
    if (currentNetFilter === 'established' && row.dataset.status !== 'ESTABLISHED') show = false;
    if (currentNetFilter === 'ai' && row.dataset.ai !== 'true') show = false;
    if (currentNetFilter === 'suspicious' && !['critical','high'].includes(row.dataset.risk || '')) show = false;
    row.style.display = show ? '' : 'none';
  });
}
