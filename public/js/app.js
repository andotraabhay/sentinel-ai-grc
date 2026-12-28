import { api } from './api.js';
import { renderRiskGauge, renderTrendChart, renderHeatmap, computeRiskHeatmap, tierColor } from './charts.js';

const state = {
  view: 'dashboard',
  detectTab: 'scanner',
  summary: null,
  risks: [],
  alerts: [],
  rules: [],
  scans: [],
  agentLogs: [],
  chatHistory: [],
  settings: {},
  domains: [],
  frameworks: ['ISO 27001', 'NIST CSF', 'Both'],
  treatments: ['Mitigate', 'Accept', 'Transfer', 'Avoid'],
  riskStatuses: ['Pending Review', 'Open', 'In Progress', 'Mitigated', 'Accepted'],
  templates: [],
  samples: [],
  monitorRunning: false,
  telemetry: [],
  lastScan: null,
  geminiScanBusy: false,
  geminiScanResult: null,
  registerFramework: 'Both',
  heatmapMode: 'residual',
  generatingRisks: false,
  assessPreview: null,
  assessForm: {
    title: '',
    asset: '',
    domain: 'Cybersecurity',
    likelihood: 3,
    impact: 4,
    exposure: 'external',
    controlLevel: 'basic',
    owner: 'Security Ops',
    description: '',
    controls: '',
  },
  filters: {
    search: '',
    domain: '',
    framework: '',
    tier: '',
    status: '',
    hmL: null,
    hmI: null,
  },
  agentBusy: false,
  eventSource: null,
  sysLogs: [],
  tickerOpen: false,
};

const VIEW_META = {
  dashboard: ['Command Center', 'Unified risk posture, live anomaly detection & autonomous AI agent'],
  assess: ['Risk Assessment Bot', 'Score inherent & residual exposure with AI-generated mitigations and compliance mapping'],
  detect: ['Risk Detection System', 'Multi-layer threat scanner, anomaly alerts, custom rules & live telemetry'],
  register: ['Risk Register', 'Track, filter, update, and export all assessed and escalated risks'],
  agent: ['AI Agent Hub', 'Autonomous tool-calling risk & detection bot with live reasoning trace'],
  settings: ['Settings & API', 'Configure AI provider (Built-in / Gemini / OpenAI), thresholds & exports'],
};

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function relTime(iso) {
  if (!iso) return '';
  const diff = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function badgeClass(sev) {
  const s = String(sev || '').toLowerCase();
  if (s === 'critical') return 'badge-critical';
  if (s === 'high') return 'badge-high';
  if (s === 'medium') return 'badge-medium';
  if (s === 'low') return 'badge-low';
  if (s === 'escalated') return 'badge-critical';
  if (s === 'pending review') return 'badge-pending';
  if (s === 'active' || s === 'open') return 'badge-high';
  if (s === 'in progress' || s === 'mitigating' || s === 'acknowledged') return 'badge-info';
  if (s === 'mitigated' || s === 'resolved' || s === 'accepted') return 'badge-low';
  return 'badge-muted';
}

// Minimal safe Markdown renderer (escapes HTML first!)
function renderMd(raw) {
  const lines = esc(raw || '').split('\n');
  const out = [];
  let inList = false;
  let inTable = false;

  const inline = (txt) => txt
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>')
    .replace(/_([^_\n]+)_/g, '<em>$1</em>');

  const closeBlocks = () => {
    if (inList) { out.push('</ul>'); inList = false; }
    if (inTable) { out.push('</tbody></table></div>'); inTable = false; }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) { closeBlocks(); continue; }
    if (line === '---') { closeBlocks(); out.push('<hr style="border:none;border-top:1px solid #202d45;margin:10px 0;">'); continue; }
    if (line.startsWith('### ')) { closeBlocks(); out.push(`<h4>${inline(line.slice(4))}</h4>`); continue; }
    if (line.startsWith('## ')) { closeBlocks(); out.push(`<h3>${inline(line.slice(3))}</h3>`); continue; }
    if (line.startsWith('# ')) { closeBlocks(); out.push(`<h3>${inline(line.slice(2))}</h3>`); continue; }
    if (line.startsWith('&gt; ')) { closeBlocks(); out.push(`<blockquote>${inline(line.slice(5))}</blockquote>`); continue; }

    if (line.startsWith('|') && line.endsWith('|')) {
      if (/^\|[\s\-:|]+\|$/.test(line)) continue;
      const cells = line.slice(1, -1).split('|').map((c) => c.trim());
      if (!inTable) {
        closeBlocks();
        out.push('<div class="table-wrap"><table><thead><tr>' + cells.map((c) => `<th>${inline(c)}</th>`).join('') + '</tr></thead><tbody>');
        inTable = true;
      } else {
        out.push('<tr>' + cells.map((c) => `<td>${inline(c)}</td>`).join('') + '</tr>');
      }
      continue;
    }

    if (/^[-*]\s+/.test(line) || /^\d+\.\s+/.test(line)) {
      if (inTable) { out.push('</tbody></table></div>'); inTable = false; }
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${inline(line.replace(/^([-*]|\d+\.)\s+/, ''))}</li>`);
      continue;
    }

    closeBlocks();
    out.push(`<p>${inline(line)}</p>`);
  }
  closeBlocks();
  return out.join('');
}

function toast(message, kind = 'info') {
  const stack = document.getElementById('toast-stack');
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

function openModal(title, bodyHtml, footerHtml = '', wide = false) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML = bodyHtml;
  document.getElementById('modal-footer').innerHTML = footerHtml || '<button class="btn btn-outline btn-sm" id="modal-ok">Close</button>';
  document.getElementById('modal-box')?.classList.toggle('modal-wide', Boolean(wide));
  document.getElementById('modal-backdrop').hidden = false;
  document.getElementById('modal-ok')?.addEventListener('click', closeModal);
}

function closeModal() {
  document.getElementById('modal-backdrop').hidden = true;
}

function downloadText(filename, text, type = 'text/markdown;charset=utf-8') {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function nowStamp() {
  return new Date().toTimeString().slice(0, 8);
}

function pushSysLog(tag, message, kind = 'agent') {
  state.sysLogs.unshift({ time: nowStamp(), tag, message: String(message || ''), kind });
  state.sysLogs = state.sysLogs.slice(0, 40);
  renderSysTicker();
}

function renderSysTicker() {
  const preview = document.getElementById('sys-ticker-preview');
  const count = document.getElementById('sys-ticker-count');
  const body = document.getElementById('sys-ticker-body');
  if (!preview || !body) return;
  const latest = state.sysLogs[0];
  if (latest) {
    preview.textContent = `[${latest.time}] [${latest.tag}] ${latest.message}`;
  }
  if (count) count.textContent = `${state.sysLogs.length} EVT`;
  body.innerHTML = state.sysLogs.map((l) => `
    <div class="ticker-row">
      <span class="ticker-time">[${esc(l.time)}]</span>
      <span class="ticker-tag ${esc(l.kind)}">[${esc(l.tag)}]</span>
      <span class="ticker-msg">${esc(l.message)}</span>
    </div>
  `).join('');
}

function renderDecodeLoader(lines = []) {
  return `
    <div class="term-decode" role="status" aria-live="polite">
      ${lines.map((line, i) => `<div class="decode-line ${i % 2 === 1 ? 'muted-line' : ''}">&gt; ${esc(line)}${i === lines.length - 1 ? '<span class="term-cursor">_</span>' : ''}</div>`).join('')}
    </div>
  `;
}

function syncChrome() {
  const activeAlerts = state.alerts.filter((a) => a.status === 'Active').length;
  const badge = document.getElementById('nav-alert-badge');
  badge.textContent = String(activeAlerts);
  badge.style.display = activeAlerts > 0 ? 'inline-flex' : 'none';

  const modeMap = {
    builtin: 'Built-in Sentinel',
    gemini: state.settings.hasGeminiKey ? `Gemini (${state.settings.geminiModel})` : 'Gemini (Fallback)',
    openai: state.settings.hasOpenaiKey ? `OpenAI (${state.settings.openaiModel})` : 'OpenAI (Fallback)',
  };
  document.getElementById('sidebar-engine-mode').textContent = modeMap[state.settings.aiProvider] || 'Built-in Sentinel';

  const monBtn = document.getElementById('btn-toggle-monitor');
  const monLabel = document.getElementById('monitor-label');
  monBtn.classList.toggle('active', state.monitorRunning);
  monLabel.textContent = state.monitorRunning ? 'LIVE TELEMETRY // ON' : 'LIVE TELEMETRY';

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === state.view);
  });

  const [title, subtitle] = VIEW_META[state.view] || VIEW_META.dashboard;
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-subtitle').textContent = subtitle;

  renderDrawerMessages();
}

function setView(view) {
  state.view = view;
  document.getElementById('sidebar').classList.remove('open');
  syncChrome();
  renderView();
}

function renderView() {
  const container = document.getElementById('view-container');
  switch (state.view) {
    case 'dashboard': container.innerHTML = viewDashboard(); break;
    case 'assess': container.innerHTML = viewAssess(); break;
    case 'detect': container.innerHTML = viewDetect(); break;
    case 'register': container.innerHTML = viewRegister(); break;
    case 'agent': container.innerHTML = viewAgent(); break;
    case 'settings': container.innerHTML = viewSettings(); break;
    default: container.innerHTML = viewDashboard();
  }
  bindViewEvents();
}

// ---------- VIEW: COMMAND CENTER ----------
function viewDashboard() {
  const s = state.summary || { riskIndex: 0, openRisks: 0, criticalRisks: 0, activeAlerts: 0, criticalAlerts: 0, activeRules: 0, agentActions: 0, byDomain: {}, heatmap: [], trend: [], topRisks: [], recentAlerts: [], recentActions: [] };
  const totalDomain = Math.max(1, Object.values(s.byDomain || {}).reduce((a, b) => a + b, 0));

  const domainRows = (state.domains.length ? state.domains : Object.keys(s.byDomain)).map((d) => {
    const count = s.byDomain?.[d] || 0;
    const pct = Math.round((count / totalDomain) * 100);
    return `
      <div class="domain-row">
        <div class="domain-meta"><span>${esc(d)}</span><span class="muted">${count} (${pct}%)</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
      </div>
    `;
  }).join('');

  const topRiskRows = (s.topRisks || []).map((r) => `
    <tr>
      <td class="mono muted">${esc(r.id)}</td>
      <td><button type="button" class="btn-link" data-open-risk="${esc(r.id)}" style="background:none;border:none;color:#eef2ff;font:inherit;font-weight:600;cursor:pointer;padding:0;text-align:left;">${esc(r.title)}</button><div class="dim" style="font-size:11.5px;">${esc(r.asset)}</div></td>
      <td><span class="badge ${badgeClass(r.riskTier)}">${esc(r.riskTier)} • ${r.residualScore}</span></td>
      <td><span class="badge ${badgeClass(r.status)}">${esc(r.status)}</span></td>
    </tr>
  `).join('') || '<tr><td colspan="4" class="muted">No open risks recorded.</td></tr>';

  const alertItems = (s.recentAlerts || []).map((a) => `
    <div class="feed-item ${a.severity === 'Critical' ? 'flagged' : ''}">
      <div>
        <div class="feed-title"><span class="badge ${badgeClass(a.severity)}">${esc(a.severity)}</span> ${esc(a.title)}</div>
        <div class="feed-desc">${esc(a.summary)}</div>
        <div class="feed-meta">${esc(a.id)} • ${esc(a.source)} • ${relTime(a.timestamp)} • ${esc(a.status)}</div>
      </div>
      <div class="feed-actions">
        ${a.status === 'Active' ? `<button class="btn btn-outline btn-xs" data-triage="${esc(a.id)}" data-action="escalate">Escalate</button>` : ''}
        <button class="btn btn-outline btn-xs" data-ask="Investigate alert ${esc(a.id)} and recommend immediate containment">Ask AI</button>
      </div>
    </div>
  `).join('') || '<div class="muted">No recent alerts.</div>';

  const telemetryHtml = state.telemetry.length
    ? state.telemetry.slice(0, 8).map((t) => `<div class="tel-row"><span class="tel-time">${t.timestamp.slice(11, 19)}</span><span class="${t.flagged ? 'tel-flagged' : 'tel-ok'}">${t.flagged ? `[FLAG ${t.riskScore}]` : '[OK]'}</span><span>${esc(t.source)}: ${esc(t.line)}</span></div>`).join('')
    : '<div class="dim">Live monitor is idle. Click <strong>Start Live Monitor</strong> in the top bar to stream and inspect events in real time.</div>';

  return `
    <div class="kpi-grid">
      <div class="kpi-card" style="--kpi-accent:${tierColor(s.riskIndex)}">
        <div class="kpi-label">Overall Risk Index</div>
        <div class="kpi-value" style="color:${tierColor(s.riskIndex)}">${s.riskIndex}<span style="font-size:15px;color:var(--text-dim)">/100</span></div>
        <div class="kpi-meta">${s.riskIndex >= 60 ? 'Elevated posture — action advised' : 'Moderate controlled posture'}</div>
      </div>
      <div class="kpi-card" style="--kpi-accent:#ef4444">
        <div class="kpi-label">Active Alerts</div>
        <div class="kpi-value">${s.activeAlerts}</div>
        <div class="kpi-meta">${s.criticalAlerts} critical awaiting triage</div>
      </div>
      <div class="kpi-card" style="--kpi-accent:#f97316">
        <div class="kpi-label">Open Risks</div>
        <div class="kpi-value">${s.openRisks}</div>
        <div class="kpi-meta">${s.criticalRisks} critical exposure(s)</div>
      </div>
      <div class="kpi-card" style="--kpi-accent:#38bdf8">
        <div class="kpi-label">Active Rules</div>
        <div class="kpi-value">${s.activeRules}</div>
        <div class="kpi-meta">Multi-layer detection engine</div>
      </div>
      <div class="kpi-card" style="--kpi-accent:#6366f1">
        <div class="kpi-label">AI Agent Actions</div>
        <div class="kpi-value">${s.agentActions}</div>
        <div class="kpi-meta">Autonomous tool executions</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card hud-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Risk Index & Alert Trend (7 Days)</h2>
            <p class="card-sub">Line: composite risk score (0–100) • Bars: daily alerts flagged</p>
          </div>
          <button class="btn btn-outline btn-xs" data-goto="detect">Open Scanner</button>
        </div>
        ${renderTrendChart(s.trend || [])}
      </div>

      <div class="card hud-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Portfolio Posture Gauge</h2>
            <p class="card-sub">Weighted from top open exposures & live alerts</p>
          </div>
          <button class="btn btn-outline btn-xs" data-ask="Give me a full posture summary and top critical risks">AI Audit</button>
        </div>
        <div class="gauge-wrap">
          ${renderRiskGauge(s.riskIndex, 134)}
          <div style="flex:1;min-width:0;">
            ${domainRows}
          </div>
        </div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Top Priority Exposures</h2>
            <p class="card-sub">Click any risk to inspect drivers, mitigations & compliance tags</p>
          </div>
          <button class="btn btn-outline btn-xs" data-goto="register">View Register</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Risk / Asset</th><th>Residual</th><th>Status</th></tr></thead>
            <tbody>${topRiskRows}</tbody>
          </table>
        </div>
      </div>

      <div class="card hud-card">
        <div class="card-header">
          <div>
            <h2 class="card-title">5×5 Risk Heatmap (L × I)</h2>
            <p class="card-sub">Click any tactical cell to filter the Risk Register</p>
          </div>
        </div>
        ${renderHeatmap(s.heatmap)}
      </div>
    </div>

    <div class="grid-2-eq">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent Detection Alerts</h2>
            <p class="card-sub">Flagged by signature, secret, PII, and statistical anomaly engines</p>
          </div>
          <button class="btn btn-outline btn-xs" data-goto="detect" data-dtab="alerts">Manage All</button>
        </div>
        <div class="feed-list">${alertItems}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Live Telemetry & Agent Stream</h2>
            <p class="card-sub">Real-time SSE inspection console</p>
          </div>
          <button class="btn btn-outline btn-xs" id="btn-dash-monitor">${state.monitorRunning ? 'Stop Stream' : 'Start Stream'}</button>
        </div>
        <div class="telemetry-box">${telemetryHtml}</div>
        <div class="mt-16">
          <div class="card-sub mb-12" style="font-weight:700;text-transform:uppercase;letter-spacing:.05em;">Recent AI Agent Actions</div>
          <div class="feed-list">
            ${(s.recentActions || []).slice(0, 4).map((act) => `
              <div class="feed-item" style="padding:9px 12px;">
                <div>
                  <span class="trace-pill">${esc(act.tool)}</span>
                  <span style="margin-left:6px;font-size:12px;">${esc(act.summary)}</span>
                </div>
                <span class="dim mono" style="font-size:11px;flex-shrink:0;">${relTime(act.timestamp)}</span>
              </div>
            `).join('')}
          </div>
        </div>
      </div>
    </div>
  `;
}

function renderAssessPreviewHtml(p) {
  if (!p) return '<div class="muted">Adjust the inputs to compute live risk score and AI recommendations.</div>';
  return `
    <div class="score-hero">
      <div>
        <div class="dim" style="font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;font-weight:700;">Residual Risk Score</div>
        <div class="score-big" style="color:${tierColor(p.residualScore)}">${p.residualScore}<span style="font-size:18px;color:var(--text-dim)">/100</span></div>
        <div class="score-sub">Inherent: <strong>${p.inherentScore}</strong> (${esc(p.inherentTier)}) • Control Reduction: <strong>-${p.controlReductionPct}%</strong></div>
      </div>
      <div style="text-align:right;">
        <span class="badge ${badgeClass(p.riskTier)}" style="font-size:13px;padding:6px 14px;">${esc(p.riskTier)} Risk</span>
        <div class="score-sub mt-12">${esc(p.domain)}</div>
      </div>
    </div>

    <div class="card-sub mb-12" style="color:var(--text);font-size:13px;">${esc(p.summary)}</div>

    <div class="mt-16">
      <h4 style="margin:0 0 8px;font-size:12.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);">Key Risk Drivers</h4>
      <ul style="margin:0;padding-left:18px;color:#cbd5e1;font-size:12.5px;">
        ${p.drivers.map((d) => `<li style="margin-bottom:4px;">${esc(d)}</li>`).join('')}
      </ul>
    </div>

    <div class="mt-16">
      <h4 style="margin:0 0 8px;font-size:12.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);">AI Recommended Mitigations</h4>
      <div class="feed-list">
        ${p.mitigations.map((m) => `
          <div class="feed-item" style="padding:10px 12px;">
            <div>
              <span class="badge ${m.priority === 'P0' ? 'badge-critical' : m.priority === 'P1' ? 'badge-high' : 'badge-info'}">${esc(m.priority)}</span>
              <span style="margin-left:6px;font-size:12.5px;">${esc(m.action)}</span>
            </div>
            <span class="dim mono" style="font-size:11px;flex-shrink:0;">-${m.reductionPct}% → ${m.estimatedNewScore}</span>
          </div>
        `).join('')}
      </div>
    </div>

    <div class="mt-16">
      <h4 style="margin:0 0 8px;font-size:12.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--text-muted);">Compliance Framework Mapping</h4>
      <div class="chip-row">${p.compliance.map((c) => `<span class="badge badge-info">${esc(c)}</span>`).join('')}</div>
    </div>
  `;
}

// ---------- VIEW: RISK ASSESSMENT BOT ----------
function viewAssess() {
  const f = state.assessForm;
  const p = state.assessPreview;

  const tplChips = state.templates.map((t) =>
    `<button type="button" class="chip" data-template="${esc(t.id)}">${esc(t.name)}</button>`
  ).join('');

  const previewHtml = renderAssessPreviewHtml(p);

  return `
    <div class="card mb-12">
      <div class="card-sub mb-12" style="font-weight:700;text-transform:uppercase;letter-spacing:.05em;">Quick Scenario Templates</div>
      <div class="chip-row">${tplChips}</div>
    </div>

    <div class="grid-2-eq" style="align-items:start;">
      <form class="card" id="assess-form">
        <div class="card-header">
          <div>
            <h2 class="card-title">Structured Risk Assessment Intake</h2>
            <p class="card-sub">Live residual scoring updates automatically as you edit</p>
          </div>
        </div>
        <div class="grid-form">
          <div class="span-2">
            <label for="af-title">Risk Title *</label>
            <input id="af-title" name="title" required placeholder="e.g., Unencrypted customer backup bucket" value="${esc(f.title)}" />
          </div>
          <div>
            <label for="af-asset">Target Asset / System</label>
            <input id="af-asset" name="asset" placeholder="e.g., prod-billing-db" value="${esc(f.asset)}" />
          </div>
          <div>
            <label for="af-domain">Risk Domain</label>
            <select id="af-domain" name="domain">
              ${state.domains.map((d) => `<option value="${esc(d)}" ${f.domain === d ? 'selected' : ''}>${esc(d)}</option>`).join('')}
            </select>
          </div>
          <div>
            <label for="af-likelihood">Likelihood (1 = Rare, 5 = Almost Certain)</label>
            <div class="range-row">
              <input id="af-likelihood" name="likelihood" type="range" min="1" max="5" value="${f.likelihood}" />
              <span class="range-val" id="af-l-val">${f.likelihood}</span>
            </div>
          </div>
          <div>
            <label for="af-impact">Impact (1 = Minor, 5 = Catastrophic)</label>
            <div class="range-row">
              <input id="af-impact" name="impact" type="range" min="1" max="5" value="${f.impact}" />
              <span class="range-val" id="af-i-val">${f.impact}</span>
            </div>
          </div>
          <div>
            <label for="af-exposure">Exposure Surface</label>
            <select id="af-exposure" name="exposure">
              ${['internal', 'partner', 'external', 'public'].map((e) => `<option value="${e}" ${f.exposure === e ? 'selected' : ''}>${e.charAt(0).toUpperCase() + e.slice(1)}</option>`).join('')}
            </select>
          </div>
          <div>
            <label for="af-controlLevel">Control Maturity</label>
            <select id="af-controlLevel" name="controlLevel">
              ${['none', 'basic', 'managed', 'strong', 'optimized'].map((c) => `<option value="${c}" ${f.controlLevel === c ? 'selected' : ''}>${c.charAt(0).toUpperCase() + c.slice(1)}</option>`).join('')}
            </select>
          </div>
          <div class="span-2">
            <label for="af-owner">Assigned Owner</label>
            <input id="af-owner" name="owner" value="${esc(f.owner)}" />
          </div>
          <div class="span-2">
            <label for="af-description">Risk Scenario & Evidence Context</label>
            <textarea id="af-description" name="description" rows="4" placeholder="Describe vulnerabilities, exposure details, observed events, or potential blast radius…">${esc(f.description)}</textarea>
          </div>
          <div class="span-2">
            <label for="af-controls">Existing Safeguards / Controls</label>
            <input id="af-controls" name="controls" placeholder="e.g., MFA, WAF, KMS encryption, daily backups…" value="${esc(f.controls)}" />
          </div>
        </div>
        <div class="flex-row mt-16">
          <button type="submit" class="btn btn-primary">Run Bot & Save to Risk Register</button>
          <button type="button" class="btn btn-outline" id="btn-assess-ai">Deep-Review with AI Agent</button>
        </div>
      </form>

      <div class="card hud-card" id="assess-preview-box">
        <div class="card-header">
          <div>
            <h2 class="card-title">Live Bot Assessment Output</h2>
            <p class="card-sub">Automated scoring, drivers, mitigations & frameworks</p>
          </div>
        </div>
        <div id="assess-preview-inner">${previewHtml}</div>
      </div>
    </div>
  `;
}

// ---------- VIEW: RISK DETECTION SYSTEM ----------
function renderGeminiScanResult() {
  const r = state.geminiScanResult;
  if (!r) return '';
  if (r.error) {
    return `<div class="finding-card mt-12" style="margin-bottom:0;"><span class="badge badge-critical">Error</span> <span class="muted" style="margin-left:6px;font-size:12.5px;">${esc(r.error)}</span></div>`;
  }
  const isScam = r.verdict === 'Scam';
  return `
    <div class="finding-card mt-12" style="margin-bottom:0;">
      <div class="finding-top">
        <div>
          <span class="badge ${isScam ? 'badge-critical' : 'badge-low'}">${esc(r.verdict)}</span>
          <strong style="margin-left:6px;">Gemini Verdict</strong>
        </div>
        <span class="dim mono" style="font-size:11px;">${esc(r.model || '')}</span>
      </div>
      <div style="font-size:12.5px;margin-top:8px;">${esc(r.reason)}</div>
    </div>
  `;
}

function viewDetect() {
  const tabs = `
    <div class="tabs">
      <button class="tab-btn ${state.detectTab === 'scanner' ? 'active' : ''}" data-dtab="scanner">Payload & Log Scanner</button>
      <button class="tab-btn ${state.detectTab === 'alerts' ? 'active' : ''}" data-dtab="alerts">Detection Alerts (${state.alerts.filter((a) => a.status === 'Active').length} Active)</button>
      <button class="tab-btn ${state.detectTab === 'rules' ? 'active' : ''}" data-dtab="rules">Detection Rules (${state.rules.filter((r) => r.enabled).length}/${state.rules.length})</button>
    </div>
  `;

  if (state.detectTab === 'alerts') {
    const rows = state.alerts.map((a) => `
      <div class="feed-item ${a.severity === 'Critical' && a.status === 'Active' ? 'flagged' : ''}">
        <div style="flex:1;min-width:0;">
          <div class="feed-title">
            <span class="badge ${badgeClass(a.severity)}">${esc(a.severity)} • ${a.riskScore}</span>
            <span class="badge ${badgeClass(a.status)}">${esc(a.status)}</span>
            ${esc(a.title)}
          </div>
          <div class="feed-desc">${esc(a.summary)}</div>
          <div class="feed-desc" style="color:#7dd3fc;">Mitigation: ${esc(a.recommendation)}</div>
          <div class="feed-meta">${esc(a.id)} • ${esc(a.source)} • ${esc(a.tag)} • Confidence ${a.confidence}% • ${relTime(a.timestamp)}${a.escalatedRiskId ? ` • → ${esc(a.escalatedRiskId)}` : ''}</div>
        </div>
        <div class="feed-actions">
          ${a.status === 'Active' ? `
            <button class="btn btn-outline btn-xs" data-triage="${esc(a.id)}" data-action="acknowledge">Acknowledge</button>
            <button class="btn btn-danger btn-xs" data-triage="${esc(a.id)}" data-action="escalate">Escalate</button>
          ` : ''}
          <button class="btn btn-outline btn-xs" data-promote-finding="${esc(a.id)}" title="Draft AI risk register item from this finding">Promote to Risk</button>
          ${a.status !== 'Resolved' ? `<button class="btn btn-success btn-xs" data-triage="${esc(a.id)}" data-action="resolve">Resolve</button>` : ''}
          <button class="btn btn-outline btn-xs" data-ask="Analyze alert ${esc(a.id)} (${esc(a.title)}) and suggest remediation steps">AI</button>
        </div>
      </div>
    `).join('') || '<div class="muted">No alerts recorded yet.</div>';

    return `${tabs}<div class="card"><div class="card-header"><div><h2 class="card-title">Security & Anomaly Alert Queue</h2><p class="card-sub">Acknowledge, resolve, or escalate directly into the Risk Register</p></div></div><div class="feed-list">${rows}</div></div>`;
  }

  if (state.detectTab === 'rules') {
    const ruleRows = state.rules.map((r) => `
      <tr>
        <td class="mono muted">${esc(r.id)}</td>
        <td><strong>${esc(r.name)}</strong><div class="dim" style="font-size:11.5px;">${esc(r.description || r.pattern)}</div></td>
        <td><span class="badge badge-info">${esc(r.category)}</span></td>
        <td><span class="badge ${badgeClass(r.severity)}">${esc(r.severity)}</span></td>
        <td>
          <label class="switch" style="margin:0;">
            <input type="checkbox" data-toggle-rule="${esc(r.id)}" ${r.enabled ? 'checked' : ''} />
            <span class="slider"></span>
          </label>
        </td>
        <td>${r.builtin ? '<span class="dim" style="font-size:11.5px;">Built-in</span>' : `<button class="btn btn-danger btn-xs" data-del-rule="${esc(r.id)}">Delete</button>`}</td>
      </tr>
    `).join('');

    return `
      ${tabs}
      <div class="card mb-12">
        <div class="card-header"><div><h2 class="card-title">Add Custom Detection Rule</h2><p class="card-sub">Regex rules run live against all scans and the telemetry monitor</p></div></div>
        <form id="rule-form" class="grid-form">
          <div><label>Rule Name *</label><input name="name" required placeholder="e.g., Crypto Wallet Exfiltration" /></div>
          <div><label>Regex Pattern *</label><input name="pattern" required placeholder="e.g., (seed\\s+phrase|mnemonic|0x[a-fA-F0-9]{40})" /></div>
          <div><label>Severity</label><select name="severity"><option>Critical</option><option selected>High</option><option>Medium</option><option>Low</option></select></div>
          <div><label>Category</label><select name="category">${state.domains.map((d) => `<option>${esc(d)}</option>`).join('')}</select></div>
          <div class="span-2"><button type="submit" class="btn btn-primary btn-sm">Add Live Rule</button></div>
        </form>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Rule ID</th><th>Rule</th><th>Category</th><th>Severity</th><th>Enabled</th><th></th></tr></thead>
            <tbody>${ruleRows}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  // Scanner tab
  const sampleChips = state.samples.map((s) =>
    `<button type="button" class="chip" data-sample="${esc(s.id)}">${esc(s.name)}</button>`
  ).join('');

  const scanResultHtml = state.lastScan ? `
    <div class="score-hero">
      <div>
        <div class="dim" style="font-size:11px;text-transform:uppercase;letter-spacing:.05em;font-weight:700;">Detection Risk Score</div>
        <div class="score-big" style="color:${tierColor(state.lastScan.riskScore)}">${state.lastScan.riskScore}<span style="font-size:18px;color:var(--text-dim)">/100</span></div>
        <div class="score-sub">${esc(state.lastScan.lineCount)} lines scanned • ${state.lastScan.findingCount} finding(s) • ${esc(state.lastScan.source)}</div>
      </div>
      <div style="text-align:right;">
        <span class="badge ${badgeClass(state.lastScan.riskTier)}" style="font-size:13px;padding:6px 14px;">${esc(state.lastScan.riskTier)}</span>
        <div class="mt-12"><button class="btn btn-outline btn-xs" id="btn-scan-ai">Investigate with AI Agent</button></div>
      </div>
    </div>
    <p style="font-size:13px;margin:0 0 12px;">${esc(state.lastScan.summary)}</p>
    ${state.lastScan.findings.length ? state.lastScan.findings.map((f) => `
      <div class="finding-card">
        <div class="finding-top">
          <div><span class="badge ${badgeClass(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.ruleName)}</strong></div>
          <div class="flex-row" style="gap:8px;">
            <span class="dim mono" style="font-size:11px;">${esc(f.tag)} • ${f.confidence}% conf • +${f.scoreImpact}</span>
            <button type="button" class="btn btn-outline btn-xs" data-promote-finding="${esc(f.id)}">Promote to Risk</button>
          </div>
        </div>
        <div class="evidence-list">
          ${f.evidence.map((e) => `<div class="evidence-line"><span class="evidence-ln">L${e.line}</span>${esc(e.snippet)}</div>`).join('')}
        </div>
        <div style="font-size:12px;color:#7dd3fc;"><strong>Mitigation:</strong> ${esc(f.recommendation)}</div>
      </div>
    `).join('') : '<div class="badge badge-low">Clean — No threats or anomalies detected</div>'}
  ` : '<div class="muted" style="padding:28px 0;text-align:center;">Paste logs, JSON transactions, emails, code snippets, or IAM policies — or pick a sample attack preset above — then click <strong>Run Threat Scan</strong>.</div>';

  return `
    ${tabs}
    <div class="card mb-12">
      <div class="card-sub mb-12" style="font-weight:700;text-transform:uppercase;letter-spacing:.05em;">Load Sample Attack / Anomaly Payload</div>
      <div class="chip-row">${sampleChips}</div>
    </div>
    <div class="grid-2-eq" style="align-items:start;">
      <form class="card" id="scan-form">
        <div class="card-header">
          <div>
            <h2 class="card-title">Deep Content & Anomaly Scanner</h2>
            <p class="card-sub">Checks SQLi, XSS, cmd injection, secrets, PII (Luhn), phishing, IAM & z-score fraud</p>
          </div>
          <label class="btn btn-outline btn-xs" style="margin:0;cursor:pointer;">
            Upload File
            <input type="file" id="scan-file" accept=".txt,.log,.json,.csv,.eml,.yaml,.yml" hidden />
          </label>
        </div>
        <div class="mb-12">
          <label for="scan-source">Source Label</label>
          <input id="scan-source" name="source" value="manual-input" placeholder="e.g., prod-api.log" />
        </div>
        <div class="mb-12">
          <label for="scan-content">Content to Analyze *</label>
          <textarea id="scan-content" name="content" rows="11" placeholder="Paste server logs, JSON transaction arrays, email text, config policies, or source snippets…"></textarea>
        </div>
        <div class="space-between">
          <label style="display:flex;align-items:center;gap:8px;margin:0;cursor:pointer;">
            <input type="checkbox" id="scan-create-alert" checked style="width:auto;" />
            <span>Auto-create Alert if score ≥ 35</span>
          </label>
          <div class="flex-row" style="gap:8px;">
            <button type="button" class="btn btn-outline" id="btn-ask-gemini" ${state.geminiScanBusy ? 'disabled' : ''}>${state.geminiScanBusy ? 'Asking Gemini…' : 'Ask Gemini'}</button>
            <button type="submit" class="btn btn-primary">Run Threat Scan</button>
          </div>
        </div>
        <div id="gemini-scan-result">${renderGeminiScanResult()}</div>
      </form>
      <div class="card">
        <div class="card-header">
          <div><h2 class="card-title">Detection Results & Evidence</h2><p class="card-sub">Secrets and PII are automatically redacted in evidence snippets</p></div>
        </div>
        ${scanResultHtml}
      </div>
    </div>
  `;
}

// ---------- VIEW: RISK REGISTER ----------
function viewRegister() {
  const fl = state.filters;
  let rows = [...state.risks];
  if (fl.search) {
    const q = fl.search.toLowerCase();
    rows = rows.filter((r) => `${r.id} ${r.title} ${r.asset} ${r.category || r.domain} ${r.owner} ${r.sourceFindingId || ''} ${(r.frameworkControls || []).join(' ')}`.toLowerCase().includes(q));
  }
  if (fl.domain) rows = rows.filter((r) => (r.category || r.domain) === fl.domain);
  if (fl.framework) rows = rows.filter((r) => (r.framework || 'Both') === fl.framework);
  if (fl.tier) rows = rows.filter((r) => r.riskTier === fl.tier);
  if (fl.status) rows = rows.filter((r) => r.status === fl.status);
  if (fl.hmL && fl.hmI) {
    rows = rows.filter((r) => {
      const l = state.heatmapMode === 'inherent' ? (r.inherentLikelihood ?? r.likelihood) : (r.residualLikelihood ?? r.likelihood);
      const i = state.heatmapMode === 'inherent' ? (r.inherentImpact ?? r.impact) : (r.residualImpact ?? r.impact);
      return Number(l) === fl.hmL && Number(i) === fl.hmI;
    });
  }

  const pendingCount = state.risks.filter((r) => r.status === 'Pending Review').length;
  const openCount = state.risks.filter((r) => r.status === 'Open').length;
  const inProgCount = state.risks.filter((r) => r.status === 'In Progress').length;
  const mitigatedCount = state.risks.filter((r) => r.status === 'Mitigated').length;
  const acceptedCount = state.risks.filter((r) => r.status === 'Accepted').length;
  const aiCount = state.risks.filter((r) => r.aiGenerated).length;

  const isoCount = state.risks.filter((r) => r.framework === 'ISO 27001' || r.framework === 'Both').length;
  const nistCount = state.risks.filter((r) => r.framework === 'NIST CSF' || r.framework === 'Both').length;
  const totalForBar = Math.max(1, state.risks.length);

  const liveHeatmap = computeRiskHeatmap(state.risks, state.heatmapMode);

  const tableRows = rows.map((r) => {
    const isPending = r.status === 'Pending Review';
    const inhL = r.inherentLikelihood ?? r.likelihood ?? 3;
    const inhI = r.inherentImpact ?? r.impact ?? 3;
    const resL = r.residualLikelihood ?? r.likelihood ?? 2;
    const resI = r.residualImpact ?? r.impact ?? 3;
    const controlsHtml = (r.frameworkControls || []).slice(0, 4).map((c) => `<span class="control-tag">${esc(c)}</span>`).join('');

    return `
    <tr style="${isPending ? 'background:rgba(234,179,8,0.04);' : ''}">
      <td class="mono muted" style="white-space:nowrap;">
        <div>${esc(r.id)}</div>
        ${r.aiGenerated ? '<span class="badge badge-ai" style="margin-top:4px;font-size:10px;padding:1px 6px;">AI</span>' : ''}
      </td>
      <td style="min-width:210px;">
        <button type="button" data-open-risk="${esc(r.id)}" style="background:none;border:none;color:#eef2ff;font:inherit;font-weight:600;cursor:pointer;padding:0;text-align:left;">${esc(r.title)}</button>
        <div class="dim" style="font-size:11.5px;">${esc(r.asset)} • ${esc(r.category || r.domain)}${r.sourceFindingId ? ` • <span class="mono">${esc(r.sourceFindingId)}</span>` : ''}</div>
        ${r.aiRationale && isPending ? `<div style="font-size:11.5px;color:#fde68a;margin-top:3px;">AI: ${esc(r.aiRationale.slice(0, 110))}${r.aiRationale.length > 110 ? '…' : ''}</div>` : ''}
      </td>
      <td style="min-width:130px;">
        <span class="badge badge-info">${esc(r.framework || 'Both')}</span>
        <div class="control-tags">${controlsHtml || '<span class="dim" style="font-size:11px;">—</span>'}</div>
      </td>
      <td class="mono" style="white-space:nowrap;">
        <div>L${inhL}×I${inhI}</div>
        <div class="dim" style="font-size:11px;">${r.inherentScore}/100</div>
      </td>
      <td style="white-space:nowrap;">
        <span class="badge ${badgeClass(r.riskTier)}">${r.residualScore} • ${esc(r.riskTier)}</span>
        <div class="dim mono" style="font-size:11px;margin-top:3px;">L${resL}×I${resI}</div>
      </td>
      <td style="white-space:nowrap;">
        <div style="font-size:12px;font-weight:600;">${esc(r.treatment || 'Mitigate')}</div>
        <div class="dim" style="font-size:11px;">${esc(r.owner)}</div>
        <div class="dim mono" style="font-size:10.5px;">${esc(r.dueDate || '')}</div>
      </td>
      <td>
        <select data-risk-status="${esc(r.id)}" style="padding:5px 8px;font-size:12px;width:auto;">
          ${state.riskStatuses.map((st) => `<option ${r.status === st ? 'selected' : ''}>${st}</option>`).join('')}
        </select>
      </td>
      <td>
        <div class="flex-row" style="gap:5px;flex-wrap:nowrap;">
          ${isPending ? `<button class="btn btn-success btn-xs" data-approve-risk="${esc(r.id)}" title="Approve AI draft to Open">Approve</button>` : ''}
          <button class="btn btn-outline btn-xs" data-edit-risk="${esc(r.id)}">Edit</button>
          <button class="btn btn-danger btn-xs" data-del-risk="${esc(r.id)}">${isPending ? 'Dismiss' : 'Delete'}</button>
        </div>
      </td>
    </tr>
  `;
  }).join('') || '<tr><td colspan="8" class="muted" style="text-align:center;padding:28px;">No risks match current filters.</td></tr>';

  return `
    <div class="card mb-12">
      <div class="space-between">
        <div>
          <h2 class="card-title">AI-Automated Risk Register</h2>
          <p class="card-sub">SQLite-backed register • ${state.risks.length} total (${aiCount} AI-generated) • Click heatmap cells to filter</p>
        </div>
        <div class="flex-row">
          <select id="reg-ai-framework" style="width:auto;" title="Framework for AI-generated risks">
            ${state.frameworks.map((fw) => `<option value="${esc(fw)}" ${state.registerFramework === fw ? 'selected' : ''}>${esc(fw)}</option>`).join('')}
          </select>
          <button class="btn btn-primary btn-sm" id="btn-auto-generate-risks" ${state.generatingRisks ? 'disabled' : ''}>
            ${state.generatingRisks ? 'Drafting Risks…' : 'Auto-Generate Risks with AI'}
          </button>
          <button class="btn btn-outline btn-sm" id="btn-exec-summary">Executive Summary</button>
          <a class="btn btn-outline btn-sm" href="/api/risks/export/csv" download>Export CSV</a>
          <button class="btn btn-outline btn-sm" id="btn-new-risk">+ New Risk</button>
        </div>
      </div>
    </div>

    <div class="grid-2-eq mb-12">
      <div class="card hud-card">
        <div class="card-header">
          <div>
            <h3 class="card-title">5×5 Threat Matrix (${state.heatmapMode === 'inherent' ? 'Inherent' : 'Residual'} L × I)</h3>
            <p class="card-sub">Updates live as risks are added, approved, or edited</p>
          </div>
          <div class="mode-toggle">
            <button type="button" class="${state.heatmapMode === 'residual' ? 'active' : ''}" data-hm-mode="residual">Residual</button>
            <button type="button" class="${state.heatmapMode === 'inherent' ? 'active' : ''}" data-hm-mode="inherent">Inherent</button>
          </div>
        </div>
        ${renderHeatmap(liveHeatmap, { activeL: fl.hmL, activeI: fl.hmI })}
      </div>

      <div class="card hud-card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Register Posture & Framework Coverage</h3>
            <p class="card-sub">Live status distribution & ISO 27001 / NIST CSF alignment</p>
          </div>
          <span class="badge badge-info">SQLite</span>
        </div>
        <div class="grid-3 mb-12" style="gap:10px;">
          <div class="feed-item" style="padding:10px 12px;flex-direction:column;gap:2px;">
            <span class="dim" style="font-size:11px;text-transform:uppercase;">Pending Review</span>
            <strong style="font-size:20px;color:#fde047;">${pendingCount}</strong>
          </div>
          <div class="feed-item" style="padding:10px 12px;flex-direction:column;gap:2px;">
            <span class="dim" style="font-size:11px;text-transform:uppercase;">Open</span>
            <strong style="font-size:20px;color:#fdba74;">${openCount}</strong>
          </div>
          <div class="feed-item" style="padding:10px 12px;flex-direction:column;gap:2px;">
            <span class="dim" style="font-size:11px;text-transform:uppercase;">In Progress</span>
            <strong style="font-size:20px;color:#7dd3fc;">${inProgCount}</strong>
          </div>
        </div>
        <div class="grid-2-eq" style="gap:10px;margin-bottom:12px;">
          <div class="feed-item" style="padding:8px 12px;">
            <span class="dim" style="font-size:11.5px;">Mitigated</span><strong>${mitigatedCount}</strong>
          </div>
          <div class="feed-item" style="padding:8px 12px;">
            <span class="dim" style="font-size:11.5px;">Accepted</span><strong>${acceptedCount}</strong>
          </div>
        </div>
        <div class="domain-row">
          <div class="domain-meta"><span>ISO 27001 Mapped</span><span class="muted">${isoCount} (${Math.round((isoCount / totalForBar) * 100)}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.round((isoCount / totalForBar) * 100)}%"></div></div>
        </div>
        <div class="domain-row" style="margin-bottom:0;">
          <div class="domain-meta"><span>NIST CSF Mapped</span><span class="muted">${nistCount} (${Math.round((nistCount / totalForBar) * 100)}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.round((nistCount / totalForBar) * 100)}%"></div></div>
        </div>
      </div>
    </div>

    ${state.generatingRisks ? `<div class="mb-12">${renderDecodeLoader([
      'ANALYZING UNMAPPED HIGH-SEVERITY FINDINGS...',
      `MAPPING ${state.registerFramework || 'BOTH'} CONTROL IDENTIFIERS...`,
      'CALCULATING INHERENT & RESIDUAL L×I MATRIX...',
      'PERSISTING DRAFTS TO SQLITE [Pending Review]...',
    ])}</div>` : ''}

    ${pendingCount > 0 ? `
      <div class="pending-banner">
        <div><strong>${pendingCount} AI-drafted risk${pendingCount > 1 ? 's' : ''} awaiting review.</strong> Use Approve, Edit, or Dismiss to validate before formal acceptance.</div>
        <button type="button" class="btn btn-outline btn-xs" id="btn-filter-pending">${fl.status === 'Pending Review' ? 'Show All Statuses' : 'Show Pending Review'}</button>
      </div>
    ` : ''}

    <div class="card mb-12">
      <div class="space-between mb-12">
        <div class="flex-row">
          <input id="reg-search" placeholder="Search ID, title, asset, control ID…" value="${esc(fl.search)}" style="width:240px;" />
          <select id="reg-status" style="width:auto;"><option value="">All Statuses</option>${state.riskStatuses.map((s) => `<option ${fl.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select>
          <select id="reg-framework" style="width:auto;"><option value="">All Frameworks</option>${state.frameworks.map((fw) => `<option ${fl.framework === fw ? 'selected' : ''}>${esc(fw)}</option>`).join('')}</select>
          <select id="reg-tier" style="width:auto;"><option value="">All Severities</option>${['Critical', 'High', 'Medium', 'Low'].map((t) => `<option ${fl.tier === t ? 'selected' : ''}>${t}</option>`).join('')}</select>
          ${(fl.hmL || fl.hmI) ? `<button class="chip" id="btn-clear-hm">Cell L${fl.hmL}×I${fl.hmI} ✕</button>` : ''}
        </div>
        <span class="dim" style="font-size:12px;">Showing ${rows.length} of ${state.risks.length}</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Risk / Asset</th><th>Framework & Controls</th><th>Inherent</th><th>Residual</th><th>Treatment / Owner</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>${tableRows}</tbody>
        </table>
      </div>
    </div>
  `;
}

// ---------- VIEW: AI AGENT HUB ----------
function renderMessageBubble(m) {
  const traceHtml = (m.toolTrace && m.toolTrace.length)
    ? `<div class="trace-pills">${m.toolTrace.map((t) => `<span class="trace-pill" title="${esc(t.preview)}">⚙ ${esc(t.tool)}</span>`).join('')}</div>`
    : '';
  const body = m.role === 'user' ? esc(m.content) : renderMd(m.content);
  const reportBtn = m.reportMarkdown
    ? `<button class="btn btn-outline btn-xs mt-12" data-dl-report="1">Download Markdown Report</button>`
    : '';
  return `
    <div class="chat-msg ${m.role}">
      ${traceHtml}
      <div>${body}</div>
      ${reportBtn}
      <div class="msg-meta">${m.role === 'assistant' ? `<span>SentinelAI • ${esc(m.mode || 'builtin')}</span>` : '<span>You</span>'}<span>${relTime(m.timestamp)}</span></div>
    </div>
  `;
}

function viewAgent() {
  const messagesHtml = state.chatHistory.map(renderMessageBubble).join('');
  const tools = [
    ['get_risk_summary', 'Computes live posture & KPIs'],
    ['list_risks', 'Filters the Risk Register'],
    ['create_risk_assessment', 'Scores & saves a new risk'],
    ['update_risk_status', 'Updates remediation status'],
    ['scan_content', 'Runs multi-layer threat scanner'],
    ['list_alerts', 'Queries active anomaly alerts'],
    ['triage_alert', 'Acks, resolves, or escalates'],
    ['add_detection_rule', 'Creates live custom regex rules'],
    ['generate_report', 'Compiles board Markdown report'],
  ];

  return `
    <div class="agent-layout">
      <div class="card chat-card">
        <div class="chat-header">
          <div class="flex-row">
            <span class="status-dot"></span>
            <div>
              <strong>SentinelAI Autonomous Agent</strong>
              <div class="dim" style="font-size:11.5px;">Mode: ${esc(document.getElementById('sidebar-engine-mode')?.textContent || 'Built-in Sentinel')} • Real tool-calling enabled</div>
            </div>
          </div>
          <button class="btn btn-outline btn-xs" id="btn-clear-chat">Clear Chat</button>
        </div>
        <div class="chat-messages" id="hub-messages">
          ${messagesHtml}
          ${state.agentBusy ? `<div class="chat-msg assistant" style="padding:0;border:none;background:none;">${renderDecodeLoader(['PARSING INTENT & TOOL SCHEMA...', 'EXECUTING AUTONOMOUS AGENT TOOLS...'])}</div>` : ''}
        </div>
        <div class="chat-quick">
          <button class="chip" data-quick="Give me a full posture summary and top critical risks">Full posture audit</button>
          <button class="chip" data-quick="List all active critical alerts">Triage critical alerts</button>
          <button class="chip" data-quick="Assess risk for public cloud API gateway with high impact and no controls">Create risk assessment</button>
          <button class="chip" data-quick="Scan: GET /api/users?id=1 UNION SELECT email,password FROM users-- AND AWS_KEY=AKIAIOSFODNN7EXAMPLE">Scan sample exploit</button>
          <button class="chip" data-quick="Generate executive board risk report">Generate board report</button>
        </div>
        <form class="chat-form" id="hub-form">
          <input id="hub-prompt" placeholder="Ask SentinelAI to assess risks, scan logs/JSON, triage alerts, add rules, or generate reports…" autocomplete="off" ${state.agentBusy ? 'disabled' : ''} />
          <button type="submit" class="btn btn-primary" ${state.agentBusy ? 'disabled' : ''}>${state.agentBusy ? 'Running…' : 'Send'}</button>
        </form>
      </div>

      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h3 class="card-title mb-12">Registered Agent Tools (9)</h3>
          <div class="feed-list" style="gap:7px;">
            ${tools.map(([n, d]) => `<div class="feed-item" style="padding:8px 10px;"><div><code style="color:var(--accent);font-size:11.5px;">${n}</code><div class="dim" style="font-size:11px;">${d}</div></div></div>`).join('')}
          </div>
        </div>
        <div class="card">
          <h3 class="card-title mb-12">Execution Trace Log</h3>
          <div class="feed-list" style="gap:7px;max-height:240px;overflow-y:auto;">
            ${state.agentLogs.slice(0, 8).map((l) => `<div class="feed-item" style="padding:8px 10px;"><div><span class="trace-pill">${esc(l.tool)}</span><div class="muted" style="font-size:11.5px;margin-top:3px;">${esc(l.summary)}</div></div></div>`).join('')}
          </div>
        </div>
      </div>
    </div>
  `;
}

// ---------- VIEW: SETTINGS ----------
function viewSettings() {
  const s = state.settings;
  return `
    <div class="grid-2-eq" style="align-items:start;">
      <form class="card" id="settings-form">
        <div class="card-header">
          <div>
            <h2 class="card-title">AI Agent Provider Integration</h2>
            <p class="card-sub">Works 100% offline on Built-in Sentinel Engine, or connect a live LLM with native function calling</p>
          </div>
        </div>
        <div class="mb-12">
          <label for="st-provider">Active AI Engine</label>
          <select id="st-provider" name="aiProvider">
            <option value="builtin" ${s.aiProvider === 'builtin' ? 'selected' : ''}>Built-in Sentinel Engine (Offline • Zero Setup)</option>
            <option value="gemini" ${s.aiProvider === 'gemini' ? 'selected' : ''}>Google Gemini API (Live Tool-Calling)</option>
            <option value="openai" ${s.aiProvider === 'openai' ? 'selected' : ''}>OpenAI-Compatible API (Live Tool-Calling)</option>
          </select>
        </div>

        <div class="card mb-12" style="background:var(--bg-input);padding:14px;">
          <div style="font-weight:700;margin-bottom:8px;">Google Gemini Configuration</div>
          <div class="grid-form">
            <div><label>Model</label><input name="geminiModel" value="${esc(s.geminiModel || 'gemini-3.5-flash-lite')}" /></div>
            <div><label>API Key ${s.hasGeminiKey ? '<span class="badge badge-low">Configured</span>' : ''}</label><input type="password" name="geminiApiKey" placeholder="Leave blank to keep current" /></div>
          </div>
        </div>

        <div class="card mb-12" style="background:var(--bg-input);padding:14px;">
          <div style="font-weight:700;margin-bottom:8px;">OpenAI-Compatible Configuration</div>
          <div class="grid-form">
            <div class="span-2"><label>Base URL</label><input name="openaiBaseUrl" value="${esc(s.openaiBaseUrl || 'https://api.openai.com/v1')}" /></div>
            <div><label>Model</label><input name="openaiModel" value="${esc(s.openaiModel || 'gpt-4o-mini')}" /></div>
            <div><label>API Key ${s.hasOpenaiKey ? '<span class="badge badge-low">Configured</span>' : ''}</label><input type="password" name="openaiApiKey" placeholder="Leave blank to keep current" /></div>
          </div>
        </div>

        <div class="grid-form mb-12">
          <div>
            <label>Detection Sensitivity (0.5 – 2.0)</label>
            <input name="sensitivity" type="number" step="0.1" min="0.5" max="2.0" value="${s.sensitivity ?? 1.0}" />
          </div>
          <div>
            <label>Auto-Escalate Threshold (50 – 99)</label>
            <input name="autoEscalateThreshold" type="number" min="50" max="99" value="${s.autoEscalateThreshold ?? 88}" />
          </div>
        </div>

        <div class="flex-row">
          <button type="submit" class="btn btn-primary">Save Settings</button>
          <button type="button" class="btn btn-outline" id="btn-clear-keys">Clear API Keys</button>
        </div>
      </form>

      <div style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h3 class="card-title">Reports & Data Exports</h3>
          <p class="card-sub mb-12">Download structured outputs for audits, SIEM correlation, or leadership review.</p>
          <div class="flex-row">
            <button class="btn btn-outline btn-sm" id="btn-settings-report">Download Executive Report (.md)</button>
            <a class="btn btn-outline btn-sm" href="/api/export/risks.csv" download>Export Risks (.csv)</a>
            <a class="btn btn-outline btn-sm" href="/api/export/risks.json" download>Export Risks (.json)</a>
          </div>
        </div>
        <div class="card" style="border-color:rgba(239,68,68,0.35);">
          <h3 class="card-title" style="color:#fca5a5;">Reset Demo Workspace</h3>
          <p class="card-sub mb-12">Restores seeded risks, alerts, built-in rules, and agent history to the initial clean state.</p>
          <button class="btn btn-danger btn-sm" id="btn-reset-demo">Reset Data to Defaults</button>
        </div>
      </div>
    </div>
  `;
}

// ---------- EVENTS & ACTIONS ----------
function bindViewEvents() {
  document.querySelectorAll('[data-goto]').forEach((el) => {
    el.addEventListener('click', () => {
      if (el.dataset.dtab) state.detectTab = el.dataset.dtab;
      setView(el.dataset.goto);
    });
  });

  document.querySelectorAll('[data-dtab]').forEach((el) => {
    el.addEventListener('click', () => {
      state.detectTab = el.dataset.dtab;
      renderView();
    });
  });

  document.querySelectorAll('[data-ask]').forEach((el) => {
    el.addEventListener('click', () => {
      openDrawer();
      sendAgentMessage(el.dataset.ask);
    });
  });

  document.querySelectorAll('[data-quick]').forEach((el) => {
    el.addEventListener('click', () => sendAgentMessage(el.dataset.quick));
  });

  document.querySelectorAll('[data-open-risk]').forEach((el) => {
    el.addEventListener('click', () => showRiskDetail(el.dataset.openRisk));
  });

  document.querySelectorAll('[data-hm-l]').forEach((el) => {
    el.addEventListener('click', () => {
      const l = Number(el.dataset.hmL);
      const i = Number(el.dataset.hmI);
      if (state.view === 'register' && state.filters.hmL === l && state.filters.hmI === i) {
        state.filters.hmL = null;
        state.filters.hmI = null;
      } else {
        state.filters.hmL = l;
        state.filters.hmI = i;
      }
      setView('register');
    });
  });

  document.querySelectorAll('[data-hm-mode]').forEach((el) => {
    el.addEventListener('click', () => {
      state.heatmapMode = el.dataset.hmMode;
      state.filters.hmL = null;
      state.filters.hmI = null;
      renderView();
    });
  });

  document.querySelectorAll('[data-promote-finding]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const findingId = btn.dataset.promoteFinding;
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = 'Drafting…';
      try {
        const res = await api.generateRisks({ findingId, framework: state.registerFramework || 'Both' });
        state.risks = res.risks || state.risks;
        state.alerts = res.alerts || state.alerts;
        state.summary = res.summary || state.summary;
        syncChrome();
        if (res.generated?.length) {
          toast(`Drafted ${res.generated[0].id} (Pending Review) from ${findingId}`, 'success');
        } else {
          toast(res.skipped?.[0]?.reason || res.message || 'Finding already mapped to an open risk.', 'info');
        }
        renderView();
      } catch (err) {
        toast(`Promote failed: ${err.message}`, 'critical');
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  document.getElementById('btn-dash-monitor')?.addEventListener('click', toggleMonitor);

  // Triage alerts
  document.querySelectorAll('[data-triage]').forEach((el) => {
    el.addEventListener('click', async () => {
      try {
        const res = await api.triageAlert(el.dataset.triage, el.dataset.action);
        state.alerts = res.alerts;
        state.risks = res.risks;
        state.summary = res.summary;
        syncChrome();
        renderView();
        toast(`Alert ${el.dataset.triage} → ${res.result.status}${res.result.escalatedRiskId ? ` (${res.result.escalatedRiskId})` : ''}`, 'success');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  // Assessment Bot
  const assessForm = document.getElementById('assess-form');
  if (assessForm) {
    const syncFormState = () => {
      const fd = new FormData(assessForm);
      state.assessForm = {
        title: String(fd.get('title') || ''),
        asset: String(fd.get('asset') || ''),
        domain: String(fd.get('domain') || 'Cybersecurity'),
        likelihood: Number(fd.get('likelihood') || 3),
        impact: Number(fd.get('impact') || 3),
        exposure: String(fd.get('exposure') || 'external'),
        controlLevel: String(fd.get('controlLevel') || 'basic'),
        owner: String(fd.get('owner') || 'Security Ops'),
        description: String(fd.get('description') || ''),
        controls: String(fd.get('controls') || ''),
      };
      document.getElementById('af-l-val').textContent = state.assessForm.likelihood;
      document.getElementById('af-i-val').textContent = state.assessForm.impact;
    };

    let previewTimer;
    const triggerPreview = () => {
      syncFormState();
      clearTimeout(previewTimer);
      previewTimer = setTimeout(async () => {
        try {
          state.assessPreview = await api.previewRisk(state.assessForm);
          const box = document.getElementById('assess-preview-inner');
          if (box) box.innerHTML = renderAssessPreviewHtml(state.assessPreview);
        } catch { /* ignore transient preview error */ }
      }, 180);
    };

    assessForm.addEventListener('input', triggerPreview);
    assessForm.addEventListener('change', triggerPreview);
    assessForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      syncFormState();
      try {
        const res = await api.createRisk(state.assessForm);
        state.risks.unshift(res.risk);
        state.summary = res.summary;
        syncChrome();
        toast(`Saved ${res.risk.id} (${res.risk.residualScore}/100 ${res.risk.riskTier}) to Risk Register!`, 'success');
        showRiskDetail(res.risk.id);
      } catch (err) {
        toast(err.message, 'critical');
      }
    });

    document.getElementById('btn-assess-ai')?.addEventListener('click', () => {
      syncFormState();
      openDrawer();
      const f = state.assessForm;
      sendAgentMessage(`Assess risk for "${f.title || 'Unnamed asset'}" (${f.asset || 'platform'}) with ${f.impact >= 4 ? 'high' : 'medium'} impact, ${f.exposure} exposure, and ${f.controlLevel === 'none' ? 'no controls' : f.controlLevel + ' controls'}. Context: ${f.description}`);
    });

    document.querySelectorAll('[data-template]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const tpl = state.templates.find((t) => t.id === btn.dataset.template);
        if (!tpl) return;
        state.assessForm = { ...tpl, title: tpl.name };
        state.assessPreview = await api.previewRisk(state.assessForm);
        renderView();
      });
    });

    if (!state.assessPreview) {
      api.previewRisk(state.assessForm).then((p) => { state.assessPreview = p; renderView(); }).catch(() => {});
    }
  }

  // Detection Scanner
  const scanForm = document.getElementById('scan-form');
  if (scanForm) {
    document.querySelectorAll('[data-sample]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const s = state.samples.find((x) => x.id === btn.dataset.sample);
        if (!s) return;
        document.getElementById('scan-source').value = s.source;
        document.getElementById('scan-content').value = s.content;
      });
    });

    document.getElementById('scan-file')?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const text = await file.text();
      document.getElementById('scan-source').value = file.name;
      document.getElementById('scan-content').value = text.slice(0, 60000);
      toast(`Loaded ${file.name}`, 'info');
    });

    scanForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const source = document.getElementById('scan-source').value.trim() || 'manual-input';
      const content = document.getElementById('scan-content').value;
      const createAlert = document.getElementById('scan-create-alert').checked;
      try {
        const res = await api.scan({ source, content, createAlert });
        state.lastScan = res.scan;
        state.summary = res.summary;
        if (res.alert) state.alerts.unshift(res.alert);
        pushSysLog(res.alert ? 'ALERT' : 'SCAN', `Scanned ${source}: ${res.scan.riskScore}/100 (${res.scan.riskTier})${res.alert ? ` -> ${res.alert.id}` : ''}`, res.alert ? 'alert' : 'db');
        syncChrome();
        renderView();
        toast(res.alert ? `Threat detected (${res.scan.riskScore}/100) — Alert ${res.alert.id} created` : `Scan clean (${res.scan.riskScore}/100)`, res.alert ? 'critical' : 'success');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });

    document.getElementById('btn-scan-ai')?.addEventListener('click', () => {
      if (!state.lastScan) return;
      openDrawer();
      sendAgentMessage(`Analyze recent scan ${state.lastScan.source} which scored ${state.lastScan.riskScore}/100 (${state.lastScan.riskTier}): ${state.lastScan.summary}`);
    });

    document.getElementById('btn-ask-gemini')?.addEventListener('click', async () => {
      if (state.geminiScanBusy) return;
      const textarea = document.getElementById('scan-content');
      const content = (textarea?.value || '').trim();
      if (!content) {
        toast('Please paste some text to check first.', 'info');
        textarea?.focus();
        return;
      }
      const btn = document.getElementById('btn-ask-gemini');
      const box = document.getElementById('gemini-scan-result');
      state.geminiScanBusy = true;
      state.geminiScanResult = null;
      if (btn) { btn.disabled = true; btn.textContent = 'Asking Gemini…'; }
      if (box) box.innerHTML = `<div class="mt-12">${renderDecodeLoader([
        'SENDING PAYLOAD TO GEMINI CLASSIFIER...',
        'EVALUATING PHISHING / SCAM SIGNALS...',
      ])}</div>`;
      pushSysLog('GEMINI', 'Analyzing pasted payload for Safe / Scam verdict…', 'agent');
      try {
        const res = await api.askGeminiScan(content);
        state.geminiScanResult = { verdict: res.verdict, reason: res.reason, model: res.model };
        pushSysLog('GEMINI', `Verdict: ${res.verdict.toUpperCase()} (${res.model})`, res.verdict === 'Scam' ? 'alert' : 'db');
      } catch (err) {
        state.geminiScanResult = { error: err.message };
        pushSysLog('GEMINI', `Error: ${err.message}`, 'alert');
        toast(`Gemini error: ${err.message}`, 'critical');
      } finally {
        state.geminiScanBusy = false;
        const curBtn = document.getElementById('btn-ask-gemini');
        const curBox = document.getElementById('gemini-scan-result');
        if (curBtn) { curBtn.disabled = false; curBtn.textContent = 'Ask Gemini'; }
        if (curBox) curBox.innerHTML = renderGeminiScanResult();
      }
    });
  }

  // Rules
  document.getElementById('rule-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await api.addRule(Object.fromEntries(fd.entries()));
      state.rules = res.rules;
      renderView();
      toast(`Added rule ${res.rule.id}`, 'success');
    } catch (err) {
      toast(err.message, 'critical');
    }
  });

  document.querySelectorAll('[data-toggle-rule]').forEach((el) => {
    el.addEventListener('change', async () => {
      try {
        const res = await api.updateRule(el.dataset.toggleRule, { enabled: el.checked });
        const idx = state.rules.findIndex((r) => r.id === res.rule.id);
        if (idx >= 0) state.rules[idx] = res.rule;
        toast(`${res.rule.id} ${res.rule.enabled ? 'enabled' : 'disabled'}`, 'info');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  document.querySelectorAll('[data-del-rule]').forEach((el) => {
    el.addEventListener('click', async () => {
      try {
        await api.deleteRule(el.dataset.delRule);
        state.rules = state.rules.filter((r) => r.id !== el.dataset.delRule);
        renderView();
        toast('Custom rule deleted', 'info');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  // Risk Register filters, AI generation, inline approve/edit/dismiss & summary
  document.getElementById('reg-ai-framework')?.addEventListener('change', (e) => { state.registerFramework = e.target.value; });
  document.getElementById('reg-search')?.addEventListener('input', (e) => {
    state.filters.search = e.target.value;
    const pos = e.target.selectionStart;
    renderView();
    const inp = document.getElementById('reg-search');
    if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
  });
  document.getElementById('reg-domain')?.addEventListener('change', (e) => { state.filters.domain = e.target.value; renderView(); });
  document.getElementById('reg-framework')?.addEventListener('change', (e) => { state.filters.framework = e.target.value; renderView(); });
  document.getElementById('reg-tier')?.addEventListener('change', (e) => { state.filters.tier = e.target.value; renderView(); });
  document.getElementById('reg-status')?.addEventListener('change', (e) => { state.filters.status = e.target.value; renderView(); });
  document.getElementById('btn-clear-hm')?.addEventListener('click', () => { state.filters.hmL = null; state.filters.hmI = null; renderView(); });
  document.getElementById('btn-filter-pending')?.addEventListener('click', () => {
    state.filters.status = state.filters.status === 'Pending Review' ? '' : 'Pending Review';
    renderView();
  });
  document.getElementById('btn-new-risk')?.addEventListener('click', () => openRiskEditor(null));
  document.getElementById('btn-exec-summary')?.addEventListener('click', openExecutiveSummaryModal);

  document.getElementById('btn-auto-generate-risks')?.addEventListener('click', async () => {
    if (state.generatingRisks) return;
    state.generatingRisks = true;
    renderView();
    pushSysLog('AI-AGENT', `Drafting ${state.registerFramework || 'Both'} risks from unmapped findings…`, 'agent');
    try {
      const res = await api.generateRisks({ framework: state.registerFramework || 'Both' });
      state.risks = res.risks || state.risks;
      state.alerts = res.alerts || state.alerts;
      state.summary = res.summary || state.summary;
      syncChrome();
      if (res.generated?.length) {
        const first = res.generated[0];
        pushSysLog('DB', `SQLite sync OK — saved ${res.generated.length} draft(s) (e.g., ${first.id} -> ${first.framework} ${(first.frameworkControls || [])[0] || ''})`, 'db');
        toast(`Generated ${res.generated.length} ${res.framework} risk(s) via ${res.mode} — review below!`, 'success');
      } else {
        pushSysLog('AI-AGENT', `Deduplication check complete — ${res.skipped?.length || 0} skipped`, 'agent');
        toast(res.message || 'No new unmapped high-severity findings to draft.', 'info');
      }
      if (res.fallbackNote) toast(res.fallbackNote, 'info');
    } catch (err) {
      pushSysLog('AI-AGENT', `Generation failed: ${err.message}`, 'alert');
      toast(`Auto-generate failed: ${err.message}`, 'critical');
    } finally {
      state.generatingRisks = false;
      renderView();
    }
  });

  document.querySelectorAll('[data-approve-risk]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const res = await api.updateRisk(btn.dataset.approveRisk, { status: 'Open' });
        const idx = state.risks.findIndex((r) => r.id === res.risk.id);
        if (idx >= 0) state.risks[idx] = res.risk;
        state.summary = res.summary;
        pushSysLog('DB', `Approved ${res.risk.id} -> status: Open (SQLite persisted)`, 'db');
        syncChrome();
        renderView();
        toast(`Approved ${res.risk.id} → Open`, 'success');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  document.querySelectorAll('[data-edit-risk]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const r = state.risks.find((x) => x.id === btn.dataset.editRisk);
      if (r) openRiskEditor(r);
    });
  });

  document.querySelectorAll('[data-risk-status]').forEach((sel) => {
    sel.addEventListener('change', async () => {
      try {
        const res = await api.updateRisk(sel.dataset.riskStatus, { status: sel.value });
        const idx = state.risks.findIndex((r) => r.id === res.risk.id);
        if (idx >= 0) state.risks[idx] = res.risk;
        state.summary = res.summary;
        syncChrome();
        renderView();
        toast(`${res.risk.id} status → ${res.risk.status}`, 'success');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  document.querySelectorAll('[data-del-risk]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const res = await api.deleteRisk(btn.dataset.delRisk);
        state.risks = state.risks.filter((r) => r.id !== btn.dataset.delRisk);
        state.summary = res.summary;
        pushSysLog('DB', `Removed ${res.deleted} (SQLite sync OK)`, 'db');
        syncChrome();
        renderView();
        toast(`Removed ${res.deleted}`, 'info');
      } catch (err) {
        toast(err.message, 'critical');
      }
    });
  });

  // Agent Hub
  const hubForm = document.getElementById('hub-form');
  if (hubForm) {
    hubForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const input = document.getElementById('hub-prompt');
      const msg = input.value.trim();
      if (!msg) return;
      input.value = '';
      sendAgentMessage(msg);
    });
    const box = document.getElementById('hub-messages');
    if (box) box.scrollTop = box.scrollHeight;
  }

  document.getElementById('btn-clear-chat')?.addEventListener('click', async () => {
    const res = await api.clearChat();
    state.chatHistory = res.chatHistory;
    syncChrome();
    renderView();
    toast('Conversation cleared', 'info');
  });

  document.querySelectorAll('[data-dl-report]').forEach((b) => {
    b.addEventListener('click', exportReport);
  });

  // Settings
  document.getElementById('settings-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      state.settings = await api.updateSettings(Object.fromEntries(fd.entries()));
      syncChrome();
      renderView();
      toast('Settings saved securely', 'success');
    } catch (err) {
      toast(err.message, 'critical');
    }
  });

  document.getElementById('btn-clear-keys')?.addEventListener('click', async () => {
    state.settings = await api.updateSettings({ clearKeys: true, aiProvider: 'builtin' });
    syncChrome();
    renderView();
    toast('Stored API keys cleared; switched to Built-in Sentinel', 'info');
  });

  document.getElementById('btn-settings-report')?.addEventListener('click', exportReport);

  document.getElementById('btn-reset-demo')?.addEventListener('click', () => {
    openModal(
      'Reset Demo Workspace?',
      '<p>This will reset all risks, detection alerts, custom rules, and agent history back to the seeded demo dataset.</p>',
      '<button class="btn btn-outline btn-sm" id="m-cancel">Cancel</button><button class="btn btn-danger btn-sm" id="m-confirm">Confirm Reset</button>',
    );
    document.getElementById('m-cancel').onclick = closeModal;
    document.getElementById('m-confirm').onclick = async () => {
      const res = await api.resetData();
      Object.assign(state, {
        summary: res.summary,
        risks: res.risks,
        alerts: res.alerts,
        rules: res.rules,
        agentLogs: res.agentLogs,
        chatHistory: res.chatHistory,
        lastScan: null,
        telemetry: [],
      });
      closeModal();
      syncChrome();
      renderView();
      toast('Workspace reset to default seed data', 'success');
    };
  });
}

function showRiskDetail(id) {
  const r = state.risks.find((x) => x.id === id);
  if (!r) return;
  const controlsHtml = (r.frameworkControls || []).map((c) => `<span class="control-tag">${esc(c)}</span>`).join('');
  openModal(
    `${r.id} — ${r.title}`,
    `
      <div class="score-hero">
        <div>
          <div class="score-big" style="color:${tierColor(r.residualScore)}">${r.residualScore}<span style="font-size:18px;color:var(--text-dim)">/100</span></div>
          <div class="score-sub">Inherent ${r.inherentScore} (L${r.inherentLikelihood ?? r.likelihood}×I${r.inherentImpact ?? r.impact}) → Residual ${r.residualScore} (L${r.residualLikelihood ?? r.likelihood}×I${r.residualImpact ?? r.impact})</div>
        </div>
        <div style="text-align:right;">
          <span class="badge ${badgeClass(r.riskTier)}">${esc(r.riskTier)}</span>
          <div class="mt-12 flex-row" style="justify-content:flex-end;gap:6px;">
            <span class="badge ${badgeClass(r.status)}">${esc(r.status)}</span>
            ${r.aiGenerated ? '<span class="badge badge-ai">AI Generated</span>' : ''}
          </div>
        </div>
      </div>
      <div class="grid-form mb-12" style="font-size:12.5px;">
        <div><span class="dim">Asset:</span> <strong>${esc(r.asset)}</strong></div>
        <div><span class="dim">Category:</span> <strong>${esc(r.category || r.domain)}</strong></div>
        <div><span class="dim">Framework:</span> <strong>${esc(r.framework || 'Both')}</strong></div>
        <div><span class="dim">Treatment:</span> <strong>${esc(r.treatment || 'Mitigate')}</strong></div>
        <div><span class="dim">Owner:</span> <strong>${esc(r.owner)}</strong></div>
        <div><span class="dim">Due Date:</span> <strong>${esc(r.dueDate || '—')}</strong></div>
        ${r.sourceFindingId ? `<div><span class="dim">Source Finding:</span> <strong class="mono">${esc(r.sourceFindingId)}</strong></div>` : ''}
        <div><span class="dim">Source:</span> <strong>${esc(r.source || 'Assessment Bot')}</strong></div>
      </div>
      ${controlsHtml ? `<div class="mb-12"><span class="dim" style="font-size:11.5px;text-transform:uppercase;font-weight:700;">Mapped Control IDs</span><div class="control-tags">${controlsHtml}</div></div>` : ''}
      <p style="font-size:13px;">${esc(r.description || r.summary)}</p>
      ${r.remediationPlan ? `<div class="finding-card mb-12"><strong style="color:#7dd3fc;">Remediation Plan:</strong><div style="font-size:12.5px;margin-top:4px;">${esc(r.remediationPlan)}</div></div>` : ''}
      ${r.aiRationale ? `<div class="finding-card mb-12"><strong style="color:#ddd6fe;">AI Rationale:</strong><div style="font-size:12.5px;margin-top:4px;">${esc(r.aiRationale)}</div></div>` : ''}
      <h4 style="margin:14px 0 6px;font-size:12px;text-transform:uppercase;color:var(--text-muted);">Key Risk Drivers</h4>
      <ul style="margin:0;padding-left:18px;font-size:12.5px;">${(r.drivers || []).map((d) => `<li>${esc(d)}</li>`).join('')}</ul>
      <h4 style="margin:14px 0 6px;font-size:12px;text-transform:uppercase;color:var(--text-muted);">Compliance Frameworks</h4>
      <div class="chip-row">${(r.compliance || []).map((c) => `<span class="badge badge-info">${esc(c)}</span>`).join('')}</div>
    `,
    `<button class="btn btn-outline btn-sm" id="modal-edit-risk">Edit Risk</button><button class="btn btn-outline btn-sm" id="modal-ask-risk">Ask AI Agent</button><button class="btn btn-primary btn-sm" id="modal-ok">Done</button>`,
    true,
  );
  document.getElementById('modal-edit-risk').onclick = () => openRiskEditor(r);
  document.getElementById('modal-ask-risk').onclick = () => {
    closeModal();
    openDrawer();
    sendAgentMessage(`Provide an action plan to remediate ${r.id} (${r.title}) currently scored ${r.residualScore}/100`);
  };
}

function openRiskEditor(existing) {
  const isNew = !existing;
  const r = existing || {
    title: '',
    description: '',
    category: 'Cybersecurity',
    asset: '',
    framework: state.registerFramework || 'Both',
    frameworkControls: [],
    inherentLikelihood: 4,
    inherentImpact: 4,
    treatment: 'Mitigate',
    remediationPlan: '',
    residualLikelihood: 2,
    residualImpact: 3,
    owner: 'Security Ops',
    dueDate: new Date(Date.now() + 21 * 86400 * 1000).toISOString().slice(0, 10),
    status: 'Open',
  };

  openModal(
    isNew ? 'Create Risk Register Entry' : `Edit ${r.id} — ${r.title}`,
    `
      <form id="risk-edit-form" class="grid-form">
        <div class="span-2">
          <label>Risk Title *</label>
          <input name="title" required value="${esc(r.title)}" placeholder="Concise risk title" />
        </div>
        <div>
          <label>Asset / System</label>
          <input name="asset" value="${esc(r.asset)}" placeholder="e.g., edge-api-prod-01" />
        </div>
        <div>
          <label>Category</label>
          <select name="category">
            ${state.domains.map((d) => `<option ${((r.category || r.domain) === d) ? 'selected' : ''}>${esc(d)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Framework</label>
          <select name="framework">
            ${state.frameworks.map((fw) => `<option ${(r.framework === fw) ? 'selected' : ''}>${esc(fw)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Control IDs (comma-separated)</label>
          <input name="frameworkControls" value="${esc((r.frameworkControls || []).join(', '))}" placeholder="e.g., A.8.24, PR.DS-01" />
        </div>
        <div>
          <label>Inherent Likelihood (1–5)</label>
          <input name="inherentLikelihood" type="number" min="1" max="5" value="${r.inherentLikelihood ?? 3}" />
        </div>
        <div>
          <label>Inherent Impact (1–5)</label>
          <input name="inherentImpact" type="number" min="1" max="5" value="${r.inherentImpact ?? 3}" />
        </div>
        <div>
          <label>Residual Likelihood (1–5)</label>
          <input name="residualLikelihood" type="number" min="1" max="5" value="${r.residualLikelihood ?? 2}" />
        </div>
        <div>
          <label>Residual Impact (1–5)</label>
          <input name="residualImpact" type="number" min="1" max="5" value="${r.residualImpact ?? 3}" />
        </div>
        <div>
          <label>Treatment</label>
          <select name="treatment">
            ${state.treatments.map((t) => `<option ${(r.treatment === t) ? 'selected' : ''}>${esc(t)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Status</label>
          <select name="status">
            ${state.riskStatuses.map((st) => `<option ${(r.status === st) ? 'selected' : ''}>${esc(st)}</option>`).join('')}
          </select>
        </div>
        <div>
          <label>Owner</label>
          <input name="owner" value="${esc(r.owner || 'Security Ops')}" />
        </div>
        <div>
          <label>Due Date</label>
          <input name="dueDate" type="date" value="${esc(r.dueDate || '')}" />
        </div>
        <div class="span-2">
          <label>Description</label>
          <textarea name="description" rows="2">${esc(r.description || '')}</textarea>
        </div>
        <div class="span-2">
          <label>Remediation Plan</label>
          <textarea name="remediationPlan" rows="2">${esc(r.remediationPlan || '')}</textarea>
        </div>
      </form>
    `,
    `<button class="btn btn-outline btn-sm" id="re-cancel">Cancel</button><button class="btn btn-primary btn-sm" id="re-save">${isNew ? 'Create Risk' : 'Save Changes'}</button>`,
    true,
  );

  document.getElementById('re-cancel').onclick = closeModal;
  document.getElementById('re-save').onclick = async () => {
    const form = document.getElementById('risk-edit-form');
    if (!form.reportValidity()) return;
    const fd = new FormData(form);
    const controls = String(fd.get('frameworkControls') || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const payload = {
      title: String(fd.get('title') || '').trim(),
      asset: String(fd.get('asset') || '').trim() || 'Primary Platform',
      category: String(fd.get('category')),
      framework: String(fd.get('framework')),
      frameworkControls: controls,
      inherentLikelihood: Number(fd.get('inherentLikelihood')),
      inherentImpact: Number(fd.get('inherentImpact')),
      residualLikelihood: Number(fd.get('residualLikelihood')),
      residualImpact: Number(fd.get('residualImpact')),
      treatment: String(fd.get('treatment')),
      status: String(fd.get('status')),
      owner: String(fd.get('owner') || 'Security Ops').trim(),
      dueDate: String(fd.get('dueDate') || ''),
      description: String(fd.get('description') || '').trim(),
      remediationPlan: String(fd.get('remediationPlan') || '').trim(),
    };
    try {
      if (isNew) {
        const res = await api.createRisk(payload);
        state.risks.unshift(res.risk);
        state.summary = res.summary;
        pushSysLog('DB', `Created ${res.risk.id} -> ${res.risk.framework} ${(res.risk.frameworkControls || [])[0] || ''}`, 'db');
        toast(`Created ${res.risk.id}`, 'success');
      } else {
        const res = await api.updateRisk(r.id, payload);
        const idx = state.risks.findIndex((x) => x.id === res.risk.id);
        if (idx >= 0) state.risks[idx] = res.risk;
        state.summary = res.summary;
        pushSysLog('DB', `Updated ${res.risk.id} -> ${res.risk.status} (${res.risk.residualScore}/100)`, 'db');
        toast(`Updated ${res.risk.id}`, 'success');
      }
      closeModal();
      syncChrome();
      renderView();
    } catch (err) {
      toast(err.message, 'critical');
    }
  };
}

async function openExecutiveSummaryModal() {
  openModal(
    'Generating Executive Summary…',
    renderDecodeLoader([
      'ANALYZING THREAT VECTOR & OPEN EXPOSURES...',
      'COMPUTING 5×5 RESIDUAL HEATMAP ZONES...',
      'MAPPING ISO 27001 / NIST CSF CONTROL COVERAGE...',
      'COMPILING BOARD-READY EXECUTIVE SUMMARY...',
    ]),
    '<button class="btn btn-outline btn-sm" id="modal-ok">Close</button>',
    true,
  );
  pushSysLog('AI-AGENT', 'Compiling Executive Risk Summary report…', 'agent');
  try {
    const res = await api.executiveSummary();
    pushSysLog('AI-AGENT', `Executive Summary ready (${res.mode})`, 'db');
    const m = res.metrics || {};
    const z = m.heatmapZones || {};
    openModal(
      res.title || 'Executive Risk Summary',
      `
        <div class="exec-report-content">
          <div class="score-hero" style="margin-bottom:14px;">
            <div>
              <div class="dim" style="font-size:11px;text-transform:uppercase;font-weight:700;">Composite Risk Index</div>
              <div class="score-big" style="color:${tierColor(m.riskIndex || 0)}">${m.riskIndex || 0}<span style="font-size:18px;color:var(--text-dim)">/100</span></div>
              <div class="score-sub">Generated ${esc(String(res.generatedAt || '').slice(0, 16).replace('T', ' '))} UTC • Engine: ${esc(res.mode || 'builtin')}</div>
            </div>
            <div class="flex-row" style="gap:8px;justify-content:flex-end;">
              <span class="badge badge-critical">Critical Zone: ${z.criticalZone || 0}</span>
              <span class="badge badge-high">High Zone: ${z.highZone || 0}</span>
              <span class="badge badge-info">Controls: ${m.uniqueControlsCount || 0}</span>
            </div>
          </div>
          ${renderMd(res.markdown || '')}
        </div>
      `,
      `<button class="btn btn-outline btn-sm" id="exec-dl-md">Download .md</button><button class="btn btn-primary btn-sm" id="exec-print">Print / Save as PDF</button><button class="btn btn-outline btn-sm" id="modal-ok">Close</button>`,
      true,
    );
    document.getElementById('exec-dl-md').onclick = () => {
      downloadText(`sentinelai-executive-summary-${new Date().toISOString().slice(0, 10)}.md`, res.markdown || '');
      toast('Executive Summary (.md) downloaded', 'success');
    };
    document.getElementById('exec-print').onclick = () => {
      window.print();
    };
  } catch (err) {
    openModal('Executive Summary Error', `<p style="color:#fca5a5;">${esc(err.message)}</p>`);
  }
}

function renderDrawerMessages() {
  const el = document.getElementById('drawer-messages');
  if (!el) return;
  el.innerHTML = state.chatHistory.slice(-12).map(renderMessageBubble).join('') +
    (state.agentBusy ? `<div class="chat-msg assistant" style="padding:0;border:none;background:none;">${renderDecodeLoader(['EXECUTING AGENT TOOLS...'])}</div>` : '');
  el.scrollTop = el.scrollHeight;
}

function openDrawer() {
  document.getElementById('agent-drawer').classList.add('open');
  renderDrawerMessages();
  document.getElementById('drawer-prompt')?.focus();
}

function closeDrawer() {
  document.getElementById('agent-drawer').classList.remove('open');
}

async function sendAgentMessage(message) {
  if (!message || state.agentBusy) return;
  state.agentBusy = true;
  state.chatHistory.push({ id: 'tmp', role: 'user', content: message, timestamp: new Date().toISOString() });
  renderDrawerMessages();
  if (state.view === 'agent') renderView();

  try {
    const res = await api.agentChat(message);
    state.chatHistory = res.chatHistory;
    state.agentLogs = res.agentLogs;
    state.summary = res.summary;
    state.risks = res.risks;
    state.alerts = res.alerts;
    state.rules = res.rules;
    syncChrome();
  } catch (err) {
    toast(`Agent error: ${err.message}`, 'critical');
  } finally {
    state.agentBusy = false;
    renderDrawerMessages();
    renderView();
  }
}

async function toggleMonitor() {
  try {
    const res = await api.toggleMonitor(!state.monitorRunning);
    state.monitorRunning = res.monitorRunning;
    syncChrome();
    if (state.view === 'dashboard') renderView();
    toast(state.monitorRunning ? 'Live telemetry monitor started' : 'Live telemetry monitor paused', 'info');
  } catch (err) {
    toast(err.message, 'critical');
  }
}

async function exportReport() {
  try {
    const res = await api.report();
    downloadText(`sentinelai-risk-report-${new Date().toISOString().slice(0, 10)}.md`, res.markdown);
    toast('Executive report downloaded', 'success');
  } catch (err) {
    toast(err.message, 'critical');
  }
}

function connectStream() {
  if (state.eventSource) state.eventSource.close();
  const es = new EventSource('/api/stream');
  state.eventSource = es;

  es.addEventListener('telemetry', (e) => {
    try {
      const evt = JSON.parse(e.data);
      state.telemetry.unshift(evt);
      state.telemetry = state.telemetry.slice(0, 30);
      pushSysLog(evt.flagged ? 'ALERT' : 'TELEMETRY', `${evt.source}: ${evt.flagged ? `FLAG ${evt.riskScore}/100 ` : ''}${evt.line}`, evt.flagged ? 'alert' : 'telemetry');
      if (state.view === 'dashboard') {
        const box = document.querySelector('.telemetry-box');
        if (box) {
          box.innerHTML = state.telemetry.slice(0, 8).map((t) =>
            `<div class="tel-row"><span class="tel-time">${t.timestamp.slice(11, 19)}</span><span class="${t.flagged ? 'tel-flagged' : 'tel-ok'}">${t.flagged ? `[FLAG ${t.riskScore}]` : '[OK]'}</span><span>${esc(t.source)}: ${esc(t.line)}</span></div>`
          ).join('');
        }
      }
    } catch { /* ignore */ }
  });

  es.addEventListener('alert', (e) => {
    try {
      const { alert, summary } = JSON.parse(e.data);
      if (alert) {
        state.alerts.unshift(alert);
        toast(`Live Alert ${alert.id}: ${alert.title} (${alert.riskScore}/100)`, alert.severity === 'Critical' ? 'critical' : 'info');
      }
      if (summary) state.summary = summary;
      syncChrome();
      if (state.view === 'dashboard' || (state.view === 'detect' && state.detectTab === 'alerts')) renderView();
    } catch { /* ignore */ }
  });

  es.addEventListener('state_update', (e) => {
    try {
      const { summary } = JSON.parse(e.data);
      if (summary) { state.summary = summary; syncChrome(); }
    } catch { /* ignore */ }
  });

  es.addEventListener('monitor', (e) => {
    try {
      const { running } = JSON.parse(e.data);
      state.monitorRunning = Boolean(running);
      syncChrome();
    } catch { /* ignore */ }
  });
}

async function init() {
  // Bind static shell events
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => setView(btn.dataset.view));
  });
  document.getElementById('btn-menu').addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));
  document.getElementById('btn-open-drawer').addEventListener('click', openDrawer);
  document.getElementById('btn-close-drawer').addEventListener('click', closeDrawer);
  document.getElementById('btn-expand-agent').addEventListener('click', () => { closeDrawer(); setView('agent'); });
  document.getElementById('btn-toggle-monitor').addEventListener('click', toggleMonitor);
  document.getElementById('btn-export-report').addEventListener('click', exportReport);
  document.getElementById('modal-close').addEventListener('click', closeModal);
  document.getElementById('modal-backdrop').addEventListener('click', (e) => { if (e.target.id === 'modal-backdrop') closeModal(); });
  document.getElementById('drawer-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const input = document.getElementById('drawer-prompt');
    const msg = input.value.trim();
    if (!msg) return;
    input.value = '';
    sendAgentMessage(msg);
  });

  // Bind collapsible System Log / Live Feed terminal ticker
  const tickerEl = document.getElementById('sys-ticker');
  const tickerToggle = document.getElementById('sys-ticker-toggle');
  const tickerChevron = document.getElementById('sys-ticker-chevron');
  const flipTicker = () => {
    state.tickerOpen = !state.tickerOpen;
    tickerEl?.classList.toggle('collapsed', !state.tickerOpen);
    tickerToggle?.setAttribute('aria-expanded', String(state.tickerOpen));
    if (tickerChevron) tickerChevron.textContent = state.tickerOpen ? '▼ COLLAPSE' : '▲ EXPAND';
  };
  tickerToggle?.addEventListener('click', flipTicker);
  tickerToggle?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); flipTicker(); }
  });

  try {
    const data = await api.bootstrap();
    Object.assign(state, data);
    // Seed live terminal ticker from recent SQLite state & agent logs
    const seedLogs = (state.agentLogs || []).slice(0, 6).reverse();
    for (const l of seedLogs) {
      pushSysLog('AI-AGENT', `${l.tool} -> ${l.summary}`, 'agent');
    }
    pushSysLog('DB', `SQLite sync OK (${state.risks.length} risks, ${state.alerts.length} alerts loaded)`, 'db');
    syncChrome();
    renderView();
    connectStream();
  } catch (err) {
    document.getElementById('view-container').innerHTML = `<div class="card"><h3 style="color:#fca5a5;">Failed to connect to SentinelAI server</h3><p class="muted">${esc(err.message)}</p></div>`;
  }
}

init();
