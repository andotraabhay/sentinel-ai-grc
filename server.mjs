// SentinelAI Risk Assessment & Detection System Server (Zero-Dependency Node.js)
import './server/env.mjs';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { store } from './server/store.mjs';
import { DOMAINS, ASSESSMENT_TEMPLATES, FRAMEWORKS, TREATMENTS, RISK_STATUSES, computeRiskAssessment } from './server/scorer.mjs';
import { SAMPLE_PAYLOADS, scanContent, generateSyntheticTelemetryEvent } from './server/detector.mjs';
import { runAgentTurn, buildExecutiveReport, executeTool, generateRisksFromFindings, generateExecutiveSummary } from './server/agent.mjs';

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const PUBLIC_DIR = path.resolve(process.cwd(), 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

// Server-Sent Events clients for real-time risk stream
const sseClients = new Set();

function broadcast(event, payload) {
  const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(frame);
    } catch {
      sseClients.delete(res);
    }
  }
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 1_500_000) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request payload too large.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON body.'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(reqPath, res) {
  const cleanPath = reqPath === '/' ? '/index.html' : reqPath.split('?')[0];
  const resolved = path.resolve(PUBLIC_DIR, '.' + cleanPath);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== path.join(PUBLIC_DIR, 'index.html')) {
    sendJson(res, 403, { error: 'Forbidden' });
    return;
  }
  const target = fs.existsSync(resolved) && fs.statSync(resolved).isFile()
    ? resolved
    : path.join(PUBLIC_DIR, 'index.html');
  const ext = path.extname(target).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
  });
  fs.createReadStream(target).pipe(res);
}

function toCsv(rows) {
  const headers = [
    'ID', 'Title', 'Description', 'Category', 'Asset', 'SourceFindingId',
    'Framework', 'FrameworkControls',
    'InherentLikelihood', 'InherentImpact', 'InherentScore',
    'Treatment', 'RemediationPlan',
    'ResidualLikelihood', 'ResidualImpact', 'ResidualScore', 'RiskTier',
    'Owner', 'DueDate', 'Status', 'AIGenerated', 'AIRationale', 'CreatedAt', 'UpdatedAt',
  ];
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [headers.join(',')];
  for (const r of rows) {
    lines.push([
      r.id, r.title, r.description, r.category || r.domain, r.asset, r.sourceFindingId || '',
      r.framework || 'Both', Array.isArray(r.frameworkControls) ? r.frameworkControls.join('; ') : '',
      r.inherentLikelihood ?? r.likelihood, r.inherentImpact ?? r.impact, r.inherentScore,
      r.treatment || 'Mitigate', r.remediationPlan || '',
      r.residualLikelihood ?? r.likelihood, r.residualImpact ?? r.impact, r.residualScore, r.riskTier,
      r.owner, r.dueDate || '', r.status, r.aiGenerated ? 'true' : 'false', r.aiRationale || '', r.createdAt, r.updatedAt,
    ].map(esc).join(','));
  }
  return lines.join('\n');
}

// Optional live telemetry monitor timer
let monitorTimer = null;
let monitorRunning = false;

function startMonitor() {
  if (monitorRunning) return;
  monitorRunning = true;
  broadcast('monitor', { running: true });
  monitorTimer = setInterval(() => {
    const evt = generateSyntheticTelemetryEvent();
    const scan = scanContent(evt.content, {
      source: evt.source,
      rules: store.state.rules,
      sensitivity: store.state.settings.sensitivity || 1.0,
    });
    let alert = null;
    if (scan.riskScore >= 35 && scan.findings.length > 0) {
      alert = store.addAlertFromScan(scan);
      if (scan.riskScore >= (store.state.settings.autoEscalateThreshold || 88)) {
        const risk = store.addRisk({
          title: `[Auto] ${alert.title}`,
          asset: alert.source,
          domain: alert.category,
          likelihood: 4,
          impact: 5,
          exposure: 'external',
          controlLevel: 'basic',
          description: alert.summary,
          controls: 'Auto-detected and escalated by SentinelAI live stream.',
        }, 'Live Auto-Escalation');
        alert.status = 'Escalated';
        alert.escalatedRiskId = risk.id;
        store.save();
        store.logAgentAction('auto_escalate', `High-score alert ${alert.id} (${scan.riskScore}) escalated → ${risk.id}.`);
      }
      broadcast('alert', { alert, summary: store.getSummary() });
    }
    broadcast('telemetry', {
      timestamp: scan.timestamp,
      source: evt.source,
      line: evt.content.slice(0, 140),
      riskScore: scan.riskScore,
      riskTier: scan.riskTier,
      flagged: Boolean(alert),
      alertId: alert?.id || null,
    });
  }, 4500);
}

function stopMonitor() {
  if (monitorTimer) {
    clearInterval(monitorTimer);
    monitorTimer = null;
  }
  monitorRunning = false;
  broadcast('monitor', { running: false });
}

async function handleApi(req, res, url) {
  const method = req.method || 'GET';
  const pathname = url.pathname;

  // SSE stream
  if (method === 'GET' && pathname === '/api/stream') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ monitorRunning, timestamp: new Date().toISOString() })}\n\n`);
    sseClients.add(res);
    req.on('close', () => sseClients.delete(res));
    return;
  }

  // Health & bootstrap
  if (method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true, service: 'SentinelAI', monitorRunning, timestamp: new Date().toISOString() });
  }

  if (method === 'GET' && pathname === '/api/bootstrap') {
    return sendJson(res, 200, {
      summary: store.getSummary(),
      risks: store.state.risks,
      alerts: store.state.alerts,
      rules: store.state.rules,
      scans: store.state.scans.slice(0, 15),
      agentLogs: store.state.agentLogs.slice(0, 20),
      chatHistory: store.state.chatHistory,
      settings: store.getSafeSettings(),
      domains: DOMAINS,
      frameworks: FRAMEWORKS,
      treatments: TREATMENTS,
      riskStatuses: RISK_STATUSES,
      templates: ASSESSMENT_TEMPLATES,
      samples: SAMPLE_PAYLOADS,
      monitorRunning,
    });
  }

  if (method === 'GET' && pathname === '/api/summary') {
    return sendJson(res, 200, store.getSummary());
  }

  // Risks CRUD & AI Risk Register
  if (method === 'GET' && pathname === '/api/risks') {
    let list = [...store.state.risks];
    const qStatus = url.searchParams.get('status');
    const qFramework = url.searchParams.get('framework');
    const qSeverity = url.searchParams.get('severity') || url.searchParams.get('tier');
    const qSearch = url.searchParams.get('search');
    if (qStatus) list = list.filter((r) => r.status.toLowerCase() === qStatus.toLowerCase());
    if (qFramework) list = list.filter((r) => r.framework.toLowerCase() === qFramework.toLowerCase());
    if (qSeverity) list = list.filter((r) => r.riskTier.toLowerCase() === qSeverity.toLowerCase());
    if (qSearch) {
      const q = qSearch.toLowerCase();
      list = list.filter((r) => `${r.id} ${r.title} ${r.asset} ${r.category} ${r.owner} ${(r.frameworkControls || []).join(' ')}`.toLowerCase().includes(q));
    }
    return sendJson(res, 200, { risks: list, summary: store.getSummary() });
  }

  if (method === 'GET' && pathname === '/api/risks/export/csv') {
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="sentinelai-risk-register.csv"',
    });
    return res.end(toCsv(store.state.risks));
  }

  if (method === 'POST' && pathname === '/api/risks/generate') {
    const body = await readJsonBody(req);
    const result = await generateRisksFromFindings({
      findingId: body.findingId || null,
      framework: body.framework || 'Both',
      maxDrafts: body.maxDrafts || 5,
    });
    if (!result.ok) return sendJson(res, 404, result);
    broadcast('state_update', { summary: store.getSummary() });
    return sendJson(res, 200, {
      ...result,
      risks: store.state.risks,
      alerts: store.state.alerts,
      summary: store.getSummary(),
    });
  }

  if (method === 'POST' && pathname === '/api/risks/executive-summary') {
    const summaryReport = await generateExecutiveSummary();
    broadcast('state_update', { summary: store.getSummary() });
    return sendJson(res, 200, summaryReport);
  }

  if (method === 'POST' && pathname === '/api/risks/preview') {
    const body = await readJsonBody(req);
    return sendJson(res, 200, computeRiskAssessment(body));
  }

  if (method === 'POST' && pathname === '/api/risks') {
    const body = await readJsonBody(req);
    if (!String(body.title || '').trim()) {
      return sendJson(res, 400, { error: 'Risk title is required.' });
    }
    const risk = store.addRisk(body, body.source || 'Assessment Bot');
    store.logAgentAction('create_risk_assessment', `Assessed ${risk.id}: ${risk.title} (${risk.residualScore}/100 ${risk.riskTier}).`);
    broadcast('state_update', { summary: store.getSummary() });
    return sendJson(res, 201, { risk, summary: store.getSummary() });
  }

  const riskMatch = pathname.match(/^\/api\/risks\/(RSK-\d+)$/i);
  if (riskMatch) {
    const id = riskMatch[1].toUpperCase();
    const existing = store.getRisk(id);
    if (!existing) return sendJson(res, 404, { error: `Risk ${id} not found.` });

    if (method === 'GET') {
      return sendJson(res, 200, { risk: existing });
    }

    if (method === 'PATCH') {
      const body = await readJsonBody(req);
      const risk = store.updateRisk(id, body);
      store.logAgentAction('update_risk', `Updated ${risk.id} (${risk.status}, ${risk.residualScore}/100 ${risk.riskTier}).`);
      broadcast('state_update', { summary: store.getSummary() });
      return sendJson(res, 200, { risk, summary: store.getSummary() });
    }

    if (method === 'DELETE') {
      const removed = store.deleteRisk(id);
      store.logAgentAction('delete_risk', `Removed risk ${removed.id}.`);
      broadcast('state_update', { summary: store.getSummary() });
      return sendJson(res, 200, { deleted: removed.id, summary: store.getSummary() });
    }
  }

  // Risk Detection Scanner
  if (method === 'POST' && pathname === '/api/scan') {
    const body = await readJsonBody(req);
    const content = String(body.content || '');
    if (!content.trim()) return sendJson(res, 400, { error: 'Please provide text, logs, or JSON to scan.' });

    const scan = scanContent(content, {
      source: String(body.source || 'manual-scan').slice(0, 80),
      rules: store.state.rules,
      sensitivity: store.state.settings.sensitivity || 1.0,
    });
    store.state.scans.unshift(scan);
    store.state.scans = store.state.scans.slice(0, 50);

    let alert = null;
    if (body.createAlert !== false && scan.riskScore >= 35 && scan.findings.length > 0) {
      alert = store.addAlertFromScan(scan);
    } else {
      store.save();
    }
    store.logAgentAction('scan_content', `Scanned ${scan.source}: ${scan.riskScore}/100 (${scan.riskTier}), ${scan.findingCount} finding(s).`);
    broadcast('state_update', { summary: store.getSummary(), alert });
    return sendJson(res, 200, { scan, alert, summary: store.getSummary() });
  }

  // Ask Gemini whether scanned text is Safe or Scam
  if (method === 'POST' && pathname === '/api/scan/gemini') {
    const body = await readJsonBody(req);
    const content = String(body.content || '').trim();
    if (!content) return sendJson(res, 400, { error: 'Please paste some text to check first.' });

    const apiKey = store.runtimeKeys.geminiApiKey;
    if (!apiKey) {
      return sendJson(res, 400, { error: 'Gemini API key is not configured. Add it in Settings & API or your .env file.' });
    }

    const model = store.state.settings.geminiModel || 'gemini-3.5-flash-lite';
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;

    const prompt = [
      'Decide if the text below is Safe or Scam.',
      'Respond ONLY with a JSON object in this exact shape:',
      '{"verdict":"Safe","reason":"One short, simple sentence explaining why."}',
      'Use only "Safe" or "Scam" for verdict.',
      '',
      'Text to check:',
      content.slice(0, 20000),
    ].join('\n');

    try {
      const apiRes = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ role: 'user', parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.1 },
        }),
      });

      if (!apiRes.ok) {
        const errText = await apiRes.text();
        return sendJson(res, 502, { error: `Gemini API HTTP ${apiRes.status}: ${errText.slice(0, 220)}` });
      }

      const data = await apiRes.json();
      const raw = (data.candidates?.[0]?.content?.parts || [])
        .map((p) => p.text || '')
        .join('')
        .trim();

      if (!raw) {
        return sendJson(res, 502, { error: 'Gemini returned an empty response.' });
      }

      let verdict = null;
      let reason = '';
      const cleaned = raw.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '').trim();
      try {
        const parsed = JSON.parse(cleaned);
        if (/scam/i.test(String(parsed.verdict || ''))) verdict = 'Scam';
        else if (/safe/i.test(String(parsed.verdict || ''))) verdict = 'Safe';
        reason = String(parsed.reason || '').trim();
      } catch {
        const m = cleaned.match(/\b(scam|safe)\b[\s:–—-]*(.*)/is);
        if (m) {
          verdict = /^scam$/i.test(m[1]) ? 'Scam' : 'Safe';
          reason = m[2].trim();
        }
      }

      if (!verdict) {
        verdict = /\bscam\b/i.test(cleaned) ? 'Scam' : 'Safe';
        reason = cleaned;
      }
      if (!reason) {
        reason = verdict === 'Scam'
          ? 'The text shows signs of a scam or suspicious request.'
          : 'No clear scam signs were found in this text.';
      }

      return sendJson(res, 200, { verdict, reason, model });
    } catch (err) {
      return sendJson(res, 502, { error: `Could not reach Gemini: ${err.message}` });
    }
  }

  // Alerts
  if (method === 'GET' && pathname === '/api/alerts') {
    return sendJson(res, 200, { alerts: store.state.alerts });
  }

  const alertActionMatch = pathname.match(/^\/api\/alerts\/(ALT-\d+)\/(acknowledge|resolve|escalate)$/i);
  if (method === 'POST' && alertActionMatch) {
    const alertId = alertActionMatch[1].toUpperCase();
    const action = alertActionMatch[2].toLowerCase();
    const result = executeTool('triage_alert', { alertId, action });
    if (!result.ok) return sendJson(res, 404, result);
    broadcast('state_update', { summary: store.getSummary() });
    return sendJson(res, 200, { result, alerts: store.state.alerts, risks: store.state.risks, summary: store.getSummary() });
  }

  // Detection Rules
  if (method === 'GET' && pathname === '/api/rules') {
    return sendJson(res, 200, { rules: store.state.rules });
  }

  if (method === 'POST' && pathname === '/api/rules') {
    const body = await readJsonBody(req);
    const result = executeTool('add_detection_rule', body);
    if (!result.ok) return sendJson(res, 400, result);
    return sendJson(res, 201, { rule: result.rule, rules: store.state.rules });
  }

  const ruleMatch = pathname.match(/^\/api\/rules\/([A-Z0-9-]+)$/i);
  if (ruleMatch) {
    const id = ruleMatch[1].toUpperCase();
    const idx = store.state.rules.findIndex((r) => r.id.toUpperCase() === id);
    if (idx === -1) return sendJson(res, 404, { error: `Rule ${id} not found.` });

    if (method === 'PATCH') {
      const body = await readJsonBody(req);
      if (typeof body.enabled === 'boolean') store.state.rules[idx].enabled = body.enabled;
      if (body.severity) store.state.rules[idx].severity = body.severity;
      store.save();
      return sendJson(res, 200, { rule: store.state.rules[idx] });
    }
    if (method === 'DELETE') {
      if (store.state.rules[idx].builtin) {
        return sendJson(res, 400, { error: 'Built-in rules cannot be deleted; disable them instead.' });
      }
      store.state.rules.splice(idx, 1);
      store.save();
      return sendJson(res, 200, { deleted: id });
    }
  }

  // Live Monitor Control
  if (method === 'POST' && pathname === '/api/monitor/toggle') {
    const body = await readJsonBody(req);
    const want = typeof body.running === 'boolean' ? body.running : !monitorRunning;
    if (want) startMonitor();
    else stopMonitor();
    return sendJson(res, 200, { monitorRunning });
  }

  // AI Agent Chat
  if (method === 'POST' && pathname === '/api/agent/chat') {
    const body = await readJsonBody(req);
    const message = String(body.message || '').trim();
    if (!message) return sendJson(res, 400, { error: 'Message cannot be empty.' });
    const reply = await runAgentTurn(message);
    broadcast('state_update', { summary: store.getSummary() });
    return sendJson(res, 200, {
      reply,
      chatHistory: store.state.chatHistory,
      agentLogs: store.state.agentLogs.slice(0, 20),
      summary: store.getSummary(),
      risks: store.state.risks,
      alerts: store.state.alerts,
      rules: store.state.rules,
    });
  }

  if (method === 'DELETE' && pathname === '/api/agent/chat') {
    store.state.chatHistory = store.state.chatHistory.slice(0, 1);
    store.save();
    return sendJson(res, 200, { chatHistory: store.state.chatHistory });
  }

  // Reports & Exports
  if (method === 'GET' && pathname === '/api/report') {
    const markdown = buildExecutiveReport();
    return sendJson(res, 200, { markdown });
  }

  if (method === 'GET' && pathname === '/api/export/risks.csv') {
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="sentinelai-risk-register.csv"',
    });
    return res.end(toCsv(store.state.risks));
  }

  if (method === 'GET' && pathname === '/api/export/risks.json') {
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="sentinelai-risk-register.json"',
    });
    return res.end(JSON.stringify(store.state.risks, null, 2));
  }

  // Settings
  if (method === 'GET' && pathname === '/api/settings') {
    return sendJson(res, 200, store.getSafeSettings());
  }

  if (method === 'PATCH' && pathname === '/api/settings') {
    const body = await readJsonBody(req);
    const s = store.state.settings;
    if (['builtin', 'gemini', 'openai'].includes(body.aiProvider)) s.aiProvider = body.aiProvider;
    if (body.geminiModel) s.geminiModel = String(body.geminiModel).trim().slice(0, 80);
    if (body.openaiBaseUrl) s.openaiBaseUrl = String(body.openaiBaseUrl).trim().slice(0, 160);
    if (body.openaiModel) s.openaiModel = String(body.openaiModel).trim().slice(0, 80);
    if (body.sensitivity !== undefined) s.sensitivity = Math.max(0.5, Math.min(2.0, Number(body.sensitivity) || 1.0));
    if (body.autoEscalateThreshold !== undefined) s.autoEscalateThreshold = Math.max(50, Math.min(99, Number(body.autoEscalateThreshold) || 88));
    if (typeof body.geminiApiKey === 'string' && body.geminiApiKey.trim()) {
      store.runtimeKeys.geminiApiKey = body.geminiApiKey.trim();
    }
    if (typeof body.openaiApiKey === 'string' && body.openaiApiKey.trim()) {
      store.runtimeKeys.openaiApiKey = body.openaiApiKey.trim();
    }
    if (body.clearKeys === true) {
      store.runtimeKeys.geminiApiKey = '';
      store.runtimeKeys.openaiApiKey = '';
    }
    store.save();
    return sendJson(res, 200, store.getSafeSettings());
  }

  // Reset demo data
  if (method === 'POST' && pathname === '/api/reset') {
    stopMonitor();
    store.reset();
    return sendJson(res, 200, {
      ok: true,
      summary: store.getSummary(),
      risks: store.state.risks,
      alerts: store.state.alerts,
      rules: store.state.rules,
      agentLogs: store.state.agentLogs,
      chatHistory: store.state.chatHistory,
    });
  }

  return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
    } else {
      serveStatic(url.pathname, res);
    }
  } catch (err) {
    console.error('[server] Request error:', err);
    if (!res.headersSent) {
      sendJson(res, 500, { error: err.message || 'Internal server error' });
    }
  }
});

server.listen(PORT, HOST, () => {
  console.log(`\n  🛡️  SentinelAI Risk Assessment & Detection Agent`);
  console.log(`  ➜  Local URL:  http://${HOST}:${PORT}`);
  console.log(`  ➜  Storage:    SQLite (${path.basename(store.dbPath)})${store.migratedFromJson ? ' [migrated from state.json]' : store.seededFresh ? ' [seeded]' : ''}`);
  console.log(`  ➜  AI Engine:  ${store.state.settings.aiProvider} (zero-setup built-in agent ready)`);
  console.log(`  ➜  API Health: http://${HOST}:${PORT}/api/health\n`);
});

const shutdown = () => {
  stopMonitor();
  store.close();
  server.close(() => process.exit(0));
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
