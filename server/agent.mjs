// Autonomous Tool-Calling AI Risk Agent
// Supports: Built-in Sentinel Engine (offline), Google Gemini API, and OpenAI-compatible API
import crypto from 'node:crypto';
import { store } from './store.mjs';
import { scanContent } from './detector.mjs';
import {
  DOMAINS,
  clamp,
  defaultDueDate,
  mapFrameworkControls,
  normalizeFramework,
  normalizeStatus,
  normalizeTreatment,
  scoreToTier,
} from './scorer.mjs';

export const TOOL_DEFS = [
  {
    name: 'get_risk_summary',
    description: 'Compute live enterprise risk posture summary including overall risk index, critical counts, domain breakdown, top risks, and active alerts.',
    parameters: {
      type: 'object',
      properties: {},
    },
  },
  {
    name: 'list_risks',
    description: 'Query the Risk Register with optional domain, tier, or status filters.',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Optional risk domain filter.' },
        tier: { type: 'string', description: 'Optional tier filter: Critical, High, Medium, or Low.' },
        status: { type: 'string', description: 'Optional status filter: Open, Mitigating, Accepted, or Resolved.' },
      },
    },
  },
  {
    name: 'create_risk_assessment',
    description: 'Run the structured Risk Assessment Bot and save a new scored risk into the Risk Register.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string', description: 'Concise title of the risk.' },
        asset: { type: 'string', description: 'Affected system, bucket, API, or business process.' },
        domain: { type: 'string', description: 'One of: Cybersecurity, Financial / Fraud, Data Privacy / PII, Compliance / Legal, Operational / Supply Chain.' },
        likelihood: { type: 'number', description: '1 to 5 likelihood rating.' },
        impact: { type: 'number', description: '1 to 5 impact rating.' },
        exposure: { type: 'string', description: 'internal, partner, external, or public.' },
        controlLevel: { type: 'string', description: 'none, basic, managed, strong, or optimized.' },
        description: { type: 'string', description: 'Context, evidence, or threat details.' },
        controls: { type: 'string', description: 'Existing safeguards currently in place.' },
      },
      required: ['title'],
    },
  },
  {
    name: 'update_risk_status',
    description: 'Update the remediation status of an existing risk by ID (e.g., RSK-101).',
    parameters: {
      type: 'object',
      properties: {
        riskId: { type: 'string', description: 'Risk ID like RSK-101.' },
        status: { type: 'string', description: 'New status: Open, Mitigating, Accepted, or Resolved.' },
      },
      required: ['riskId', 'status'],
    },
  },
  {
    name: 'scan_content',
    description: 'Run the real-time Risk Detection Engine on logs, code, JSON transactions, emails, or IAM policies to detect exploits, leaks, PII, phishing, fraud, or misconfigurations.',
    parameters: {
      type: 'object',
      properties: {
        content: { type: 'string', description: 'Raw text, log, JSON, or snippet to scan.' },
        source: { type: 'string', description: 'Source label such as agent-chat or api-log.' },
        createAlert: { type: 'boolean', description: 'Whether to create an alert if risk score >= 35.' },
      },
      required: ['content'],
    },
  },
  {
    name: 'list_alerts',
    description: 'List detection system alerts with optional severity or status filter.',
    parameters: {
      type: 'object',
      properties: {
        severity: { type: 'string', description: 'Critical, High, Medium, or Low.' },
        status: { type: 'string', description: 'Active, Acknowledged, Escalated, or Resolved.' },
      },
    },
  },
  {
    name: 'triage_alert',
    description: 'Acknowledge, resolve, or escalate an alert into the Risk Register by alert ID (e.g., ALT-2001).',
    parameters: {
      type: 'object',
      properties: {
        alertId: { type: 'string', description: 'Alert ID such as ALT-2001.' },
        action: { type: 'string', description: 'acknowledge, resolve, or escalate.' },
      },
      required: ['alertId', 'action'],
    },
  },
  {
    name: 'add_detection_rule',
    description: 'Add a new custom regex/keyword rule to the live Risk Detection System.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Short descriptive rule name.' },
        pattern: { type: 'string', description: 'Regex pattern or keyword to match.' },
        severity: { type: 'string', description: 'Critical, High, Medium, or Low.' },
        category: { type: 'string', description: 'Risk domain category.' },
      },
      required: ['name', 'pattern'],
    },
  },
  {
    name: 'generate_report',
    description: 'Compile a comprehensive executive risk posture report in Markdown format.',
    parameters: {
      type: 'object',
      properties: {},
    },
  },
];

export function buildExecutiveReport() {
  const summary = store.getSummary();
  const risks = store.state.risks;
  const activeAlerts = store.state.alerts.filter((a) => a.status === 'Active');
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');

  const domainLines = Object.entries(summary.byDomain)
    .map(([d, c]) => `| ${d} | ${c} |`)
    .join('\n') || '| None | 0 |';

  const statusLines = Object.entries(summary.byStatus || {})
    .map(([st, c]) => `| ${st} | ${c} |`)
    .join('\n') || '| None | 0 |';

  const topRiskLines = summary.topRisks
    .map((r) => `| ${r.id} | ${r.title} | ${r.framework || 'Both'} | ${r.inherentScore} → ${r.residualScore}/100 (${r.riskTier}) | ${r.status} |`)
    .join('\n') || '| - | No open risks | - | - | - |';

  const alertLines = activeAlerts
    .slice(0, 8)
    .map((a) => `- **${a.id} [${a.severity} • ${a.riskScore}/100]** ${a.title} — _${a.source}_ (${a.recommendation})`)
    .join('\n') || '- No active unacknowledged alerts.';

  return `# SentinelAI Executive Risk Report
**Generated:** ${now} UTC  
**Overall Risk Index:** **${summary.riskIndex}/100**  
**Open Risks:** ${summary.openRisks} (${summary.criticalRisks} Critical, ${summary.pendingReviewRisks || 0} Pending Review) | **Active Alerts:** ${summary.activeAlerts} (${summary.criticalAlerts} Critical) | **Total Assessments:** ${risks.length}

## 1. Domain & Status Breakdown
| Domain | Open Risks |
| --- | ---: |
${domainLines}

| Status | Count |
| --- | ---: |
${statusLines}

## 2. Top Priority Exposures
| ID | Title | Framework | Inherent → Residual | Status |
| --- | --- | --- | --- | --- |
${topRiskLines}

## 3. Active Detection Alerts
${alertLines}

## 4. Recommended 30-Day Remediation Priorities
1. Review and approve/dismiss all **Pending Review (${summary.pendingReviewRisks || 0})** AI-drafted risk register entries.
2. Remediate **Critical (80+)** residual exposures immediately with P0 least-privilege, WAF, and credential rotation controls.
3. Place anomalous financial/wire transfers under dual-approval hold and tighten velocity limits.
4. Track residual risk trend weekly and escalate any detection alert scoring ≥ ${store.state.settings.autoEscalateThreshold}/100.
`;
}

export function executeTool(name, args = {}) {
  switch (name) {
    case 'get_risk_summary': {
      const s = store.getSummary();
      store.logAgentAction('get_risk_summary', `Risk index ${s.riskIndex}/100 (${s.criticalRisks} critical risks, ${s.activeAlerts} active alerts).`);
      return s;
    }
    case 'list_risks': {
      let list = [...store.state.risks];
      if (args.domain) list = list.filter((r) => r.domain.toLowerCase().includes(String(args.domain).toLowerCase()));
      if (args.tier) list = list.filter((r) => r.riskTier.toLowerCase() === String(args.tier).toLowerCase());
      if (args.status) list = list.filter((r) => r.status.toLowerCase() === String(args.status).toLowerCase());
      store.logAgentAction('list_risks', `Returned ${list.length} risk record(s).`);
      return {
        count: list.length,
        risks: list.slice(0, 12).map((r) => ({
          id: r.id,
          title: r.title,
          asset: r.asset,
          domain: r.domain,
          residualScore: r.residualScore,
          riskTier: r.riskTier,
          status: r.status,
          owner: r.owner,
        })),
      };
    }
    case 'create_risk_assessment': {
      const created = store.addRisk(args, 'AI Agent');
      store.logAgentAction('create_risk_assessment', `Created ${created.id}: ${created.title} (${created.residualScore}/100 ${created.riskTier}).`);
      return {
        created: true,
        risk: {
          id: created.id,
          title: created.title,
          domain: created.domain,
          asset: created.asset,
          inherentScore: created.inherentScore,
          residualScore: created.residualScore,
          riskTier: created.riskTier,
          mitigations: created.mitigations.slice(0, 3),
          compliance: created.compliance,
          summary: created.summary,
        },
      };
    }
    case 'update_risk_status': {
      const targetStatus = normalizeStatus(args.status);
      const risk = store.updateRisk(args.riskId, { status: targetStatus });
      if (!risk) return { ok: false, error: `Risk ${args.riskId} not found.` };
      store.logAgentAction('update_risk_status', `Updated ${risk.id} status to ${risk.status}.`);
      return { ok: true, id: risk.id, title: risk.title, status: risk.status };
    }
    case 'scan_content': {
      const scan = scanContent(args.content || '', {
        source: args.source || 'ai-agent-scan',
        rules: store.state.rules,
        sensitivity: store.state.settings.sensitivity || 1.0,
      });
      store.state.scans.unshift(scan);
      store.state.scans = store.state.scans.slice(0, 50);
      let createdAlert = null;
      if ((args.createAlert !== false) && scan.riskScore >= 35 && scan.findings.length > 0) {
        createdAlert = store.addAlertFromScan(scan);
      } else {
        store.save();
      }
      store.logAgentAction('scan_content', `Scanned ${scan.source}: score ${scan.riskScore}/100 (${scan.riskTier}), ${scan.findingCount} finding(s).`);
      return {
        scanId: scan.id,
        source: scan.source,
        riskScore: scan.riskScore,
        riskTier: scan.riskTier,
        summary: scan.summary,
        findingCount: scan.findingCount,
        findings: scan.findings.slice(0, 6),
        alertCreated: createdAlert ? createdAlert.id : null,
      };
    }
    case 'list_alerts': {
      let list = [...store.state.alerts];
      if (args.severity) list = list.filter((a) => a.severity.toLowerCase() === String(args.severity).toLowerCase());
      if (args.status) list = list.filter((a) => a.status.toLowerCase() === String(args.status).toLowerCase());
      store.logAgentAction('list_alerts', `Listed ${list.length} detection alert(s).`);
      return {
        count: list.length,
        alerts: list.slice(0, 10).map((a) => ({
          id: a.id,
          title: a.title,
          severity: a.severity,
          riskScore: a.riskScore,
          status: a.status,
          source: a.source,
          recommendation: a.recommendation,
        })),
      };
    }
    case 'triage_alert': {
      const alert = store.state.alerts.find((a) => a.id.toUpperCase() === String(args.alertId || '').toUpperCase());
      if (!alert) return { ok: false, error: `Alert ${args.alertId} not found.` };
      const act = String(args.action || 'acknowledge').toLowerCase();
      if (act === 'escalate') {
        alert.status = 'Escalated';
        const inhL = alert.riskScore >= 80 ? 5 : alert.riskScore >= 60 ? 4 : 3;
        const inhI = alert.severity === 'Critical' ? 5 : alert.severity === 'High' ? 4 : 3;
        const created = store.addRisk({
          title: alert.title,
          asset: alert.source,
          category: alert.category,
          sourceFindingId: alert.id,
          framework: 'Both',
          frameworkControls: mapFrameworkControls(alert.category, 'Both', `${alert.title} ${alert.tag} ${alert.summary}`),
          inherentLikelihood: inhL,
          inherentImpact: inhI,
          residualLikelihood: clamp(inhL - 1, 1, 5),
          residualImpact: inhI,
          exposure: 'external',
          controlLevel: 'basic',
          treatment: 'Mitigate',
          remediationPlan: alert.recommendation,
          description: `${alert.summary}\n\nRecommended action: ${alert.recommendation}`,
          controls: 'Detected by SentinelAI monitoring rule.',
          status: 'Open',
        }, 'Alert Escalation');
        alert.escalatedRiskId = created.id;
        store.save();
        store.logAgentAction('triage_alert', `Escalated ${alert.id} → ${created.id} (${created.residualScore}/100 ${created.riskTier}).`);
        return { ok: true, alertId: alert.id, status: 'Escalated', escalatedRiskId: created.id };
      }
      alert.status = act === 'resolve' ? 'Resolved' : 'Acknowledged';
      store.save();
      store.logAgentAction('triage_alert', `Set ${alert.id} status to ${alert.status}.`);
      return { ok: true, alertId: alert.id, status: alert.status };
    }
    case 'add_detection_rule': {
      const name = String(args.name || 'Custom Rule').trim().slice(0, 80);
      const pattern = String(args.pattern || '').trim().slice(0, 200);
      if (!pattern) return { ok: false, error: 'Regex pattern cannot be empty.' };
      try {
        new RegExp(pattern, 'gi');
      } catch (err) {
        return { ok: false, error: `Invalid regex pattern: ${err.message}` };
      }
      const rule = {
        id: `RULE-CUST-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
        name,
        category: DOMAINS.includes(args.category) ? args.category : 'Cybersecurity',
        severity: ['Low', 'Medium', 'High', 'Critical'].includes(args.severity) ? args.severity : 'High',
        scoreWeight: args.severity === 'Critical' ? 40 : args.severity === 'Medium' ? 22 : 30,
        tag: 'Custom Agent Rule',
        enabled: true,
        builtin: false,
        description: `Rule created dynamically by SentinelAI Agent matching /${pattern}/i`,
        pattern,
        flags: 'gi',
      };
      store.state.rules.unshift(rule);
      store.save();
      store.logAgentAction('add_detection_rule', `Added rule ${rule.id}: "${rule.name}".`);
      return { ok: true, rule };
    }
    case 'generate_report': {
      const markdown = buildExecutiveReport();
      store.logAgentAction('generate_report', 'Compiled executive Markdown risk posture report.');
      return { ok: true, markdown };
    }
    default:
      return { ok: false, error: `Unknown tool: ${name}` };
  }
}

// Convert JSON-schema-like parameters for Gemini
function toGeminiDeclarations() {
  return TOOL_DEFS.map((t) => ({
    name: t.name,
    description: t.description,
    parameters: {
      type: 'OBJECT',
      properties: Object.fromEntries(
        Object.entries(t.parameters.properties || {}).map(([k, v]) => [
          k,
          { type: v.type.toUpperCase(), description: v.description },
        ]),
      ),
      required: t.parameters.required || [],
    },
  }));
}

function toOpenAITools() {
  return TOOL_DEFS.map((t) => ({
    type: 'function',
    function: {
      name: t.name,
      description: t.description,
      parameters: t.parameters,
    },
  }));
}

const SYSTEM_PROMPT = `You are SentinelAI, an expert autonomous Risk Assessment Bot and Risk Detection System AI Agent.
You have access to live tools to inspect the Risk Register, scan raw text/logs/JSON/emails for threats & anomalies, create scored risk assessments, triage/escalate alerts, add detection rules, and generate executive reports.
Always use tools to ground your answers in live data instead of guessing. Be concise, structured, actionable, and executive-ready using clean Markdown.`;

async function runGeminiAgent(userMessage, history) {
  const apiKey = store.runtimeKeys.geminiApiKey;
  if (!apiKey) throw new Error('Gemini API key is not configured.');
  const model = store.state.settings.geminiModel || 'gemini-3.5-flash-lite';
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;

  const contents = [];
  for (const h of history.slice(-6)) {
    contents.push({
      role: h.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: String(h.content || '').slice(0, 2000) }],
    });
  }
  contents.push({ role: 'user', parts: [{ text: userMessage }] });

  const toolTrace = [];
  for (let step = 0; step < 5; step++) {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        system_instruction: { parts: [{ text: SYSTEM_PROMPT }] },
        contents,
        tools: [{ function_declarations: toGeminiDeclarations() }],
        generationConfig: { temperature: 0.25 },
      }),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`Gemini API HTTP ${res.status}: ${errText.slice(0, 220)}`);
    }

    const data = await res.json();
    const parts = data.candidates?.[0]?.content?.parts || [];
    const fnCalls = parts.filter((p) => p.functionCall);

    if (fnCalls.length === 0) {
      const text = parts.map((p) => p.text || '').join('\n').trim();
      return { content: text || 'Completed analysis with no additional findings.', toolTrace, mode: `gemini (${model})` };
    }

    contents.push({ role: 'model', parts });
    const responseParts = [];
    for (const part of fnCalls) {
      const { name, args } = part.functionCall;
      const result = executeTool(name, args || {});
      toolTrace.push({
        tool: name,
        args: args || {},
        preview: summarizeToolOutput(name, result),
      });
      responseParts.push({
        functionResponse: {
          name,
          response: result,
        },
      });
    }
    contents.push({ role: 'user', parts: responseParts });
  }

  return { content: 'Reached max agent reasoning steps. Check the tool trace for executed actions.', toolTrace, mode: `gemini (${model})` };
}

async function runOpenAIAgent(userMessage, history) {
  const apiKey = store.runtimeKeys.openaiApiKey;
  if (!apiKey) throw new Error('OpenAI-compatible API key is not configured.');
  const baseUrl = String(store.state.settings.openaiBaseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
  const model = store.state.settings.openaiModel || 'gpt-4o-mini';

  const messages = [{ role: 'system', content: SYSTEM_PROMPT }];
  for (const h of history.slice(-6)) {
    messages.push({ role: h.role === 'assistant' ? 'assistant' : 'user', content: String(h.content || '').slice(0, 2000) });
  }
  messages.push({ role: 'user', content: userMessage });

  const toolTrace = [];
  for (let step = 0; step < 5; step++) {
    const res = await fetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages,
        tools: toOpenAITools(),
        tool_choice: 'auto',
        temperature: 0.25,
      }),
    });

    if (!res.ok) {
      const errText = await res.text();
      throw new Error(`OpenAI API HTTP ${res.status}: ${errText.slice(0, 220)}`);
    }

    const data = await res.json();
    const msg = data.choices?.[0]?.message;
    if (!msg) throw new Error('Empty response from OpenAI-compatible API.');

    const calls = msg.tool_calls || [];
    if (calls.length === 0) {
      return { content: msg.content || 'Completed analysis.', toolTrace, mode: `openai (${model})` };
    }

    messages.push(msg);
    for (const call of calls) {
      const name = call.function?.name;
      let args = {};
      try {
        args = JSON.parse(call.function?.arguments || '{}');
      } catch {
        args = {};
      }
      const result = executeTool(name, args);
      toolTrace.push({
        tool: name,
        args,
        preview: summarizeToolOutput(name, result),
      });
      messages.push({
        role: 'tool',
        tool_call_id: call.id,
        content: JSON.stringify(result),
      });
    }
  }

  return { content: 'Reached max agent reasoning steps. Check the tool trace for executed actions.', toolTrace, mode: `openai (${model})` };
}

function summarizeToolOutput(name, result) {
  if (!result) return 'done';
  switch (name) {
    case 'get_risk_summary':
      return `Risk Index ${result.riskIndex}/100 • ${result.openRisks} open risks • ${result.activeAlerts} active alerts`;
    case 'list_risks':
      return `Found ${result.count} matching risk(s)`;
    case 'create_risk_assessment':
      return `Created ${result.risk?.id} (${result.risk?.residualScore}/100 ${result.risk?.riskTier})`;
    case 'update_risk_status':
      return result.ok ? `Updated ${result.id} → ${result.status}` : result.error;
    case 'scan_content':
      return `Score ${result.riskScore}/100 (${result.riskTier}) • ${result.findingCount} finding(s)`;
    case 'list_alerts':
      return `Found ${result.count} alert(s)`;
    case 'triage_alert':
      return result.ok ? `${result.alertId} → ${result.status}${result.escalatedRiskId ? ` (${result.escalatedRiskId})` : ''}` : result.error;
    case 'add_detection_rule':
      return result.ok ? `Added ${result.rule.id}: ${result.rule.name}` : result.error;
    case 'generate_report':
      return `Generated ${result.markdown.split('\n').length}-line executive Markdown report`;
    default:
      return 'Executed';
  }
}

// Built-in Autonomous Sentinel Engine (zero-dependency, offline, deterministic tool-calling)
function runBuiltinSentinelAgent(userMessage) {
  const text = String(userMessage || '').trim();
  const lower = text.toLowerCase();
  const toolTrace = [];

  const call = (tool, args = {}) => {
    const res = executeTool(tool, args);
    toolTrace.push({ tool, args, preview: summarizeToolOutput(tool, res) });
    return res;
  };

  // 1. Report generation intent
  if (/\b(report|executive summary|board report|export summary|compile report)\b/.test(lower)) {
    const summary = call('get_risk_summary');
    const report = call('generate_report');
    return {
      mode: 'builtin',
      toolTrace,
      content: `I executed \`get_risk_summary\` and \`generate_report\` to compile your live executive posture (**Risk Index: ${summary.riskIndex}/100**).\n\n---\n\n${report.markdown}`,
      reportMarkdown: report.markdown,
    };
  }

  // 2. Add custom detection rule intent
  const ruleMatch = text.match(/(?:add|create)\s+(?:a\s+)?(?:detection\s+)?rule\s+(?:for|matching|named)?\s*["']?([^"':]+?)["']?\s*(?:pattern|regex|matching|:)\s*["']?([^"'\n]+)["']?/i);
  if (ruleMatch) {
    const severity = /critical/i.test(text) ? 'Critical' : /medium/i.test(text) ? 'Medium' : /low/i.test(text) ? 'Low' : 'High';
    const res = call('add_detection_rule', { name: ruleMatch[1].trim(), pattern: ruleMatch[2].trim(), severity });
    if (res.ok) {
      return {
        mode: 'builtin',
        toolTrace,
        content: `Created live detection rule **${res.rule.id}** (**${res.rule.name}**).\n\n- **Pattern:** \`${res.rule.pattern}\`\n- **Severity:** ${res.rule.severity}\n- **Category:** ${res.rule.category}\n\nIt is now active across the Risk Detection System and live telemetry stream.`,
      };
    }
    return { mode: 'builtin', toolTrace, content: `Could not create rule: ${res.error}` };
  }

  // 3. Triage / Escalate / Acknowledge / Resolve alert by ID
  const alertIdMatch = text.match(/\bALT-\d+\b/i);
  if (alertIdMatch && /\b(escalat|acknowledge|ack|resolve|close|dismiss|triage)\b/.test(lower)) {
    const action = /escalat/.test(lower) ? 'escalate' : /resolve|close|dismiss/.test(lower) ? 'resolve' : 'acknowledge';
    const res = call('triage_alert', { alertId: alertIdMatch[0].toUpperCase(), action });
    if (res.ok) {
      return {
        mode: 'builtin',
        toolTrace,
        content: `Triaged **${res.alertId}** → **${res.status}**${res.escalatedRiskId ? ` and escalated it into the Risk Register as **${res.escalatedRiskId}**` : ''}.`,
      };
    }
    return { mode: 'builtin', toolTrace, content: `Unable to triage: ${res.error}` };
  }

  // 4. Update risk status by ID
  const riskIdMatch = text.match(/\bRSK-\d+\b/i);
  if (riskIdMatch && /\b(resolve|close|mitigat|accept|reopen|open|mark|set|update)\b/.test(lower)) {
    const status = /resolve|close/.test(lower)
      ? 'Resolved'
      : /mitigat/.test(lower)
        ? 'Mitigating'
        : /accept/.test(lower)
          ? 'Accepted'
          : 'Open';
    const res = call('update_risk_status', { riskId: riskIdMatch[0].toUpperCase(), status });
    if (res.ok) {
      return {
        mode: 'builtin',
        toolTrace,
        content: `Updated **${res.id}** (*${res.title}*) to status **${res.status}**.`,
      };
    }
    return { mode: 'builtin', toolTrace, content: `Unable to update risk: ${res.error}` };
  }

  // 5. Scan / Detect content intent (or if user pasted suspicious log/JSON/secret directly)
  const looksLikePayload = /union\s+select|<script|\/etc\/passwd|akia[0-9a-z]{12}|sk-[a-z0-9]{15}|"principal"\s*:\s*"\*"|urgent\s+action|\d{3}-\d{2}-\d{4}|failed\s+login|\[.*\{.*amount/is.test(text);
  const explicitScan = /\b(scan|detect|analyze|inspect|check)\b/.test(lower) && (text.includes(':') || text.length > 35 || looksLikePayload);
  if (looksLikePayload || explicitScan) {
    const colonIdx = text.indexOf(':');
    const payload = explicitScan && colonIdx > 0 && colonIdx < 28 ? text.slice(colonIdx + 1).trim() : text;
    const scan = call('scan_content', { content: payload, source: 'agent-chat-input', createAlert: true });
    const findingsMd = scan.findings.length
      ? scan.findings
          .map((f) => `- **[${f.severity}] ${f.ruleName}** (\`${f.tag}\`, ${f.confidence}% confidence, ${f.count} match${f.count > 1 ? 'es' : ''})\n  - *Mitigation:* ${f.recommendation}`)
          .join('\n')
      : '- No malicious signatures or statistical outliers triggered.';
    return {
      mode: 'builtin',
      toolTrace,
      content:
        `### Detection Scan Complete — **${scan.riskScore}/100 (${scan.riskTier})**\n` +
        `${scan.summary}\n\n` +
        `**Findings:**\n${findingsMd}\n` +
        (scan.alertCreated ? `\n> **Alert Created:** \`${scan.alertCreated}\` has been added to your active Detection Feed.` : ''),
    };
  }

  // 6. Create Risk Assessment intent
  if (/\b(assess|create risk|new risk|evaluate risk|score risk|add risk)\b/.test(lower)) {
    const cleanedTitle = text
      .replace(/^(please\s+)?(assess|create|add|evaluate|score)\s+(a\s+)?(new\s+)?(risk\s+)?(assessment\s+)?(for|on|about|:)?\s*/i, '')
      .replace(/with\s+(low|medium|high|critical)\s+impact.*$/i, '')
      .trim()
      .slice(0, 90) || 'Agent-Initiated Security Risk Assessment';

    const impact = /critical|severe|catastrophic/.test(lower) ? 5 : /high/.test(lower) ? 4 : /low|minor/.test(lower) ? 2 : 4;
    const likelihood = /certain|frequent|active|repeated|exposed|public/.test(lower) ? 4 : /unlikely|rare/.test(lower) ? 2 : 3;
    const exposure = /public|internet/.test(lower) ? 'public' : /internal/.test(lower) ? 'internal' : /partner|vendor/.test(lower) ? 'partner' : 'external';
    const controlLevel = /no controls|none|without controls/.test(lower) ? 'none' : /strong|optimized/.test(lower) ? 'strong' : /managed/.test(lower) ? 'managed' : 'basic';

    const res = call('create_risk_assessment', {
      title: cleanedTitle.charAt(0).toUpperCase() + cleanedTitle.slice(1),
      likelihood,
      impact,
      exposure,
      controlLevel,
      description: text,
    });
    const r = res.risk;
    const mits = r.mitigations.map((m) => `- **${m.priority}** (-${m.reductionPct}% risk): ${m.action}`).join('\n');
    return {
      mode: 'builtin',
      toolTrace,
      content:
        `### New Risk Assessment Logged — **${r.id}**\n` +
        `${r.summary}\n\n` +
        `**Domain:** ${r.domain} | **Inherent:** ${r.inherentScore}/100 | **Residual:** **${r.residualScore}/100 (${r.riskTier})**\n\n` +
        `**Prioritized Mitigations:**\n${mits}\n\n` +
        `**Compliance Alignment:** ${r.compliance.join(', ')}`,
    };
  }

  // 7. Alert triage / list intent
  if (/\b(alert|alerts|incident|threat|triage)\b/.test(lower)) {
    const severity = /critical/.test(lower) ? 'Critical' : /high/.test(lower) ? 'High' : /medium/.test(lower) ? 'Medium' : undefined;
    const status = /active|unack|open/.test(lower) ? 'Active' : undefined;
    const res = call('list_alerts', { severity, status });
    if (res.count === 0) {
      return { mode: 'builtin', toolTrace, content: 'No alerts match that filter right now. Your queue is clear for those criteria.' };
    }
    const rows = res.alerts
      .slice(0, 6)
      .map((a) => `- **${a.id} [${a.severity} • ${a.riskScore}/100]** ${a.title} (*${a.status}* — \`${a.source}\`)\n  - ${a.recommendation}`)
      .join('\n');
    return {
      mode: 'builtin',
      toolTrace,
      content:
        `### Detection Alerts (${res.count} matched)\n${rows}\n\n` +
        `_Tip: Ask me **"Escalate ALT-2001"** or **"Acknowledge ALT-2002"** to triage directly._`,
    };
  }

  // 8. List risks / posture summary default
  const summary = call('get_risk_summary');
  const tierFilter = /critical/.test(lower) ? 'Critical' : /high/.test(lower) ? 'High' : /medium/.test(lower) ? 'Medium' : undefined;
  const risks = call('list_risks', { tier: tierFilter, status: /resolved/.test(lower) ? 'Resolved' : undefined });

  const topList = (risks.risks.length ? risks.risks : summary.topRisks)
    .slice(0, 5)
    .map((r) => `- **${r.id} [${r.riskTier} • ${r.residualScore}/100]** ${r.title} (${r.domain} — *${r.status}*)`)
    .join('\n');

  const domainText = Object.entries(summary.byDomain)
    .map(([d, c]) => `${d}: **${c}**`)
    .join(' • ');

  return {
    mode: 'builtin',
    toolTrace,
    content:
      `### Enterprise Risk Posture — **${summary.riskIndex}/100**\n` +
      `- **Open Risks:** ${summary.openRisks} (${summary.criticalRisks} Critical)\n` +
      `- **Active Alerts:** ${summary.activeAlerts} (${summary.criticalAlerts} Critical)\n` +
      `- **Active Detection Rules:** ${summary.activeRules} | **Agent Actions:** ${summary.agentActions}\n` +
      `- **By Domain:** ${domainText}\n\n` +
      `**${tierFilter ? `${tierFilter} Risks` : 'Top Priority Risks'}:**\n${topList}\n\n` +
      `_Try pasting a log/JSON snippet to scan, saying **"Assess risk for public S3 bucket with no encryption"**, or **"Generate executive report"**._`,
  };
}

export async function runAgentTurn(userMessage) {
  const history = store.state.chatHistory.slice(-10);
  const provider = store.state.settings.aiProvider || 'builtin';

  store.addChatMessage({ role: 'user', content: userMessage });

  let result;
  let fallbackNote = '';

  if (provider === 'gemini' && store.runtimeKeys.geminiApiKey) {
    try {
      result = await runGeminiAgent(userMessage, history);
    } catch (err) {
      fallbackNote = `\n\n> *Note: Live Gemini call failed (${err.message}). Fell back to Built-in Sentinel Engine.*`;
      result = runBuiltinSentinelAgent(userMessage);
    }
  } else if (provider === 'openai' && store.runtimeKeys.openaiApiKey) {
    try {
      result = await runOpenAIAgent(userMessage, history);
    } catch (err) {
      fallbackNote = `\n\n> *Note: Live OpenAI call failed (${err.message}). Fell back to Built-in Sentinel Engine.*`;
      result = runBuiltinSentinelAgent(userMessage);
    }
  } else {
    result = runBuiltinSentinelAgent(userMessage);
    if (provider !== 'builtin') {
      fallbackNote = `\n\n> *Note: No API key configured for \`${provider}\`; running on Built-in Sentinel Engine. Add a key in Settings to enable live LLM mode.*`;
    }
  }

  const assistantMsg = store.addChatMessage({
    role: 'assistant',
    mode: result.mode,
    content: result.content + fallbackNote,
    toolTrace: result.toolTrace || [],
    reportMarkdown: result.reportMarkdown || null,
  });

  return assistantMsg;
}

// ---------- AI RISK REGISTER AUTOMATION ----------

function stripCodeFences(raw) {
  return String(raw || '').replace(/^```(?:json|markdown|md)?\s*/i, '').replace(/\s*```$/, '').trim();
}

function getPreferredLiveProvider() {
  const configured = store.state.settings.aiProvider || 'builtin';
  if (configured === 'gemini' && store.runtimeKeys.geminiApiKey) return 'gemini';
  if (configured === 'openai' && store.runtimeKeys.openaiApiKey) return 'openai';
  // If user configured a key in .env even while AI_PROVIDER is builtin, prefer it only when explicitly selected
  return null;
}

async function callLiveTextModel(prompt, { temperature = 0.15 } = {}) {
  const provider = getPreferredLiveProvider();
  if (!provider) return null;

  if (provider === 'gemini') {
    const apiKey = store.runtimeKeys.geminiApiKey;
    const model = store.state.settings.geminiModel || 'gemini-3.5-flash-lite';
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: { temperature },
      }),
    });
    if (!res.ok) throw new Error(`Gemini API HTTP ${res.status}`);
    const data = await res.json();
    const text = (data.candidates?.[0]?.content?.parts || []).map((p) => p.text || '').join('').trim();
    if (!text) throw new Error('Gemini returned empty output.');
    return { text, mode: `gemini (${model})` };
  }

  if (provider === 'openai') {
    const apiKey = store.runtimeKeys.openaiApiKey;
    const baseUrl = String(store.state.settings.openaiBaseUrl || 'https://api.openai.com/v1').replace(/\/+$/, '');
    const model = store.state.settings.openaiModel || 'gpt-4o-mini';
    const res = await fetch(`${baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages: [{ role: 'user', content: prompt }],
        temperature,
      }),
    });
    if (!res.ok) throw new Error(`OpenAI API HTTP ${res.status}`);
    const data = await res.json();
    const text = data.choices?.[0]?.message?.content?.trim() || '';
    if (!text) throw new Error('OpenAI returned empty output.');
    return { text, mode: `openai (${model})` };
  }

  return null;
}

function tokenizeTitle(str) {
  const stop = new Set(['the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'over', 'high', 'risk', 'detected', 'alert', 'pattern']);
  return new Set(
    String(str || '')
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length > 2 && !stop.has(w)),
  );
}

function isDuplicateRisk(finding, existingOpenRisks) {
  for (const r of existingOpenRisks) {
    if (r.sourceFindingId && finding.id && r.sourceFindingId.toUpperCase() === finding.id.toUpperCase()) {
      return { duplicate: true, matchedRiskId: r.id, reason: `Already mapped to ${r.id} (${r.status})` };
    }
    const fTokens = tokenizeTitle(finding.title);
    const rTokens = tokenizeTitle(r.title);
    if (fTokens.size > 0 && rTokens.size > 0) {
      let overlap = 0;
      for (const tok of fTokens) if (rTokens.has(tok)) overlap++;
      const jaccard = overlap / Math.max(fTokens.size, rTokens.size);
      const sameAsset = finding.source && r.asset && finding.source.toLowerCase() === r.asset.toLowerCase();
      if (jaccard >= 0.72 || (sameAsset && jaccard >= 0.5)) {
        return { duplicate: true, matchedRiskId: r.id, reason: `Similar open risk exists (${r.id}: ${r.title})` };
      }
    }
  }
  return { duplicate: false };
}

function resolveFindingCandidate(findingId) {
  const needle = String(findingId || '').trim().toUpperCase();
  // 1. Match alert ID
  const alert = store.state.alerts.find((a) => a.id.toUpperCase() === needle);
  if (alert) {
    return {
      kind: 'alert',
      alert,
      id: alert.id,
      title: alert.title,
      source: alert.source || 'detection-engine',
      category: alert.category || 'Cybersecurity',
      severity: alert.severity || 'High',
      riskScore: Number(alert.riskScore) || 70,
      tag: alert.tag || '',
      summary: alert.summary || alert.title,
      recommendation: alert.recommendation || 'Investigate and implement compensating controls.',
    };
  }
  // 2. Match individual scan finding ID (e.g., F-XXXXXX)
  for (const scan of store.state.scans) {
    const f = (scan.findings || []).find((item) => String(item.id || '').toUpperCase() === needle);
    if (f) {
      return {
        kind: 'scan-finding',
        alert: null,
        id: f.id,
        title: f.ruleName,
        source: scan.source || 'manual-scan',
        category: f.category || scan.primaryCategory || 'Cybersecurity',
        severity: f.severity || scan.riskTier || 'High',
        riskScore: Math.min(99, Math.max(35, Number(scan.riskScore) || 65)),
        tag: f.tag || '',
        summary: `${f.ruleName} detected in ${scan.source} (${f.count} match${f.count > 1 ? 'es' : ''}, ${f.confidence}% confidence).`,
        recommendation: f.recommendation || 'Remediate finding and verify controls.',
      };
    }
  }
  return null;
}

function ownerForCategory(category, tag = '') {
  const t = `${category} ${tag}`.toLowerCase();
  if (/secret|cwe-798|ci|debug/.test(t)) return 'DevSecOps';
  if (/iam|bucket|cloud|cis/.test(t)) return 'Cloud Security';
  if (/fraud|wire|tx|structur|aml/.test(t)) return 'Fraud Ops';
  if (/card|pan|pci|pii|gdpr|ssn/.test(t)) return 'Data Privacy / Security';
  if (/phish|t1566/.test(t)) return 'SecOps / IAM';
  if (/compliance|legal|audit/.test(t)) return 'GRC & Legal';
  if (/supply|vendor|operational/.test(t)) return 'Vendor Risk Mgmt';
  return 'Platform SRE';
}

function draftRiskDeterministic(candidate, framework) {
  const fw = normalizeFramework(framework);
  const text = `${candidate.title} ${candidate.tag} ${candidate.summary}`;
  const controls = mapFrameworkControls(candidate.category, fw, text);
  const inhL = candidate.riskScore >= 85 ? 5 : candidate.riskScore >= 65 ? 4 : candidate.riskScore >= 45 ? 3 : 2;
  const inhI = candidate.severity === 'Critical' ? 5 : candidate.severity === 'High' ? 4 : candidate.severity === 'Medium' ? 3 : 2;
  const resL = clamp(inhL - (inhL >= 4 ? 2 : 1), 1, 5);
  const resI = clamp(inhI - (inhI === 5 ? 1 : 0), 1, 5);
  const exposure = /public|api|edge|waf|mail|phish|0\.0\.0\.0|bucket/i.test(text) ? 'public' : /internal|ci|debug/i.test(text) ? 'internal' : 'external';
  const treatment = candidate.category === 'Operational / Supply Chain' ? 'Transfer' : 'Mitigate';
  const dueDays = candidate.severity === 'Critical' ? 7 : candidate.severity === 'High' ? 21 : 45;

  return {
    title: candidate.title.slice(0, 120),
    description: `${candidate.summary} (Source: ${candidate.source}; Rule/Tag: ${candidate.tag || 'Detection Engine'}).`,
    category: DOMAINS.includes(candidate.category) ? candidate.category : 'Cybersecurity',
    asset: candidate.source || 'Primary Platform',
    sourceFindingId: candidate.id,
    framework: fw,
    frameworkControls: controls,
    inherentLikelihood: inhL,
    inherentImpact: inhI,
    treatment,
    remediationPlan: `${candidate.recommendation} Map evidence to ${fw} controls (${controls.slice(0, 3).join(', ')}) and verify closure via automated rescan.`,
    residualLikelihood: resL,
    residualImpact: resI,
    exposure,
    controlLevel: 'basic',
    owner: ownerForCategory(candidate.category, candidate.tag),
    dueDate: defaultDueDate(candidate.severity, dueDays),
    status: 'Pending Review',
    aiGenerated: true,
    aiRationale: `Rule-based fallback drafted from ${candidate.severity} finding ${candidate.id} (score ${candidate.riskScore}/100, ${candidate.tag || candidate.category}). Mapped to ${fw} controls ${controls.join(', ')}.`,
  };
}

export async function generateRisksFromFindings({ findingId = null, framework = 'Both', maxDrafts = 5 } = {}) {
  const fw = normalizeFramework(framework);
  const openRisks = store.state.risks.filter((r) => r.status !== 'Mitigated');

  let candidates = [];
  if (findingId) {
    const found = resolveFindingCandidate(findingId);
    if (!found) {
      return { ok: false, error: `Finding or alert "${findingId}" not found.`, generated: [], skipped: [] };
    }
    candidates = [found];
  } else {
    candidates = store.state.alerts
      .filter((a) => a.status !== 'Resolved' && (a.severity === 'Critical' || a.severity === 'High' || a.riskScore >= 60))
      .sort((a, b) => (b.riskScore || 0) - (a.riskScore || 0))
      .map((a) => resolveFindingCandidate(a.id))
      .filter(Boolean);
  }

  const generated = [];
  const skipped = [];
  const toDraft = [];

  for (const c of candidates) {
    const dup = isDuplicateRisk(c, [...openRisks, ...generated]);
    if (dup.duplicate) {
      skipped.push({ findingId: c.id, title: c.title, reason: dup.reason, matchedRiskId: dup.matchedRiskId });
      continue;
    }
    toDraft.push(c);
    if (!findingId && toDraft.length >= Math.max(1, Math.min(10, Number(maxDrafts) || 5))) break;
  }

  if (toDraft.length === 0) {
    store.logAgentAction('generate_risks', `No new unmapped findings to draft for ${fw} (${skipped.length} duplicate(s) skipped).`);
    return {
      ok: true,
      framework: fw,
      mode: getPreferredLiveProvider() || 'builtin-rules',
      generated: [],
      skipped,
      message: skipped.length > 0
        ? `All matching findings are already mapped to open risks (${skipped.length} skipped).`
        : 'No unmapped high-severity findings available to draft.',
    };
  }

  let draftedPayloads = null;
  let mode = 'builtin-rules';
  let fallbackNote = null;

  if (getPreferredLiveProvider()) {
    const prompt = [
      'You are an enterprise GRC and cybersecurity risk register assistant.',
      `Draft structured Risk Register entries aligned to framework: "${fw}".`,
      'Avoid duplicating these existing open risks:',
      JSON.stringify(openRisks.slice(0, 15).map((r) => ({ id: r.id, title: r.title, asset: r.asset, sourceFindingId: r.sourceFindingId }))),
      '',
      'Create ONE risk object per finding below. Respond ONLY with a valid JSON array matching this schema:',
      '[{',
      '  "sourceFindingId": "string",',
      '  "title": "concise risk title",',
      '  "description": "1-2 sentence risk statement",',
      `  "category": "one of: ${DOMAINS.join(', ')}",`,
      '  "asset": "affected system/asset",',
      `  "framework": "${fw}",`,
      '  "frameworkControls": ["specific ISO 27001 A.x.x and/or NIST CSF PR/DE/GV/RS control IDs"],',
      '  "inherentLikelihood": 1-5,',
      '  "inherentImpact": 1-5,',
      '  "treatment": "Mitigate | Accept | Transfer | Avoid",',
      '  "remediationPlan": "concrete actionable plan",',
      '  "residualLikelihood": 1-5,',
      '  "residualImpact": 1-5,',
      '  "owner": "team name",',
      '  "dueDate": "YYYY-MM-DD",',
      '  "aiRationale": "brief reason for scoring and control mapping"',
      '}]',
      '',
      'Findings:',
      JSON.stringify(toDraft.map((c) => ({
        id: c.id,
        title: c.title,
        asset: c.source,
        category: c.category,
        severity: c.severity,
        riskScore: c.riskScore,
        tag: c.tag,
        summary: c.summary,
        recommendation: c.recommendation,
      }))),
    ].join('\n');

    try {
      const llm = await callLiveTextModel(prompt, { temperature: 0.15 });
      if (llm) {
        const parsed = JSON.parse(stripCodeFences(llm.text));
        if (Array.isArray(parsed) && parsed.length > 0) {
          draftedPayloads = parsed;
          mode = llm.mode;
        } else {
          throw new Error('AI response was not a JSON array.');
        }
      }
    } catch (err) {
      fallbackNote = `Live AI unavailable (${err.message}); used deterministic rule-based fallback.`;
    }
  }

  for (let i = 0; i < toDraft.length; i++) {
    const candidate = toDraft[i];
    const aiItem = draftedPayloads?.find((p) => String(p.sourceFindingId || '').toUpperCase() === candidate.id.toUpperCase()) || draftedPayloads?.[i];
    const fallback = draftRiskDeterministic(candidate, fw);

    const payload = aiItem
      ? {
          ...fallback,
          title: String(aiItem.title || fallback.title).slice(0, 120),
          description: String(aiItem.description || fallback.description),
          category: DOMAINS.includes(aiItem.category) ? aiItem.category : fallback.category,
          asset: String(aiItem.asset || fallback.asset).slice(0, 120),
          framework: fw,
          frameworkControls: Array.isArray(aiItem.frameworkControls) && aiItem.frameworkControls.length
            ? aiItem.frameworkControls.map(String).slice(0, 6)
            : fallback.frameworkControls,
          inherentLikelihood: clamp(Math.round(Number(aiItem.inherentLikelihood) || fallback.inherentLikelihood), 1, 5),
          inherentImpact: clamp(Math.round(Number(aiItem.inherentImpact) || fallback.inherentImpact), 1, 5),
          treatment: normalizeTreatment(aiItem.treatment || fallback.treatment),
          remediationPlan: String(aiItem.remediationPlan || fallback.remediationPlan),
          residualLikelihood: clamp(Math.round(Number(aiItem.residualLikelihood) || fallback.residualLikelihood), 1, 5),
          residualImpact: clamp(Math.round(Number(aiItem.residualImpact) || fallback.residualImpact), 1, 5),
          owner: String(aiItem.owner || fallback.owner).slice(0, 80),
          dueDate: /^\d{4}-\d{2}-\d{2}$/.test(String(aiItem.dueDate || '')) ? String(aiItem.dueDate) : fallback.dueDate,
          status: 'Pending Review',
          aiGenerated: true,
          aiRationale: String(aiItem.aiRationale || fallback.aiRationale),
        }
      : fallback;

    const created = store.addRisk(payload, 'AI Risk Register');
    if (candidate.alert && !candidate.alert.escalatedRiskId) {
      candidate.alert.escalatedRiskId = created.id;
      store.save();
    }
    generated.push(created);
  }

  store.logAgentAction(
    'generate_risks',
    `Drafted ${generated.length} ${fw} risk(s) (${mode}), skipped ${skipped.length} duplicate(s).`,
  );

  return {
    ok: true,
    framework: fw,
    mode,
    fallbackNote,
    generated,
    skipped,
    summary: store.getSummary(),
  };
}

export async function generateExecutiveSummary() {
  const s = store.getSummary();
  const risks = store.state.risks;
  const generatedAt = new Date().toISOString();

  const sortedTop = [...risks]
    .filter((r) => r.status !== 'Mitigated')
    .sort((a, b) => b.residualScore - a.residualScore)
    .slice(0, 6);

  const uniqueControls = [...new Set(risks.flatMap((r) => r.frameworkControls || []))];
  const priorities = [
    ...sortedTop
      .filter((r) => r.residualScore >= 70 || r.status === 'Pending Review')
      .slice(0, 4)
      .map((r) => ({
        riskId: r.id,
        priority: r.residualScore >= 80 ? 'P0' : 'P1',
        title: r.title,
        owner: r.owner,
        dueDate: r.dueDate,
        action: r.remediationPlan || `Treat via ${r.treatment}`,
      })),
  ];

  // Heatmap distribution counts
  const dist = { criticalZone: 0, highZone: 0, mediumZone: 0, lowZone: 0 };
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      const score = (5 - r) * (c + 1);
      const count = s.heatmap[r]?.[c] || 0;
      if (score >= 16) dist.criticalZone += count;
      else if (score >= 12) dist.highZone += count;
      else if (score >= 6) dist.mediumZone += count;
      else dist.lowZone += count;
    }
  }

  let markdown = buildFallbackExecutiveMarkdown({ s, sortedTop, dist, uniqueControls, priorities, generatedAt });
  let mode = 'builtin-engine';

  if (getPreferredLiveProvider()) {
    const prompt = [
      'Write a concise, board-ready Executive Risk Summary in clean Markdown.',
      'Include: (1) Executive Posture Snapshot, (2) Top Risks Table, (3) 5x5 Heatmap Distribution Insight, (4) Framework Control Coverage (ISO 27001 / NIST CSF), and (5) Immediate Remediation Priorities (P0/P1/P2).',
      'Ground every figure strictly in the JSON below:',
      JSON.stringify({
        riskIndex: s.riskIndex,
        totalRisks: s.totalRisks,
        openRisks: s.openRisks,
        criticalRisks: s.criticalRisks,
        pendingReviewRisks: s.pendingReviewRisks,
        byStatus: s.byStatus,
        byFramework: s.byFramework,
        heatmapZones: dist,
        uniqueControlsMapped: uniqueControls.slice(0, 20),
        topRisks: sortedTop.map((r) => ({
          id: r.id,
          title: r.title,
          category: r.category,
          framework: r.framework,
          controls: r.frameworkControls,
          inherentScore: r.inherentScore,
          residualScore: r.residualScore,
          treatment: r.treatment,
          owner: r.owner,
          dueDate: r.dueDate,
          status: r.status,
        })),
        priorities,
      }),
    ].join('\n');

    try {
      const llm = await callLiveTextModel(prompt, { temperature: 0.25 });
      if (llm) {
        markdown = stripCodeFences(llm.text);
        mode = llm.mode;
      }
    } catch {
      mode = 'builtin-engine (fallback)';
    }
  }

  store.logAgentAction('executive_summary', `Generated executive risk summary (${mode}, ${sortedTop.length} top risks).`);

  return {
    title: 'SentinelAI Executive Risk Register Summary',
    generatedAt,
    mode,
    metrics: {
      riskIndex: s.riskIndex,
      totalRisks: s.totalRisks,
      openRisks: s.openRisks,
      criticalRisks: s.criticalRisks,
      pendingReviewRisks: s.pendingReviewRisks,
      byStatus: s.byStatus,
      byFramework: s.byFramework,
      byTier: s.byTier,
      heatmap: s.heatmap,
      inherentHeatmap: s.inherentHeatmap,
      heatmapZones: dist,
      uniqueControlsCount: uniqueControls.length,
    },
    topRisks: sortedTop,
    priorities,
    markdown,
  };
}

function buildFallbackExecutiveMarkdown({ s, sortedTop, dist, uniqueControls, priorities, generatedAt }) {
  const dateStr = generatedAt.slice(0, 16).replace('T', ' ');
  const topRows = sortedTop
    .map((r) => `| ${r.id} | ${r.title} | ${r.framework} | ${r.inherentScore} (L${r.inherentLikelihood}×I${r.inherentImpact}) | ${r.residualScore} (L${r.residualLikelihood}×I${r.residualImpact}) | ${r.treatment} | ${r.status} |`)
    .join('\n') || '| - | No open risks | - | - | - | - | - |';

  const priorityLines = priorities.length
    ? priorities.map((p, idx) => `${idx + 1}. **[${p.priority}] ${p.riskId} — ${p.title}** (*${p.owner}*, due \`${p.dueDate}\`): ${p.action}`).join('\n')
    : '1. No urgent P0/P1 risks require immediate escalation.';

  return `# SentinelAI Executive Risk Register Summary
**Generated:** ${dateStr} UTC  
**Composite Risk Index:** **${s.riskIndex}/100** (${scoreToTier(s.riskIndex)})  
**Portfolio:** ${s.totalRisks} Total Risks • ${s.openRisks} Open • ${s.criticalRisks} Critical • ${s.pendingReviewRisks} Pending AI Review • ${s.activeAlerts} Active Alerts

## 1. 5×5 Heatmap Distribution (Residual L × I)
| Risk Zone (L×I Score) | Open Risk Count |
| --- | ---: |
| Critical Zone (16–25) | ${dist.criticalZone} |
| High Zone (12–15) | ${dist.highZone} |
| Medium Zone (6–11) | ${dist.mediumZone} |
| Low Zone (1–5) | ${dist.lowZone} |

## 2. Top Exposures
| ID | Risk Title | Framework | Inherent | Residual | Treatment | Status |
| --- | --- | --- | --- | --- | --- | --- |
${topRows}

## 3. Framework & Status Breakdown
- **Frameworks:** ISO 27001: **${s.byFramework['ISO 27001'] || 0}** • NIST CSF: **${s.byFramework['NIST CSF'] || 0}** • Both: **${s.byFramework.Both || 0}**
- **Unique Controls Mapped (${uniqueControls.length}):** \`${uniqueControls.slice(0, 14).join(', ') || 'None'}\`
- **Statuses:** Pending Review **${s.byStatus['Pending Review'] || 0}** • Open **${s.byStatus.Open || 0}** • In Progress **${s.byStatus['In Progress'] || 0}** • Mitigated **${s.byStatus.Mitigated || 0}** • Accepted **${s.byStatus.Accepted || 0}**

## 4. Prioritized Remediation Roadmap
${priorityLines}
`;
}
