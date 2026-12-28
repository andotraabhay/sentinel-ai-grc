// Persistent SQLite Data Store (Node.js built-in node:sqlite) with automatic
// migration from legacy data/state.json and rich realistic seed data.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { BUILTIN_RULES } from './detector.mjs';
import {
  clamp,
  computeMatrixScore,
  computeRiskAssessment,
  defaultDueDate,
  deriveResidualMatrix,
  mapFrameworkControls,
  normalizeFramework,
  normalizeStatus,
  normalizeTreatment,
  scoreToTier,
} from './scorer.mjs';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DEFAULT_DB_FILE = path.join(DATA_DIR, 'sentinelai.db');
const DEFAULT_STATE_FILE = path.join(DATA_DIR, 'state.json');

function hoursAgo(h) {
  return new Date(Date.now() - h * 3600 * 1000).toISOString();
}

function safeJsonParse(raw, fallback) {
  if (raw === null || raw === undefined || raw === '') return fallback;
  if (typeof raw !== 'string') return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

function formatRiskId(seq) {
  return `RSK-${String(seq).padStart(3, '0')}`;
}

export function normalizeRiskRecord(input = {}, existing = null) {
  const now = new Date().toISOString();
  const base = existing || {};

  const title = String(input.title ?? base.title ?? 'Untitled Risk').trim().slice(0, 140);
  const description = String(input.description ?? base.description ?? '').trim().slice(0, 2000);
  const asset = String(input.asset ?? base.asset ?? 'Primary Platform').trim().slice(0, 120);
  const category = String(input.category ?? input.domain ?? base.category ?? base.domain ?? 'Cybersecurity').trim();
  const exposure = input.exposure ?? base.exposure ?? 'external';
  const controlLevel = input.controlLevel ?? base.controlLevel ?? 'basic';
  const controls = String(input.controls ?? base.controls ?? '').trim().slice(0, 1000);
  const owner = String(input.owner ?? base.owner ?? 'Security Ops').trim().slice(0, 80);

  const scored = computeRiskAssessment({
    title,
    asset,
    domain: category,
    likelihood: input.inherentLikelihood ?? input.likelihood ?? base.inherentLikelihood ?? base.likelihood ?? 3,
    impact: input.inherentImpact ?? input.impact ?? base.inherentImpact ?? base.impact ?? 3,
    exposure,
    controlLevel,
    owner,
    description,
    controls,
  });

  const inherentLikelihood = clamp(Math.round(Number(input.inherentLikelihood ?? input.likelihood ?? base.inherentLikelihood ?? scored.likelihood) || 3), 1, 5);
  const inherentImpact = clamp(Math.round(Number(input.inherentImpact ?? input.impact ?? base.inherentImpact ?? scored.impact) || 3), 1, 5);

  const inherentScore = Number.isFinite(Number(input.inherentScore)) && input.inherentLikelihood === undefined && input.inherentImpact === undefined && input.exposure === undefined
    ? clamp(Math.round(Number(input.inherentScore)), 5, 100)
    : computeMatrixScore(inherentLikelihood, inherentImpact, scored.exposure);

  const derivedRes = deriveResidualMatrix(inherentLikelihood, inherentImpact, scored.controlLevel);
  const residualLikelihood = clamp(Math.round(Number(input.residualLikelihood ?? base.residualLikelihood ?? derivedRes.residualLikelihood) || derivedRes.residualLikelihood), 1, 5);
  const residualImpact = clamp(Math.round(Number(input.residualImpact ?? base.residualImpact ?? derivedRes.residualImpact) || derivedRes.residualImpact), 1, 5);

  let residualScore;
  if (Number.isFinite(Number(input.residualScore)) && input.residualLikelihood === undefined && input.residualImpact === undefined && input.controlLevel === undefined && input.exposure === undefined) {
    residualScore = clamp(Math.round(Number(input.residualScore)), 5, 100);
  } else if (input.residualLikelihood !== undefined || input.residualImpact !== undefined || base.residualLikelihood !== undefined) {
    residualScore = computeMatrixScore(residualLikelihood, residualImpact, scored.exposure);
    // Residual score should not exceed inherent score unless user raised residual L/I above inherent L/I
    if (residualLikelihood <= inherentLikelihood && residualImpact <= inherentImpact) {
      residualScore = Math.min(residualScore, inherentScore);
    }
  } else {
    residualScore = scored.residualScore;
  }

  const inherentTier = scoreToTier(inherentScore);
  const riskTier = scoreToTier(residualScore);
  const controlReductionPct = inherentScore > 0
    ? clamp(Math.round(((inherentScore - residualScore) / inherentScore) * 100), 0, 95)
    : scored.controlReductionPct;

  const framework = normalizeFramework(input.framework ?? base.framework ?? 'Both');
  const rawControls = input.frameworkControls ?? base.frameworkControls;
  const frameworkControls = Array.isArray(rawControls) && rawControls.length > 0
    ? rawControls.map((c) => String(c).trim()).filter(Boolean)
    : mapFrameworkControls(scored.domain, framework, `${title} ${description}`);

  const treatment = normalizeTreatment(input.treatment ?? base.treatment ?? 'Mitigate');
  const remediationPlan = String(
    input.remediationPlan ?? base.remediationPlan ?? (scored.mitigations[0]?.action || 'Assign control owner and implement remediation controls.')
  ).trim().slice(0, 2000);

  const dueDate = String(input.dueDate ?? base.dueDate ?? defaultDueDate(residualScore)).slice(0, 10);
  const status = normalizeStatus(input.status ?? base.status ?? 'Open');
  const aiGenerated = Boolean(input.aiGenerated ?? base.aiGenerated ?? false);
  const aiRationale = String(input.aiRationale ?? base.aiRationale ?? '').trim().slice(0, 1500);
  const sourceFindingId = input.sourceFindingId ?? base.sourceFindingId ?? null;
  const source = String(input.source ?? base.source ?? (aiGenerated ? 'AI Risk Register' : 'Assessment Bot')).trim().slice(0, 80);

  const drivers = Array.isArray(input.drivers) ? input.drivers : (Array.isArray(base.drivers) ? base.drivers : scored.drivers);
  const mitigations = Array.isArray(input.mitigations) ? input.mitigations : (Array.isArray(base.mitigations) ? base.mitigations : scored.mitigations);
  const compliance = Array.isArray(input.compliance) && input.compliance.length > 0
    ? input.compliance
    : (frameworkControls.length ? [`${framework}: ${frameworkControls.slice(0, 4).join(', ')}`, ...scored.compliance.slice(0, 2)] : scored.compliance);

  const summary = String(
    input.summary ??
    `Assessed "${title}" on ${asset} (${scored.domain}) — Inherent ${inherentScore}/100 (${inherentTier}) [L${inherentLikelihood}×I${inherentImpact}], Residual ${residualScore}/100 (${riskTier}) [L${residualLikelihood}×I${residualImpact}], Treatment: ${treatment}.`
  );

  return {
    id: String(input.id ?? base.id ?? 'RSK-001'),
    title,
    description,
    category: scored.domain,
    domain: scored.domain,
    asset,
    sourceFindingId: sourceFindingId ? String(sourceFindingId) : null,
    framework,
    frameworkControls,
    inherentLikelihood,
    inherentImpact,
    inherentScore,
    inherentTier,
    treatment,
    remediationPlan,
    residualLikelihood,
    residualImpact,
    residualScore,
    riskTier,
    // Convenience aliases used by existing dashboard/assessment views
    likelihood: residualLikelihood,
    impact: residualImpact,
    exposure: scored.exposure,
    controlLevel: scored.controlLevel,
    controls,
    controlReductionPct,
    owner,
    dueDate,
    status,
    aiGenerated,
    aiRationale,
    drivers,
    mitigations,
    compliance,
    summary,
    source,
    createdAt: input.createdAt ?? base.createdAt ?? now,
    updatedAt: input.updatedAt ?? now,
  };
}

function makeSeedState() {
  const seedRisks = [
    {
      id: 'RSK-001',
      title: 'Public Read Exposure on Customer Export Bucket',
      asset: 'prod-customer-exports',
      category: 'Data Privacy / PII',
      sourceFindingId: 'ALT-2005',
      framework: 'Both',
      frameworkControls: ['A.5.15', 'A.8.12', 'A.8.24', 'PR.DS-01', 'PR.AA-05'],
      inherentLikelihood: 4,
      inherentImpact: 5,
      exposure: 'public',
      controlLevel: 'none',
      treatment: 'Mitigate',
      remediationPlan: 'Disable public-read ACL immediately, enforce bucket policy requiring KMS encryption, and enable automated CSPM drift blocking.',
      residualLikelihood: 2,
      residualImpact: 4,
      owner: 'Cloud Security',
      dueDate: defaultDueDate('Critical', 7),
      status: 'Open',
      aiGenerated: false,
      aiRationale: '',
      description: 'Archived CSV exports containing customer billing metadata and email addresses flagged with public-read ACL and no KMS encryption.',
      controls: 'Access logging enabled.',
      source: 'Detection Escalation',
      createdAt: hoursAgo(62),
    },
    {
      id: 'RSK-002',
      title: 'Repeated SQLi & Credential Stuffing on Auth API',
      asset: 'edge-api-prod-01',
      category: 'Cybersecurity',
      sourceFindingId: 'ALT-2001',
      framework: 'Both',
      frameworkControls: ['A.8.28', 'A.8.5', 'A.8.20', 'PR.PS-06', 'DE.CM-01'],
      inherentLikelihood: 5,
      inherentImpact: 4,
      exposure: 'public',
      controlLevel: 'basic',
      treatment: 'Mitigate',
      remediationPlan: 'Deploy parameterized queries on all auth/user endpoints, enable adaptive WAF rules, enforce MFA, and rate-limit offending ASNs.',
      residualLikelihood: 3,
      residualImpact: 4,
      owner: 'Platform SRE',
      dueDate: defaultDueDate('High', 14),
      status: 'In Progress',
      aiGenerated: true,
      aiRationale: 'Correlated repeated 401 auth bursts with UNION SELECT probes against internet-facing /api/v1/auth from Tor exit nodes.',
      description: 'Automated botnet originating from Tor exit nodes attempting brute-force logins and UNION SELECT probes against /api/v1/auth.',
      controls: 'Basic CDN rate limiting.',
      source: 'AI Risk Register',
      createdAt: hoursAgo(44),
    },
    {
      id: 'RSK-003',
      title: 'Structured Off-Hours Treasury Wire Anomalies',
      asset: 'treasury-payment-gateway',
      category: 'Financial / Fraud',
      sourceFindingId: 'ALT-2003',
      framework: 'NIST CSF',
      frameworkControls: ['GV.RM-03', 'PR.AA-05', 'DE.CM-03', 'RS.AN-03'],
      inherentLikelihood: 4,
      inherentImpact: 4,
      exposure: 'external',
      controlLevel: 'basic',
      treatment: 'Mitigate',
      remediationPlan: 'Enforce dual-control approval for all new beneficiaries and offshore wires, plus velocity blocks for off-hours transfers.',
      residualLikelihood: 2,
      residualImpact: 3,
      owner: 'Fraud Ops',
      dueDate: defaultDueDate('High', 10),
      status: 'Pending Review',
      aiGenerated: true,
      aiRationale: 'Drafted automatically from z-score anomaly ALT-2003 showing structured wires ($9,900/$9,850) just below reporting threshold from a new device.',
      description: 'Two back-to-back transfers ($9,900 and $9,850) initiated at 02:15 UTC from an unrecognized device targeting a newly added beneficiary.',
      controls: 'Daily transfer ceiling and email notification.',
      source: 'AI Risk Register',
      createdAt: hoursAgo(19),
    },
    {
      id: 'RSK-004',
      title: 'Hardcoded API Secrets in CI Debug Snapshots',
      asset: 'support-ci-pipeline',
      category: 'Data Privacy / PII',
      sourceFindingId: 'ALT-2002',
      framework: 'ISO 27001',
      frameworkControls: ['A.5.17', 'A.8.12', 'A.8.24', 'A.8.16'],
      inherentLikelihood: 4,
      inherentImpact: 4,
      exposure: 'internal',
      controlLevel: 'basic',
      treatment: 'Mitigate',
      remediationPlan: 'Rotate all leaked AWS/JWT credentials, scrub historic CI logs, and enforce pre-commit secret scanning plus ephemeral vault tokens.',
      residualLikelihood: 2,
      residualImpact: 3,
      owner: 'DevSecOps',
      dueDate: defaultDueDate('High', 14),
      status: 'In Progress',
      aiGenerated: false,
      aiRationale: '',
      description: 'Staging build artifacts periodically dump environment variables containing AWS/OpenAI credentials and JWTs into readable debug logs.',
      controls: 'Internal VPN access only.',
      source: 'Detection Escalation',
      createdAt: hoursAgo(30),
    },
    {
      id: 'RSK-005',
      title: 'Single-Vendor SSO Dependency & Token Scope Drift',
      asset: 'identity-sso-hub',
      category: 'Operational / Supply Chain',
      sourceFindingId: null,
      framework: 'Both',
      frameworkControls: ['A.5.19', 'A.5.21', 'GV.SC-06', 'PR.IR-03'],
      inherentLikelihood: 3,
      inherentImpact: 4,
      exposure: 'partner',
      controlLevel: 'managed',
      treatment: 'Transfer',
      remediationPlan: 'Tighten OAuth scopes to least privilege, enable automated token rotation, and maintain break-glass failover IdP + cyber SLA clauses.',
      residualLikelihood: 2,
      residualImpact: 3,
      owner: 'Vendor Risk Mgmt',
      dueDate: defaultDueDate('Medium', 45),
      status: 'Open',
      aiGenerated: false,
      aiRationale: '',
      description: 'Broad OAuth scopes granted to third-party support integration without automated token rotation or secondary failover IdP.',
      controls: 'MFA enforced, TLS in transit, annual SOC 2 audit.',
      source: 'Assessment Bot',
      createdAt: hoursAgo(50),
    },
    {
      id: 'RSK-006',
      title: 'Unlogged Internal AI Assistant PII Submissions',
      asset: 'internal-ops-copilot',
      category: 'Compliance / Legal',
      sourceFindingId: null,
      framework: 'ISO 27001',
      frameworkControls: ['A.5.1', 'A.5.31', 'A.5.34', 'A.8.11'],
      inherentLikelihood: 3,
      inherentImpact: 3,
      exposure: 'internal',
      controlLevel: 'basic',
      treatment: 'Accept',
      remediationPlan: 'Maintain written acceptable-use guidance and schedule quarterly DLP redaction review ahead of enterprise AI gateway rollout.',
      residualLikelihood: 2,
      residualImpact: 2,
      owner: 'GRC & Legal',
      dueDate: defaultDueDate('Medium', 60),
      status: 'Accepted',
      aiGenerated: false,
      aiRationale: '',
      description: 'Analysts occasionally paste raw customer support transcripts containing emails and phone numbers into unmonitored chat prompts.',
      controls: 'Written acceptable-use policy.',
      source: 'Assessment Bot',
      createdAt: hoursAgo(12),
    },
    {
      id: 'RSK-007',
      title: 'Legacy Webhook Signature Verification Disabled',
      asset: 'partner-billing-webhook',
      category: 'Cybersecurity',
      sourceFindingId: null,
      framework: 'NIST CSF',
      frameworkControls: ['PR.AA-01', 'PR.PS-02', 'DE.CM-01'],
      inherentLikelihood: 3,
      inherentImpact: 3,
      exposure: 'external',
      controlLevel: 'strong',
      treatment: 'Mitigate',
      remediationPlan: 'Completed HMAC-SHA256 signature verification rollout and decommissioned unsigned callback path.',
      residualLikelihood: 1,
      residualImpact: 2,
      owner: 'Payments Team',
      dueDate: defaultDueDate('Low', 30),
      status: 'Mitigated',
      aiGenerated: false,
      aiRationale: '',
      description: 'Deprecated webhook endpoint accepts unsigned JSON callbacks during migration window; low traffic volume.',
      controls: 'IP allowlist, WAF, SIEM alerting, TLS 1.3.',
      source: 'Assessment Bot',
      createdAt: hoursAgo(96),
    },
  ];

  const risks = seedRisks.map((r) => normalizeRiskRecord(r));

  const alerts = [
    {
      id: 'ALT-2001',
      scanId: 'SCN-SEED-01',
      title: 'SQL Injection Pattern & Brute-Force Burst',
      source: 'edge-api-prod-01.log',
      category: 'Cybersecurity',
      severity: 'Critical',
      riskScore: 91,
      confidence: 96,
      status: 'Active',
      tag: 'OWASP A03 / MITRE T1110',
      summary: '185.220.101.45 triggered repeated 401 auth failures followed by UNION SELECT and ../../etc/passwd probes.',
      recommendation: 'Block source IP at WAF, enforce MFA, and switch query layer to prepared statements.',
      timestamp: hoursAgo(1.2),
      findingsCount: 3,
      escalatedRiskId: 'RSK-002',
    },
    {
      id: 'ALT-2002',
      scanId: 'SCN-SEED-02',
      title: 'Exposed AWS Access Key & JWT Token',
      source: 'support-debug-dump.txt',
      category: 'Data Privacy / PII',
      severity: 'Critical',
      riskScore: 88,
      confidence: 95,
      status: 'Active',
      tag: 'CWE-798 / Secret Leak',
      summary: 'Detected AKIAIO••••MPLE and live JWT token alongside customer email and SSN pattern in debug output.',
      recommendation: 'Rotate exposed credentials immediately and enable automated DLP redaction in CI logs.',
      timestamp: hoursAgo(2.8),
      findingsCount: 3,
      escalatedRiskId: 'RSK-004',
    },
    {
      id: 'ALT-2003',
      scanId: 'SCN-SEED-03',
      title: 'Structured Wire Transfer Outlier ($9,900 / $48,500)',
      source: 'treasury-tx-batch.json',
      category: 'Financial / Fraud',
      severity: 'Critical',
      riskScore: 85,
      confidence: 93,
      status: 'Active',
      tag: 'Robust Z-Score / Structuring',
      summary: '3 transactions deviated >3.2σ above median ($220) during off-hours from new devices targeting offshore accounts.',
      recommendation: 'Hold outbound wires pending dual-approval finance verification and device audit.',
      timestamp: hoursAgo(4.5),
      findingsCount: 2,
      escalatedRiskId: 'RSK-003',
    },
    {
      id: 'ALT-2004',
      scanId: 'SCN-SEED-04',
      title: 'Phishing Lure Targeting Payroll Credentials',
      source: 'mail-gateway-quarantine.eml',
      category: 'Cybersecurity',
      severity: 'High',
      riskScore: 71,
      confidence: 89,
      status: 'Acknowledged',
      tag: 'MITRE T1566',
      summary: 'Urgent account suspension lure from lookalike domain login-payroll-verify.xyz with raw IP redirect.',
      recommendation: 'Quarantine message, block sender domain, and check proxy logs for clicks.',
      timestamp: hoursAgo(8),
      findingsCount: 1,
      escalatedRiskId: null,
    },
    {
      id: 'ALT-2005',
      scanId: 'SCN-SEED-05',
      title: 'Wildcard IAM Policy with Public Principal',
      source: 'terraform-iam-policy.json',
      category: 'Compliance / Legal',
      severity: 'High',
      riskScore: 76,
      confidence: 92,
      status: 'Escalated',
      tag: 'CIS Benchmark / IAM',
      summary: 'Policy grants Action:* and Resource:* to Principal:* under 0.0.0.0/0 with encryption and MFA disabled.',
      recommendation: 'Block deployment via policy-as-code and scope role strictly to least-privilege actions.',
      timestamp: hoursAgo(14),
      findingsCount: 1,
      escalatedRiskId: 'RSK-001',
    },
    {
      id: 'ALT-2006',
      scanId: 'SCN-SEED-06',
      title: 'Payment Card Number (Luhn Verified)',
      source: 'billing-webhook-error.log',
      category: 'Data Privacy / PII',
      severity: 'Critical',
      riskScore: 84,
      confidence: 96,
      status: 'Active',
      tag: 'PCI-DSS v4.0 Req 3',
      summary: 'Detected unmasked Luhn-valid payment card PAN (CARD-4111••••1111) inside error trace payloads.',
      recommendation: 'Immediately remove raw PAN data from logs/payloads, tokenize at the payment gateway, and verify PCI-DSS scoping.',
      timestamp: hoursAgo(0.9),
      findingsCount: 1,
      escalatedRiskId: null,
    },
  ];

  const trend = [
    { label: 'Mon', riskIndex: 48, alerts: 5, blocked: 19 },
    { label: 'Tue', riskIndex: 54, alerts: 8, blocked: 27 },
    { label: 'Wed', riskIndex: 61, alerts: 11, blocked: 34 },
    { label: 'Thu', riskIndex: 57, alerts: 7, blocked: 29 },
    { label: 'Fri', riskIndex: 69, alerts: 14, blocked: 46 },
    { label: 'Sat', riskIndex: 64, alerts: 9, blocked: 31 },
    { label: 'Sun', riskIndex: 66, alerts: 12, blocked: 41 },
  ];

  const agentLogs = [
    {
      id: 'ACT-901',
      tool: 'scan_content',
      summary: 'Scanned edge-api-prod-01.log — flagged SQLi + Brute-Force (91/100 Critical).',
      timestamp: hoursAgo(1.2),
    },
    {
      id: 'ACT-902',
      tool: 'get_risk_summary',
      summary: 'Computed enterprise portfolio posture and identified top 3 critical exposures.',
      timestamp: hoursAgo(0.8),
    },
  ];

  const chatHistory = [
    {
      id: 'MSG-WELCOME',
      role: 'assistant',
      mode: 'builtin',
      timestamp: hoursAgo(0.2),
      content:
        'Welcome to **SentinelAI** — your SQLite-backed **Risk Assessment Bot**, **Real-Time Risk Detection System**, and **AI Risk Register**.\n\n' +
        'I can inspect your Risk Register, scan logs/JSON/messages for threats, auto-generate ISO 27001 / NIST CSF risks from high-severity findings, triage or escalate alerts, add custom detection rules, and generate executive reports.\n\n' +
        'Try asking:\n' +
        '- *"Give me a full posture summary and top critical risks"*\n' +
        '- *"Triage and list all active critical alerts"*\n' +
        '- *"Assess risk for exposed customer API gateway with high impact and no controls"*\n' +
        '- *"Scan: GET /users?id=1 UNION SELECT password FROM users--"*',
      toolTrace: [],
      reportMarkdown: null,
    },
  ];

  return {
    version: 2,
    risks,
    alerts,
    scans: [],
    rules: BUILTIN_RULES.map((r) => ({ ...r })),
    trend,
    agentLogs,
    chatHistory,
    settings: {
      aiProvider: process.env.AI_PROVIDER || 'builtin',
      geminiModel: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
      openaiBaseUrl: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1',
      openaiModel: process.env.OPENAI_MODEL || 'gpt-4o-mini',
      sensitivity: 1.0,
      autoEscalateThreshold: 88,
    },
    counters: {
      riskSeq: 8,
      alertSeq: 2007,
      actionSeq: 903,
    },
  };
}

function createSchema(db) {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS risks (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'Cybersecurity',
      asset TEXT DEFAULT 'Primary Platform',
      sourceFindingId TEXT,
      framework TEXT DEFAULT 'Both',
      frameworkControls TEXT DEFAULT '[]',
      inherentLikelihood INTEGER DEFAULT 3,
      inherentImpact INTEGER DEFAULT 3,
      inherentScore INTEGER DEFAULT 50,
      inherentTier TEXT DEFAULT 'Medium',
      treatment TEXT DEFAULT 'Mitigate',
      remediationPlan TEXT DEFAULT '',
      residualLikelihood INTEGER DEFAULT 2,
      residualImpact INTEGER DEFAULT 3,
      residualScore INTEGER DEFAULT 35,
      riskTier TEXT DEFAULT 'Medium',
      exposure TEXT DEFAULT 'external',
      controlLevel TEXT DEFAULT 'basic',
      controls TEXT DEFAULT '',
      controlReductionPct INTEGER DEFAULT 0,
      owner TEXT DEFAULT 'Security Ops',
      dueDate TEXT DEFAULT '',
      status TEXT DEFAULT 'Open',
      aiGenerated INTEGER DEFAULT 0,
      aiRationale TEXT DEFAULT '',
      drivers TEXT DEFAULT '[]',
      mitigations TEXT DEFAULT '[]',
      compliance TEXT DEFAULT '[]',
      summary TEXT DEFAULT '',
      source TEXT DEFAULT 'Assessment Bot',
      createdAt TEXT NOT NULL,
      updatedAt TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      scanId TEXT,
      title TEXT NOT NULL,
      source TEXT,
      category TEXT,
      severity TEXT,
      riskScore INTEGER DEFAULT 0,
      confidence INTEGER DEFAULT 0,
      status TEXT DEFAULT 'Active',
      tag TEXT,
      summary TEXT,
      recommendation TEXT,
      timestamp TEXT,
      findingsCount INTEGER DEFAULT 1,
      escalatedRiskId TEXT
    );

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      timestamp TEXT,
      source TEXT,
      lineCount INTEGER DEFAULT 0,
      charCount INTEGER DEFAULT 0,
      riskScore INTEGER DEFAULT 0,
      riskTier TEXT,
      primaryCategory TEXT,
      findingCount INTEGER DEFAULT 0,
      findings TEXT DEFAULT '[]',
      summary TEXT
    );

    CREATE TABLE IF NOT EXISTS rules (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      category TEXT,
      severity TEXT,
      scoreWeight INTEGER DEFAULT 25,
      tag TEXT,
      enabled INTEGER DEFAULT 1,
      builtin INTEGER DEFAULT 0,
      description TEXT,
      pattern TEXT NOT NULL,
      flags TEXT DEFAULT 'gi'
    );

    CREATE TABLE IF NOT EXISTS trend (
      idx INTEGER PRIMARY KEY,
      label TEXT NOT NULL,
      riskIndex INTEGER DEFAULT 0,
      alerts INTEGER DEFAULT 0,
      blocked INTEGER DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS agent_logs (
      id TEXT PRIMARY KEY,
      tool TEXT NOT NULL,
      summary TEXT,
      timestamp TEXT
    );

    CREATE TABLE IF NOT EXISTS chat_history (
      idx INTEGER PRIMARY KEY AUTOINCREMENT,
      id TEXT NOT NULL,
      role TEXT NOT NULL,
      mode TEXT,
      timestamp TEXT,
      content TEXT,
      toolTrace TEXT DEFAULT '[]',
      reportMarkdown TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_risks_status ON risks(status);
    CREATE INDEX IF NOT EXISTS idx_risks_framework ON risks(framework);
    CREATE INDEX IF NOT EXISTS idx_risks_source_finding ON risks(sourceFindingId);
    CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
  `);
}

export class RiskStore {
  constructor(options = {}) {
    this.dbPath = options.dbPath || process.env.SQLITE_PATH || DEFAULT_DB_FILE;
    const isDefaultDb = path.resolve(this.dbPath) === path.resolve(DEFAULT_DB_FILE);
    this.legacyStatePath = options.legacyStatePath !== undefined
      ? options.legacyStatePath
      : (isDefaultDb ? DEFAULT_STATE_FILE : null);
    this.db = null;
    this.state = null;
    this.migratedFromJson = false;
    this.seededFresh = false;
    this.runtimeKeys = {
      geminiApiKey: process.env.GEMINI_API_KEY || '',
      openaiApiKey: process.env.OPENAI_API_KEY || '',
    };
    this.init();
  }

  init() {
    const dir = path.dirname(this.dbPath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    this.db = new DatabaseSync(this.dbPath);
    createSchema(this.db);

    const hasMeta = this.db.prepare('SELECT COUNT(*) AS c FROM meta').get().c > 0;
    const hasRisks = this.db.prepare('SELECT COUNT(*) AS c FROM risks').get().c > 0;
    const hasAlerts = this.db.prepare('SELECT COUNT(*) AS c FROM alerts').get().c > 0;

    if (!hasMeta && !hasRisks && !hasAlerts) {
      if (this.legacyStatePath && fs.existsSync(this.legacyStatePath)) {
        const migrated = this.migrateFromLegacyJson(this.legacyStatePath);
        if (migrated) {
          this.migratedFromJson = true;
          this.applyEnvOverrides();
          this.persistMeta();
          return;
        }
      }
      this.state = makeSeedState();
      this.seededFresh = true;
      this.save();
    } else {
      this.loadFromDb();
      this.applyEnvOverrides();
      this.persistMeta();
    }
  }

  applyEnvOverrides() {
    if (!this.state.settings) {
      this.state.settings = {
        aiProvider: process.env.AI_PROVIDER || 'builtin',
        geminiModel: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
        openaiBaseUrl: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1',
        openaiModel: process.env.OPENAI_MODEL || 'gpt-4o-mini',
        sensitivity: 1.0,
        autoEscalateThreshold: 88,
      };
    }
    if (process.env.AI_PROVIDER && ['builtin', 'gemini', 'openai'].includes(process.env.AI_PROVIDER)) {
      this.state.settings.aiProvider = process.env.AI_PROVIDER;
    }
    if (process.env.GEMINI_MODEL) {
      this.state.settings.geminiModel = process.env.GEMINI_MODEL;
    }
    if (process.env.OPENAI_MODEL) {
      this.state.settings.openaiModel = process.env.OPENAI_MODEL;
    }
    if (process.env.OPENAI_BASE_URL) {
      this.state.settings.openaiBaseUrl = process.env.OPENAI_BASE_URL;
    }
  }

  migrateFromLegacyJson(filePath) {
    try {
      const raw = fs.readFileSync(filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || !Array.isArray(parsed.risks) || !Array.isArray(parsed.alerts)) return false;

      const risks = parsed.risks.map((r) => normalizeRiskRecord({
        ...r,
        category: r.category ?? r.domain,
        inherentLikelihood: r.inherentLikelihood ?? r.likelihood,
        inherentImpact: r.inherentImpact ?? r.impact,
      }));

      // Compute max numeric sequence for risks so new IDs never collide
      let maxRiskNum = 0;
      for (const r of risks) {
        const m = String(r.id).match(/(\d+)$/);
        if (m) maxRiskNum = Math.max(maxRiskNum, Number(m[1]));
      }

      const counters = parsed.counters || { riskSeq: maxRiskNum + 1, alertSeq: 2100, actionSeq: 1000 };
      counters.riskSeq = Math.max(Number(counters.riskSeq) || 1, maxRiskNum + 1);

      this.state = {
        version: 2,
        risks,
        alerts: parsed.alerts.map((a) => ({
          ...a,
          findingsCount: a.findingsCount ?? 1,
          escalatedRiskId: a.escalatedRiskId ?? null,
        })),
        scans: Array.isArray(parsed.scans) ? parsed.scans : [],
        rules: Array.isArray(parsed.rules) && parsed.rules.length ? parsed.rules : BUILTIN_RULES.map((r) => ({ ...r })),
        trend: Array.isArray(parsed.trend) ? parsed.trend : [],
        agentLogs: Array.isArray(parsed.agentLogs) ? parsed.agentLogs : [],
        chatHistory: Array.isArray(parsed.chatHistory) ? parsed.chatHistory : [],
        settings: parsed.settings || {
          aiProvider: process.env.AI_PROVIDER || 'builtin',
          geminiModel: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
          openaiBaseUrl: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1',
          openaiModel: process.env.OPENAI_MODEL || 'gpt-4o-mini',
          sensitivity: 1.0,
          autoEscalateThreshold: 88,
        },
        counters,
      };
      this.save();
      console.log(`[store] Migrated ${risks.length} risks, ${this.state.alerts.length} alerts, ${this.state.rules.length} rules from state.json → SQLite.`);
      return true;
    } catch (err) {
      console.error('[store] Legacy state.json migration failed:', err.message);
      return false;
    }
  }

  loadFromDb() {
    const metaRows = this.db.prepare('SELECT key, value FROM meta').all();
    const meta = {};
    for (const row of metaRows) meta[row.key] = safeJsonParse(row.value, row.value);

    const riskRows = this.db.prepare('SELECT * FROM risks ORDER BY createdAt DESC, id DESC').all();
    const risks = riskRows.map((row) => ({
      id: row.id,
      title: row.title,
      description: row.description || '',
      category: row.category || 'Cybersecurity',
      domain: row.category || 'Cybersecurity',
      asset: row.asset || 'Primary Platform',
      sourceFindingId: row.sourceFindingId || null,
      framework: row.framework || 'Both',
      frameworkControls: safeJsonParse(row.frameworkControls, []),
      inherentLikelihood: Number(row.inherentLikelihood) || 3,
      inherentImpact: Number(row.inherentImpact) || 3,
      inherentScore: Number(row.inherentScore) || 50,
      inherentTier: row.inherentTier || scoreToTier(Number(row.inherentScore) || 50),
      treatment: row.treatment || 'Mitigate',
      remediationPlan: row.remediationPlan || '',
      residualLikelihood: Number(row.residualLikelihood) || 2,
      residualImpact: Number(row.residualImpact) || 3,
      residualScore: Number(row.residualScore) || 35,
      riskTier: row.riskTier || scoreToTier(Number(row.residualScore) || 35),
      likelihood: Number(row.residualLikelihood) || 2,
      impact: Number(row.residualImpact) || 3,
      exposure: row.exposure || 'external',
      controlLevel: row.controlLevel || 'basic',
      controls: row.controls || '',
      controlReductionPct: Number(row.controlReductionPct) || 0,
      owner: row.owner || 'Security Ops',
      dueDate: row.dueDate || '',
      status: normalizeStatus(row.status),
      aiGenerated: Boolean(row.aiGenerated),
      aiRationale: row.aiRationale || '',
      drivers: safeJsonParse(row.drivers, []),
      mitigations: safeJsonParse(row.mitigations, []),
      compliance: safeJsonParse(row.compliance, []),
      summary: row.summary || '',
      source: row.source || 'Assessment Bot',
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    }));

    const alertRows = this.db.prepare('SELECT * FROM alerts ORDER BY timestamp DESC, id DESC').all();
    const alerts = alertRows.map((row) => ({ ...row }));

    const scanRows = this.db.prepare('SELECT * FROM scans ORDER BY timestamp DESC LIMIT 50').all();
    const scans = scanRows.map((row) => ({
      ...row,
      findings: safeJsonParse(row.findings, []),
    }));

    const ruleRows = this.db.prepare('SELECT * FROM rules').all();
    const rules = ruleRows.map((row) => ({
      ...row,
      enabled: Boolean(row.enabled),
      builtin: Boolean(row.builtin),
    }));

    const trendRows = this.db.prepare('SELECT label, riskIndex, alerts, blocked FROM trend ORDER BY idx ASC').all();
    const agentLogRows = this.db.prepare('SELECT id, tool, summary, timestamp FROM agent_logs ORDER BY timestamp DESC LIMIT 100').all();
    const chatRows = this.db.prepare('SELECT id, role, mode, timestamp, content, toolTrace, reportMarkdown FROM chat_history ORDER BY idx ASC').all();
    const chatHistory = chatRows.map((row) => ({
      id: row.id,
      role: row.role,
      mode: row.mode || undefined,
      timestamp: row.timestamp,
      content: row.content,
      toolTrace: safeJsonParse(row.toolTrace, []),
      reportMarkdown: row.reportMarkdown || null,
    }));

    this.state = {
      version: Number(meta.version) || 2,
      risks,
      alerts,
      scans,
      rules: rules.length ? rules : BUILTIN_RULES.map((r) => ({ ...r })),
      trend: trendRows,
      agentLogs: agentLogRows,
      chatHistory,
      settings: meta.settings || {
        aiProvider: process.env.AI_PROVIDER || 'builtin',
        geminiModel: process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite',
        openaiBaseUrl: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1',
        openaiModel: process.env.OPENAI_MODEL || 'gpt-4o-mini',
        sensitivity: 1.0,
        autoEscalateThreshold: 88,
      },
      counters: meta.counters || { riskSeq: 1, alertSeq: 2001, actionSeq: 901 },
    };
  }

  persistMeta() {
    const upsertMeta = this.db.prepare(
      'INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
    );
    upsertMeta.run('version', JSON.stringify(this.state.version || 2));
    upsertMeta.run('settings', JSON.stringify(this.state.settings || {}));
    upsertMeta.run('counters', JSON.stringify(this.state.counters || {}));
  }

  save() {
    const db = this.db;
    db.exec('BEGIN TRANSACTION');
    try {
      this.persistMeta();

      // Sync risks
      db.exec('DELETE FROM risks');
      const insRisk = db.prepare(`
        INSERT INTO risks (
          id, title, description, category, asset, sourceFindingId, framework, frameworkControls,
          inherentLikelihood, inherentImpact, inherentScore, inherentTier, treatment, remediationPlan,
          residualLikelihood, residualImpact, residualScore, riskTier, exposure, controlLevel, controls,
          controlReductionPct, owner, dueDate, status, aiGenerated, aiRationale, drivers, mitigations,
          compliance, summary, source, createdAt, updatedAt
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?
        )
      `);
      for (const r of this.state.risks) {
        insRisk.run(
          r.id,
          r.title,
          r.description || '',
          r.category || r.domain || 'Cybersecurity',
          r.asset || 'Primary Platform',
          r.sourceFindingId || null,
          r.framework || 'Both',
          JSON.stringify(r.frameworkControls || []),
          Number(r.inherentLikelihood ?? r.likelihood ?? 3),
          Number(r.inherentImpact ?? r.impact ?? 3),
          Number(r.inherentScore ?? 50),
          r.inherentTier || scoreToTier(Number(r.inherentScore ?? 50)),
          r.treatment || 'Mitigate',
          r.remediationPlan || '',
          Number(r.residualLikelihood ?? r.likelihood ?? 2),
          Number(r.residualImpact ?? r.impact ?? 3),
          Number(r.residualScore ?? 35),
          r.riskTier || scoreToTier(Number(r.residualScore ?? 35)),
          r.exposure || 'external',
          r.controlLevel || 'basic',
          r.controls || '',
          Number(r.controlReductionPct ?? 0),
          r.owner || 'Security Ops',
          r.dueDate || '',
          normalizeStatus(r.status),
          r.aiGenerated ? 1 : 0,
          r.aiRationale || '',
          JSON.stringify(r.drivers || []),
          JSON.stringify(r.mitigations || []),
          JSON.stringify(r.compliance || []),
          r.summary || '',
          r.source || 'Assessment Bot',
          r.createdAt || new Date().toISOString(),
          r.updatedAt || new Date().toISOString(),
        );
      }

      // Sync alerts
      db.exec('DELETE FROM alerts');
      const insAlert = db.prepare(`
        INSERT INTO alerts (
          id, scanId, title, source, category, severity, riskScore, confidence,
          status, tag, summary, recommendation, timestamp, findingsCount, escalatedRiskId
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const a of this.state.alerts) {
        insAlert.run(
          a.id,
          a.scanId || null,
          a.title || 'Alert',
          a.source || '',
          a.category || 'Cybersecurity',
          a.severity || 'Medium',
          Number(a.riskScore || 0),
          Number(a.confidence || 0),
          a.status || 'Active',
          a.tag || '',
          a.summary || '',
          a.recommendation || '',
          a.timestamp || new Date().toISOString(),
          Number(a.findingsCount || 1),
          a.escalatedRiskId || null,
        );
      }

      // Sync scans
      db.exec('DELETE FROM scans');
      const insScan = db.prepare(`
        INSERT INTO scans (
          id, timestamp, source, lineCount, charCount, riskScore, riskTier,
          primaryCategory, findingCount, findings, summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const s of this.state.scans.slice(0, 50)) {
        insScan.run(
          s.id,
          s.timestamp || new Date().toISOString(),
          s.source || 'manual-input',
          Number(s.lineCount || 0),
          Number(s.charCount || 0),
          Number(s.riskScore || 0),
          s.riskTier || 'Low',
          s.primaryCategory || 'Operational / Supply Chain',
          Number(s.findingCount || 0),
          JSON.stringify(s.findings || []),
          s.summary || '',
        );
      }

      // Sync rules
      db.exec('DELETE FROM rules');
      const insRule = db.prepare(`
        INSERT INTO rules (
          id, name, category, severity, scoreWeight, tag, enabled, builtin, description, pattern, flags
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const r of this.state.rules) {
        insRule.run(
          r.id,
          r.name,
          r.category || 'Cybersecurity',
          r.severity || 'High',
          Number(r.scoreWeight || 25),
          r.tag || '',
          r.enabled === false ? 0 : 1,
          r.builtin ? 1 : 0,
          r.description || '',
          r.pattern,
          r.flags || 'gi',
        );
      }

      // Sync trend
      db.exec('DELETE FROM trend');
      const insTrend = db.prepare('INSERT INTO trend (idx, label, riskIndex, alerts, blocked) VALUES (?, ?, ?, ?, ?)');
      this.state.trend.forEach((t, idx) => {
        insTrend.run(idx, t.label, Number(t.riskIndex || 0), Number(t.alerts || 0), Number(t.blocked || 0));
      });

      // Sync agent logs
      db.exec('DELETE FROM agent_logs');
      const insLog = db.prepare('INSERT INTO agent_logs (id, tool, summary, timestamp) VALUES (?, ?, ?, ?)');
      for (const l of this.state.agentLogs.slice(0, 100)) {
        insLog.run(l.id, l.tool, l.summary || '', l.timestamp || new Date().toISOString());
      }

      // Sync chat history
      db.exec('DELETE FROM chat_history');
      const insChat = db.prepare(`
        INSERT INTO chat_history (id, role, mode, timestamp, content, toolTrace, reportMarkdown)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `);
      for (const m of this.state.chatHistory.slice(-80)) {
        insChat.run(
          m.id,
          m.role,
          m.mode || null,
          m.timestamp || new Date().toISOString(),
          m.content || '',
          JSON.stringify(m.toolTrace || []),
          m.reportMarkdown || null,
        );
      }

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      console.error('[store] SQLite transaction failed:', err.message);
      throw err;
    }
  }

  close() {
    try {
      this.db?.close();
    } catch { /* ignore */ }
  }

  reset() {
    this.state = makeSeedState();
    this.save();
    return this.state;
  }

  nextRiskId() {
    const existingIds = new Set(this.state.risks.map((r) => r.id.toUpperCase()));
    let id = formatRiskId(this.state.counters.riskSeq++);
    while (existingIds.has(id.toUpperCase())) {
      id = formatRiskId(this.state.counters.riskSeq++);
    }
    return id;
  }

  nextAlertId() {
    const existingIds = new Set(this.state.alerts.map((a) => a.id.toUpperCase()));
    let id = `ALT-${this.state.counters.alertSeq++}`;
    while (existingIds.has(id.toUpperCase())) {
      id = `ALT-${this.state.counters.alertSeq++}`;
    }
    return id;
  }

  logAgentAction(tool, summary) {
    const entry = {
      id: `ACT-${this.state.counters.actionSeq++}`,
      tool,
      summary: String(summary).slice(0, 220),
      timestamp: new Date().toISOString(),
    };
    this.state.agentLogs.unshift(entry);
    this.state.agentLogs = this.state.agentLogs.slice(0, 100);
    this.save();
    return entry;
  }

  getSummary() {
    const activeRisks = this.state.risks.filter((r) => r.status !== 'Mitigated' && r.status !== 'Accepted');
    const openRisks = this.state.risks.filter((r) => r.status !== 'Mitigated');
    const pendingReviewRisks = this.state.risks.filter((r) => r.status === 'Pending Review');
    const activeAlerts = this.state.alerts.filter((a) => a.status === 'Active');
    const criticalAlerts = activeAlerts.filter((a) => a.severity === 'Critical');
    const criticalRisks = activeRisks.filter((r) => r.riskTier === 'Critical');

    // Weighted overall risk index (0-100)
    let riskIndex = 12;
    if (activeRisks.length > 0) {
      const sorted = [...activeRisks].sort((a, b) => b.residualScore - a.residualScore);
      const topAvg = sorted.slice(0, 4).reduce((s, r) => s + r.residualScore, 0) / Math.min(4, sorted.length);
      const allAvg = activeRisks.reduce((s, r) => s + r.residualScore, 0) / activeRisks.length;
      riskIndex = Math.round(topAvg * 0.65 + allAvg * 0.35 + Math.min(activeAlerts.length * 1.5, 10));
      riskIndex = Math.max(5, Math.min(99, riskIndex));
    }

    const byDomain = {};
    const byTier = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const byStatus = { 'Pending Review': 0, Open: 0, 'In Progress': 0, Mitigated: 0, Accepted: 0 };
    const byFramework = { 'ISO 27001': 0, 'NIST CSF': 0, Both: 0 };
    const heatmap = Array.from({ length: 5 }, () => Array.from({ length: 5 }, () => 0));
    const inherentHeatmap = Array.from({ length: 5 }, () => Array.from({ length: 5 }, () => 0));

    for (const r of this.state.risks) {
      byStatus[r.status] = (byStatus[r.status] || 0) + 1;
      byFramework[r.framework] = (byFramework[r.framework] || 0) + 1;
    }

    for (const r of openRisks) {
      byDomain[r.category || r.domain] = (byDomain[r.category || r.domain] || 0) + 1;
      byTier[r.riskTier] = (byTier[r.riskTier] || 0) + 1;
      const rlIdx = Math.max(0, Math.min(4, (r.residualLikelihood || r.likelihood || 1) - 1));
      const riIdx = Math.max(0, Math.min(4, (r.residualImpact || r.impact || 1) - 1));
      heatmap[4 - rlIdx][riIdx] += 1;

      const ilIdx = Math.max(0, Math.min(4, (r.inherentLikelihood || 1) - 1));
      const iiIdx = Math.max(0, Math.min(4, (r.inherentImpact || 1) - 1));
      inherentHeatmap[4 - ilIdx][iiIdx] += 1;
    }

    const alertBySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    for (const a of this.state.alerts) {
      if (a.status !== 'Resolved') {
        alertBySeverity[a.severity] = (alertBySeverity[a.severity] || 0) + 1;
      }
    }

    return {
      riskIndex,
      totalRisks: this.state.risks.length,
      openRisks: openRisks.length,
      criticalRisks: criticalRisks.length,
      pendingReviewRisks: pendingReviewRisks.length,
      totalAlerts: this.state.alerts.length,
      activeAlerts: activeAlerts.length,
      criticalAlerts: criticalAlerts.length,
      totalScans: this.state.scans.length,
      activeRules: this.state.rules.filter((r) => r.enabled).length,
      agentActions: this.state.agentLogs.length,
      byDomain,
      byTier,
      byStatus,
      byFramework,
      alertBySeverity,
      heatmap,
      inherentHeatmap,
      trend: this.state.trend,
      topRisks: [...activeRisks].sort((a, b) => b.residualScore - a.residualScore).slice(0, 5),
      recentAlerts: this.state.alerts.slice(0, 6),
      recentActions: this.state.agentLogs.slice(0, 8),
      storage: { engine: 'sqlite', path: path.basename(this.dbPath) },
    };
  }

  getRisk(id) {
    return this.state.risks.find((r) => r.id.toUpperCase() === String(id || '').toUpperCase()) || null;
  }

  addRisk(input, source = 'Assessment Bot') {
    const id = this.nextRiskId();
    const risk = normalizeRiskRecord({
      ...input,
      id,
      source: input.source || source,
    });
    this.state.risks.unshift(risk);
    this.updateTrendToday(0);
    this.save();
    return risk;
  }

  updateRisk(id, patch = {}) {
    const idx = this.state.risks.findIndex((r) => r.id.toUpperCase() === String(id || '').toUpperCase());
    if (idx === -1) return null;
    const existing = this.state.risks[idx];
    const updated = normalizeRiskRecord(
      {
        ...patch,
        id: existing.id,
        createdAt: existing.createdAt,
        updatedAt: new Date().toISOString(),
      },
      existing,
    );
    this.state.risks[idx] = updated;
    this.updateTrendToday(0);
    this.save();
    return updated;
  }

  deleteRisk(id) {
    const idx = this.state.risks.findIndex((r) => r.id.toUpperCase() === String(id || '').toUpperCase());
    if (idx === -1) return null;
    const [removed] = this.state.risks.splice(idx, 1);
    this.updateTrendToday(0);
    this.save();
    return removed;
  }

  addAlertFromScan(scan) {
    const alert = {
      id: this.nextAlertId(),
      scanId: scan.id,
      title: scan.findings[0]?.ruleName || 'Detected Risk Signal',
      source: scan.source,
      category: scan.primaryCategory,
      severity: scan.riskTier,
      riskScore: scan.riskScore,
      confidence: scan.findings[0]?.confidence || 85,
      status: 'Active',
      tag: scan.findings[0]?.tag || 'Detection Engine',
      summary: scan.summary,
      recommendation: scan.findings[0]?.recommendation || 'Investigate finding and assign owner.',
      timestamp: scan.timestamp,
      findingsCount: scan.findingCount,
      escalatedRiskId: null,
    };
    this.state.alerts.unshift(alert);
    this.state.alerts = this.state.alerts.slice(0, 150);
    this.updateTrendToday(1);
    this.save();
    return alert;
  }

  updateTrendToday(alertDelta = 0) {
    const today = this.state.trend[this.state.trend.length - 1];
    if (!today) return;
    const summary = this.state.risks.filter((r) => r.status !== 'Mitigated' && r.status !== 'Accepted');
    if (summary.length) {
      const avg = Math.round(summary.reduce((s, r) => s + r.residualScore, 0) / summary.length);
      today.riskIndex = Math.max(5, Math.min(99, avg + 8));
    }
    today.alerts = (today.alerts || 0) + alertDelta;
    today.blocked = (today.blocked || 0) + (alertDelta > 0 ? 1 : 0);
  }

  addChatMessage(msg) {
    const entry = {
      id: `MSG-${crypto.randomBytes(3).toString('hex').toUpperCase()}`,
      timestamp: new Date().toISOString(),
      ...msg,
    };
    this.state.chatHistory.push(entry);
    this.state.chatHistory = this.state.chatHistory.slice(-80);
    this.save();
    return entry;
  }

  getSafeSettings() {
    return {
      ...this.state.settings,
      hasGeminiKey: Boolean(this.runtimeKeys.geminiApiKey),
      hasOpenaiKey: Boolean(this.runtimeKeys.openaiApiKey),
      storageEngine: 'SQLite (node:sqlite)',
    };
  }
}

export const store = new RiskStore();
