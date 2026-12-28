// Structured Risk Assessment & Scoring Engine

export const DOMAINS = [
  'Cybersecurity',
  'Financial / Fraud',
  'Data Privacy / PII',
  'Compliance / Legal',
  'Operational / Supply Chain',
];

export const FRAMEWORKS = ['ISO 27001', 'NIST CSF', 'Both'];
export const TREATMENTS = ['Mitigate', 'Accept', 'Transfer', 'Avoid'];
export const RISK_STATUSES = ['Pending Review', 'Open', 'In Progress', 'Mitigated', 'Accepted'];

export function normalizeStatus(status) {
  const s = String(status || '').trim().toLowerCase();
  if (s === 'pending review' || s === 'pending') return 'Pending Review';
  if (s === 'open') return 'Open';
  if (s === 'in progress' || s === 'mitigating') return 'In Progress';
  if (s === 'mitigated' || s === 'resolved' || s === 'closed') return 'Mitigated';
  if (s === 'accepted') return 'Accepted';
  return 'Open';
}

export function normalizeFramework(framework) {
  const f = String(framework || '').trim().toLowerCase();
  if (f === 'iso 27001' || f === 'iso27001' || f === 'iso') return 'ISO 27001';
  if (f === 'nist csf' || f === 'nist' || f === 'nist_csf') return 'NIST CSF';
  return 'Both';
}

export function normalizeTreatment(treatment) {
  const t = String(treatment || '').trim().toLowerCase();
  if (t === 'accept') return 'Accept';
  if (t === 'transfer') return 'Transfer';
  if (t === 'avoid') return 'Avoid';
  return 'Mitigate';
}

export const FRAMEWORK_CONTROLS = {
  Cybersecurity: {
    'ISO 27001': ['A.8.8', 'A.8.20', 'A.8.24', 'A.8.26', 'A.8.16'],
    'NIST CSF': ['PR.AA-01', 'PR.PS-02', 'DE.CM-01', 'DE.CM-09', 'RS.MI-01'],
  },
  'Financial / Fraud': {
    'ISO 27001': ['A.5.15', 'A.8.15', 'A.8.16', 'A.5.3', 'A.5.24'],
    'NIST CSF': ['GV.RM-03', 'PR.AA-05', 'DE.CM-03', 'DE.AE-02', 'RS.AN-03'],
  },
  'Data Privacy / PII': {
    'ISO 27001': ['A.5.12', 'A.5.34', 'A.8.11', 'A.8.12', 'A.8.24'],
    'NIST CSF': ['PR.DS-01', 'PR.DS-02', 'PR.DS-10', 'ID.AM-05', 'DE.CM-09'],
  },
  'Compliance / Legal': {
    'ISO 27001': ['A.5.1', 'A.5.31', 'A.5.36', 'A.5.15', 'A.8.2'],
    'NIST CSF': ['GV.OC-03', 'GV.PO-01', 'GV.OV-01', 'ID.RA-01', 'PR.AA-05'],
  },
  'Operational / Supply Chain': {
    'ISO 27001': ['A.5.19', 'A.5.21', 'A.5.29', 'A.8.13', 'A.8.14'],
    'NIST CSF': ['GV.SC-01', 'GV.SC-06', 'PR.IR-03', 'PR.IR-04', 'RC.RP-01'],
  },
};

export function mapFrameworkControls(category, framework = 'Both', extraText = '') {
  const domain = DOMAINS.includes(category) ? category : inferDomain(String(category || '') + ' ' + extraText);
  const fw = normalizeFramework(framework);
  const sets = FRAMEWORK_CONTROLS[domain] || FRAMEWORK_CONTROLS.Cybersecurity;
  const text = String(extraText || '').toLowerCase();

  const iso = [...sets['ISO 27001']];
  const nist = [...sets['NIST CSF']];

  // Add targeted controls matching specific detection types from detector.mjs
  if (/sql|xss|script|command|traversal|cwe-89|cwe-79|cwe-78/.test(text)) {
    iso.unshift('A.8.28');
    nist.unshift('PR.PS-06');
  }
  if (/secret|api key|token|jwt|password|cwe-798/.test(text)) {
    iso.unshift('A.5.17');
    nist.unshift('PR.AA-01');
  }
  if (/phish|social engineering|t1566/.test(text)) {
    iso.unshift('A.6.3');
    nist.unshift('PR.AT-01');
  }
  if (/iam|wildcard|0\.0\.0\.0|mfa|public-read|bucket/.test(text)) {
    iso.unshift('A.5.15', 'A.8.2');
    nist.unshift('PR.AA-05', 'PR.IR-01');
  }
  if (/card|pan|luhn|pci|ssn|pii/.test(text)) {
    iso.unshift('A.8.11', 'A.8.12');
    nist.unshift('PR.DS-01', 'PR.DS-02');
  }
  if (/brute|401|403|t1110|velocity/.test(text)) {
    iso.unshift('A.8.5', 'A.8.16');
    nist.unshift('PR.AA-03', 'DE.CM-01');
  }

  const dedupe = (arr) => [...new Set(arr)];
  if (fw === 'ISO 27001') return dedupe(iso).slice(0, 4);
  if (fw === 'NIST CSF') return dedupe(nist).slice(0, 4);
  return dedupe([...dedupe(iso).slice(0, 3), ...dedupe(nist).slice(0, 3)]);
}

export function computeMatrixScore(likelihood, impact, exposure = 'external') {
  const l = clamp(Math.round(Number(likelihood) || 3), 1, 5);
  const i = clamp(Math.round(Number(impact) || 3), 1, 5);
  const mult = EXPOSURE_MULTIPLIERS[exposure] || EXPOSURE_MULTIPLIERS.external;
  return clamp(Math.round(((l * i) / 25) * 82 * mult + 8), 5, 100);
}

export function defaultDueDate(scoreOrTier, daysOffset = null) {
  let days = daysOffset;
  if (days === null) {
    const tier = typeof scoreOrTier === 'number' ? scoreToTier(scoreOrTier) : String(scoreOrTier || 'Medium');
    days = tier === 'Critical' ? 7 : tier === 'High' ? 21 : tier === 'Medium' ? 45 : 90;
  }
  const d = new Date(Date.now() + days * 86400 * 1000);
  return d.toISOString().slice(0, 10);
}

export function deriveResidualMatrix(inherentL, inherentI, controlLevel = 'basic') {
  const reductionSteps = { none: 0, basic: 1, managed: 1, strong: 2, optimized: 2 };
  const steps = reductionSteps[controlLevel] ?? 1;
  const resL = clamp(inherentL - steps, 1, 5);
  const resI = clamp(controlLevel === 'optimized' || controlLevel === 'strong' ? inherentI - 1 : inherentI, 1, 5);
  return { residualLikelihood: resL, residualImpact: resI };
}

export const EXPOSURE_MULTIPLIERS = {
  internal: 0.85,
  partner: 1.0,
  external: 1.15,
  public: 1.25,
};

const CONTROL_EFFECTIVENESS = {
  none: 0.0,
  basic: 0.18,
  managed: 0.35,
  strong: 0.52,
  optimized: 0.65,
};

const COMPLIANCE_MAP = {
  Cybersecurity: ['NIST CSF (PR.AC / DE.CM)', 'ISO 27001 A.8', 'SOC 2 CC6.1 / CC7.2', 'OWASP Top 10'],
  'Financial / Fraud': ['PCI-DSS v4.0 Req 10/11', 'SOX ITGC', 'AML / KYC Controls', 'SOC 2 CC7.3'],
  'Data Privacy / PII': ['GDPR Art. 32 / 33', 'CCPA / CPRA §1798.150', 'ISO 27701', 'SOC 2 Privacy P4'],
  'Compliance / Legal': ['ISO 27001 A.5', 'SOC 2 CC2.2', 'NIST 800-53 CA/RA', 'GDPR Art. 30'],
  'Operational / Supply Chain': ['ISO 22301', 'NIST CSF ID.SC', 'SOC 2 A1.2 / CC9.2', 'ISO 27001 A.5.19'],
};

const MITIGATION_PLAYBOOKS = {
  Cybersecurity: [
    { priority: 'P0', action: 'Enforce least-privilege access, MFA, and short-lived credentials on affected assets.', effort: 'Low', reductionPct: 28 },
    { priority: 'P0', action: 'Deploy WAF / input validation rules and patch vulnerable endpoints immediately.', effort: 'Medium', reductionPct: 25 },
    { priority: 'P1', action: 'Enable automated anomaly alerting, centralized SIEM logging, and egress filtering.', effort: 'Medium', reductionPct: 18 },
    { priority: 'P2', action: 'Schedule targeted penetration testing and tabletop incident response drill.', effort: 'High', reductionPct: 12 },
  ],
  'Financial / Fraud': [
    { priority: 'P0', action: 'Apply step-up verification and dual-approval thresholds for anomalous transactions.', effort: 'Low', reductionPct: 30 },
    { priority: 'P0', action: 'Enable real-time velocity limits, geo-fencing, and automated hold rules.', effort: 'Medium', reductionPct: 26 },
    { priority: 'P1', action: 'Audit payment webhooks and reconcile high-value settlements every 6 hours.', effort: 'Medium', reductionPct: 16 },
    { priority: 'P2', action: 'Retrain fraud anomaly baselines using recent confirmed chargebacks and false positives.', effort: 'High', reductionPct: 14 },
  ],
  'Data Privacy / PII': [
    { priority: 'P0', action: 'Redact/tokenize sensitive PII and secrets at ingestion before writing to logs or storage.', effort: 'Low', reductionPct: 32 },
    { priority: 'P0', action: 'Rotate exposed credentials/keys and enforce encryption at rest with KMS customer-managed keys.', effort: 'Medium', reductionPct: 28 },
    { priority: 'P1', action: 'Run automated DLP scans and tighten retention/deletion policies per data classification.', effort: 'Medium', reductionPct: 18 },
    { priority: 'P2', action: 'Update Data Protection Impact Assessment (DPIA) and breach notification runbook.', effort: 'Low', reductionPct: 10 },
  ],
  'Compliance / Legal': [
    { priority: 'P0', action: 'Document control gaps and assign named control owners with 30-day remediation SLAs.', effort: 'Low', reductionPct: 22 },
    { priority: 'P1', action: 'Automate continuous evidence collection for audit readiness and policy drift detection.', effort: 'Medium', reductionPct: 24 },
    { priority: 'P1', action: 'Update contractual DPAs, security addendums, and regulatory reporting procedures.', effort: 'Medium', reductionPct: 18 },
    { priority: 'P2', action: 'Conduct independent internal readiness review ahead of external certification audit.', effort: 'High', reductionPct: 15 },
  ],
  'Operational / Supply Chain': [
    { priority: 'P0', action: 'Validate failover targets, offline backups, and incident escalation contacts.', effort: 'Low', reductionPct: 26 },
    { priority: 'P1', action: 'Reduce single-vendor concentration and verify third-party SOC 2 / SLA commitments.', effort: 'High', reductionPct: 24 },
    { priority: 'P1', action: 'Add circuit breakers, rate limits, and automated health checks on critical dependencies.', effort: 'Medium', reductionPct: 20 },
    { priority: 'P2', action: 'Run quarterly business continuity and disaster recovery chaos simulations.', effort: 'High', reductionPct: 15 },
  ],
};

export function clamp(value, min, max) {
  return Math.max(min, Math.min(max, value));
}

export function scoreToTier(score) {
  if (score >= 80) return 'Critical';
  if (score >= 60) return 'High';
  if (score >= 35) return 'Medium';
  return 'Low';
}

export function scoreToColor(score) {
  if (score >= 80) return '#ef4444';
  if (score >= 60) return '#f97316';
  if (score >= 35) return '#f59e0b';
  return '#10b981';
}

export function computeRiskAssessment(input = {}) {
  const title = String(input.title || 'Untitled Risk Assessment').trim().slice(0, 140);
  const asset = String(input.asset || 'Primary Platform').trim().slice(0, 100);
  const domain = DOMAINS.includes(input.domain) ? input.domain : inferDomain(`${title} ${input.description || ''}`);
  const likelihood = clamp(Math.round(Number(input.likelihood) || 3), 1, 5);
  const impact = clamp(Math.round(Number(input.impact) || 3), 1, 5);
  const exposure = EXPOSURE_MULTIPLIERS[input.exposure] ? input.exposure : 'external';
  const controlLevel = CONTROL_EFFECTIVENESS[input.controlLevel] !== undefined ? input.controlLevel : 'basic';
  const owner = String(input.owner || 'Security Ops').trim().slice(0, 60);
  const description = String(input.description || '').trim().slice(0, 2000);
  const controls = String(input.controls || '').trim().slice(0, 1000);

  // Inherent score (0-100): likelihood * impact scaled by exposure
  const baseMatrix = (likelihood * impact) / 25; // 0.04..1.0
  const rawInherent = Math.round(baseMatrix * 82 * EXPOSURE_MULTIPLIERS[exposure] + 8);
  const inherentScore = clamp(rawInherent, 5, 100);

  // Bonus reduction if concrete controls description mentions strong safeguards
  const controlText = controls.toLowerCase();
  let controlBonus = 0;
  if (/\bmfa|2fa|zero[- ]trust|sso\b/.test(controlText)) controlBonus += 0.04;
  if (/\bencrypt|kms|aes|tls\b/.test(controlText)) controlBonus += 0.04;
  if (/\bwaf|siem|edr|dlp|rate[- ]limit\b/.test(controlText)) controlBonus += 0.04;
  if (/\bbackup|failover|multi[- ]region|audit\b/.test(controlText)) controlBonus += 0.03;

  const effectiveControlPct = clamp(CONTROL_EFFECTIVENESS[controlLevel] + controlBonus, 0, 0.72);
  const residualScore = clamp(Math.round(inherentScore * (1 - effectiveControlPct)), 5, 100);
  const riskTier = scoreToTier(residualScore);
  const inherentTier = scoreToTier(inherentScore);

  const drivers = buildDrivers({ domain, likelihood, impact, exposure, controlLevel, description, controls });
  const mitigations = (MITIGATION_PLAYBOOKS[domain] || MITIGATION_PLAYBOOKS.Cybersecurity).map((m, i) => ({
    ...m,
    id: `M${i + 1}`,
    estimatedNewScore: clamp(Math.round(residualScore * (1 - m.reductionPct / 100)), 5, residualScore),
  }));
  const compliance = COMPLIANCE_MAP[domain] || COMPLIANCE_MAP.Cybersecurity;

  const summary =
    `Assessed "${title}" on ${asset} (${domain}) with Likelihood ${likelihood}/5, Impact ${impact}/5, and ${exposure} exposure. ` +
    `Inherent risk is ${inherentScore}/100 (${inherentTier}); factoring in ${controlLevel} controls ` +
    `(${Math.round(effectiveControlPct * 100)}% mitigation), residual risk is ${residualScore}/100 (${riskTier}).`;

  return {
    title,
    asset,
    domain,
    likelihood,
    impact,
    exposure,
    controlLevel,
    owner,
    description,
    controls,
    inherentScore,
    inherentTier,
    residualScore,
    riskTier,
    controlReductionPct: Math.round(effectiveControlPct * 100),
    drivers,
    mitigations,
    compliance,
    summary,
  };
}

function inferDomain(text) {
  const t = text.toLowerCase();
  if (/fraud|wire|payment|transaction|chargeback|invoice|aml|crypto|bank/.test(t)) return 'Financial / Fraud';
  if (/pii|gdpr|ssn|credit card|privacy|customer data|leak|secret|api key|token/.test(t)) return 'Data Privacy / PII';
  if (/compliance|audit|soc ?2|iso|policy|regulatory|license|legal|hipaa|pci/.test(t)) return 'Compliance / Legal';
  if (/vendor|supply|outage|backup|uptime|sla|downtime|third[- ]party|region/.test(t)) return 'Operational / Supply Chain';
  return 'Cybersecurity';
}

function buildDrivers({ domain, likelihood, impact, exposure, controlLevel, description, controls }) {
  const drivers = [];
  if (likelihood >= 4) drivers.push(`High probability of occurrence (Likelihood ${likelihood}/5) based on threat pattern or exposure history.`);
  if (impact >= 4) drivers.push(`Severe blast radius (Impact ${impact}/5) affecting revenue, trust, or regulatory standing.`);
  if (exposure === 'public') drivers.push('Public-facing attack surface dramatically increases automated scanning and opportunistic exploitation.');
  else if (exposure === 'external') drivers.push('External exposure enables unauthorized reach beyond internal trust boundaries.');
  if (controlLevel === 'none' || controlLevel === 'basic') {
    drivers.push(`Limited preventive controls (${controlLevel}) leave high residual exposure.`);
  }
  if (/admin|root|wildcard|\*|0\.0\.0\.0/.test(description.toLowerCase())) {
    drivers.push('Over-privileged permissions or open network binding detected in assessment context.');
  }
  if (/unpatched|legacy|eol|outdated|cve/.test(description.toLowerCase())) {
    drivers.push('Unpatched or legacy software component cited as an active exploitation vector.');
  }
  if (!controls) {
    drivers.push('No compensating technical or administrative controls documented yet.');
  }
  if (drivers.length === 0) {
    drivers.push(`Moderate baseline ${domain.toLowerCase()} exposure balanced by ${controlLevel} controls.`);
  }
  return drivers.slice(0, 5);
}

export const ASSESSMENT_TEMPLATES = [
  {
    id: 'tpl-cloud-bucket',
    name: 'Public Cloud Storage Exposure',
    domain: 'Data Privacy / PII',
    asset: 'Analytics S3 / GCS Archive Bucket',
    likelihood: 4,
    impact: 5,
    exposure: 'public',
    controlLevel: 'none',
    owner: 'Cloud Security Team',
    description: 'Object storage bucket containing exported customer billing records discovered with public read permissions and no KMS encryption enforcement.',
    controls: 'Access logging enabled in read-only mode.',
  },
  {
    id: 'tpl-wire-fraud',
    name: 'Suspicious Off-Hours Wire Transfer',
    domain: 'Financial / Fraud',
    asset: 'Treasury Payment Gateway',
    likelihood: 4,
    impact: 4,
    exposure: 'external',
    controlLevel: 'basic',
    owner: 'Fraud & Finance Ops',
    description: 'Multiple structured outbound transfers initiated from a new geo-location outside business hours just under single-approver thresholds.',
    controls: 'Daily aggregate cap and email notification to finance inbox.',
  },
  {
    id: 'tpl-api-gateway',
    name: 'Unpatched Public API Gateway',
    domain: 'Cybersecurity',
    asset: 'edge-api-prod-01',
    likelihood: 5,
    impact: 4,
    exposure: 'public',
    controlLevel: 'basic',
    owner: 'Platform SRE',
    description: 'Internet-facing API gateway running outdated TLS/proxy dependencies with repeated SQLi and path traversal probes observed in logs.',
    controls: 'Basic rate limiting at CDN edge.',
  },
  {
    id: 'tpl-vendor-breach',
    name: 'Third-Party SaaS Vendor Incident',
    domain: 'Operational / Supply Chain',
    asset: 'SSO & Support Ticket Integrator',
    likelihood: 3,
    impact: 4,
    exposure: 'partner',
    controlLevel: 'managed',
    owner: 'Vendor Risk Mgmt',
    description: 'External vendor reported unauthorized API token access affecting webhook sync; shared OAuth scopes remain broadly granted.',
    controls: 'MFA enforced, TLS in transit, annual SOC 2 review.',
  },
  {
    id: 'tpl-ai-audit',
    name: 'Unlogged AI Prompt / PII Governance Gap',
    domain: 'Compliance / Legal',
    asset: 'Internal Support Copilot',
    likelihood: 3,
    impact: 4,
    exposure: 'internal',
    controlLevel: 'basic',
    owner: 'GRC & Legal',
    description: 'Employees paste regulated customer records into LLM tools without automated DLP redaction, retention audit trails, or DPIA sign-off.',
    controls: 'Written acceptable-use policy.',
  },
];
