// Automated smoke test for SentinelAI engines, SQLite migration, and Risk Register API
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { computeRiskAssessment } from '../server/scorer.mjs';
import { scanContent, SAMPLE_PAYLOADS, BUILTIN_RULES } from '../server/detector.mjs';
import { RiskStore } from '../server/store.mjs';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinelai-smoke-'));

try {
  // 1. Risk Assessment scoring
  const highRisk = computeRiskAssessment({
    title: 'Public Unencrypted Database Backup',
    domain: 'Data Privacy / PII',
    likelihood: 5,
    impact: 5,
    exposure: 'public',
    controlLevel: 'none',
  });
  assert.equal(highRisk.riskTier, 'Critical', 'Expected Critical tier for max public risk with no controls');
  assert.ok(highRisk.residualScore >= 80, `Expected score >= 80, got ${highRisk.residualScore}`);
  assert.ok(highRisk.mitigations.length >= 3, 'Expected mitigation recommendations');
  assert.ok(highRisk.compliance.length >= 2, 'Expected compliance mappings');

  const lowRisk = computeRiskAssessment({
    title: 'Minor Internal Typo in Runbook',
    domain: 'Operational / Supply Chain',
    likelihood: 1,
    impact: 1,
    exposure: 'internal',
    controlLevel: 'optimized',
  });
  assert.equal(lowRisk.riskTier, 'Low', 'Expected Low tier');
  assert.ok(lowRisk.residualScore < 35, `Expected score < 35, got ${lowRisk.residualScore}`);

  // 2. Risk Detection Engine on all sample payloads
  for (const sample of SAMPLE_PAYLOADS) {
    const result = scanContent(sample.content, { source: sample.source, rules: BUILTIN_RULES });
    assert.ok(result.riskScore >= 40, `Expected high detection score on ${sample.id}, got ${result.riskScore}`);
    assert.ok(result.findings.length >= 1, `Expected findings on ${sample.id}`);
  }

  // 3. Secret redaction check
  const secretSample = SAMPLE_PAYLOADS.find((s) => s.id === 'sample-secret');
  const secretScan = scanContent(secretSample.content, { source: secretSample.source, rules: BUILTIN_RULES });
  const allSnippets = secretScan.findings.flatMap((f) => f.evidence.map((e) => e.snippet)).join(' ');
  assert.ok(!allSnippets.includes('AKIAIOSFODNN7EXAMPLE'), 'Expected AWS key to be redacted in evidence');
  assert.ok(!allSnippets.includes('4111-1111-1111-1111'), 'Expected credit card PAN to be redacted in evidence');

  // 4. Clean input check
  const cleanScan = scanContent('2026-12-25T00:00:00Z INFO healthcheck status=200 latency=12ms', { source: 'health.log', rules: BUILTIN_RULES });
  assert.equal(cleanScan.findingCount, 0, 'Expected zero findings on clean log');
  assert.equal(cleanScan.riskTier, 'Low', 'Expected Low tier on clean log');

  // 5. SQLite initialization & fresh seed check
  const freshDbPath = path.join(tmpDir, 'fresh.db');
  const freshStore = new RiskStore({ dbPath: freshDbPath, legacyStatePath: null });
  assert.equal(freshStore.seededFresh, true, 'Expected fresh SQLite store to seed demo data');
  assert.ok(freshStore.state.risks.length >= 7, 'Expected seeded risks in SQLite');
  assert.ok(freshStore.state.risks.some((r) => r.status === 'Pending Review' && r.aiGenerated), 'Expected seeded AI Pending Review item');
  freshStore.close();

  // Reopen directly via node:sqlite to verify tables exist and persisted
  const rawDb = new DatabaseSync(freshDbPath);
  const tables = rawDb.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((t) => t.name);
  for (const tbl of ['risks', 'alerts', 'scans', 'rules', 'trend', 'agent_logs', 'chat_history', 'meta']) {
    assert.ok(tables.includes(tbl), `Expected SQLite table "${tbl}" to exist`);
  }
  const persistedCount = rawDb.prepare('SELECT COUNT(*) AS c FROM risks').get().c;
  assert.equal(persistedCount, freshStore.state.risks.length, 'Expected SQLite risks count to match store state');
  rawDb.close();

  // 6. Legacy state.json → SQLite automatic migration check
  const legacyJsonPath = path.join(tmpDir, 'legacy-state.json');
  const migratedDbPath = path.join(tmpDir, 'migrated.db');
  fs.writeFileSync(legacyJsonPath, JSON.stringify({
    version: 1,
    risks: [
      { id: 'RSK-101', title: 'Legacy Open Risk', domain: 'Cybersecurity', likelihood: 4, impact: 5, exposure: 'public', controlLevel: 'none', status: 'Mitigating' },
      { id: 'RSK-102', title: 'Legacy Closed Risk', domain: 'Compliance / Legal', likelihood: 2, impact: 2, exposure: 'internal', controlLevel: 'strong', status: 'Resolved' },
    ],
    alerts: [
      { id: 'ALT-9001', title: 'Legacy Alert', source: 'api.log', category: 'Cybersecurity', severity: 'High', riskScore: 75, status: 'Active', timestamp: new Date().toISOString() },
    ],
    rules: BUILTIN_RULES,
    scans: [],
    trend: [],
    agentLogs: [],
    chatHistory: [],
    counters: { riskSeq: 103, alertSeq: 9002, actionSeq: 10 },
  }), 'utf8');

  const migratedStore = new RiskStore({ dbPath: migratedDbPath, legacyStatePath: legacyJsonPath });
  assert.equal(migratedStore.migratedFromJson, true, 'Expected automatic migration from legacy state.json');
  assert.equal(migratedStore.getRisk('RSK-101')?.status, 'In Progress', 'Expected legacy "Mitigating" status mapped to "In Progress"');
  assert.equal(migratedStore.getRisk('RSK-102')?.status, 'Mitigated', 'Expected legacy "Resolved" status mapped to "Mitigated"');
  assert.equal(migratedStore.state.alerts.length, 1, 'Expected migrated alert');
  migratedStore.close();

  // 7. Live HTTP API tests: CRUD, /api/risks/generate, CSV export, executive summary
  const apiDbPath = path.join(tmpDir, 'api.db');
  const testPort = '3199';
  const baseUrl = `http://127.0.0.1:${testPort}`;
  const srv = spawn('node', ['server.mjs'], {
    env: {
      ...process.env,
      PORT: testPort,
      HOST: '127.0.0.1',
      SQLITE_PATH: apiDbPath,
      AI_PROVIDER: 'builtin',
    },
    stdio: 'ignore',
  });

  try {
    // Wait for server readiness
    let ready = false;
    for (let i = 0; i < 20; i++) {
      try {
        const res = await fetch(`${baseUrl}/api/health`);
        if (res.ok) { ready = true; break; }
      } catch { /* wait */ }
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.ok(ready, 'Expected test server to start and respond on /api/health');

    // GET /api/risks
    const listRes = await fetch(`${baseUrl}/api/risks`);
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.ok(Array.isArray(listData.risks) && listData.risks.length >= 7, 'Expected seeded risks from GET /api/risks');

    // POST /api/risks
    const createRes = await fetch(`${baseUrl}/api/risks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'Smoke Test Unencrypted S3 Staging Bucket',
        category: 'Data Privacy / PII',
        asset: 'staging-exports-bucket',
        framework: 'ISO 27001',
        inherentLikelihood: 4,
        inherentImpact: 5,
        residualLikelihood: 2,
        residualImpact: 3,
        treatment: 'Mitigate',
        owner: 'Cloud Security',
        status: 'Open',
      }),
    });
    assert.equal(createRes.status, 201);
    const { risk: created } = await createRes.json();
    assert.match(created.id, /^RSK-\d{3,}$/, 'Expected RSK-xxx ID format');
    assert.equal(created.framework, 'ISO 27001');
    assert.ok(Array.isArray(created.frameworkControls) && created.frameworkControls.length > 0, 'Expected auto-mapped ISO 27001 controls');

    // PATCH /api/risks/:id
    const patchRes = await fetch(`${baseUrl}/api/risks/${created.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'In Progress', residualLikelihood: 1, residualImpact: 2 }),
    });
    assert.equal(patchRes.status, 200);
    const { risk: patched } = await patchRes.json();
    assert.equal(patched.status, 'In Progress');
    assert.equal(patched.residualLikelihood, 1);
    assert.ok(patched.residualScore < created.residualScore, 'Expected residual score to decrease after lowering L/I');

    // DELETE /api/risks/:id
    const delRes = await fetch(`${baseUrl}/api/risks/${created.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
    const afterDelRes = await fetch(`${baseUrl}/api/risks/${created.id}`);
    assert.equal(afterDelRes.status, 404, 'Expected 404 after deleting risk');

    // POST /api/risks/generate (specific unmapped high-severity finding ALT-2006)
    const genRes = await fetch(`${baseUrl}/api/risks/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ findingId: 'ALT-2006', framework: 'Both' }),
    });
    assert.equal(genRes.status, 200);
    const genData = await genRes.json();
    assert.equal(genData.generated.length, 1, 'Expected 1 AI-drafted risk from unmapped ALT-2006');
    assert.equal(genData.generated[0].status, 'Pending Review');
    assert.equal(genData.generated[0].aiGenerated, true);
    assert.equal(genData.generated[0].sourceFindingId, 'ALT-2006');
    assert.ok(genData.generated[0].frameworkControls.length >= 2, 'Expected mapped ISO/NIST controls');

    // Duplicate protection check on second generate call for same findingId
    const dupRes = await fetch(`${baseUrl}/api/risks/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ findingId: 'ALT-2006', framework: 'Both' }),
    });
    assert.equal(dupRes.status, 200);
    const dupData = await dupRes.json();
    assert.equal(dupData.generated.length, 0, 'Expected duplicate protection to skip already mapped finding');
    assert.equal(dupData.skipped.length, 1, 'Expected 1 skipped duplicate entry');

    // GET /api/risks/export/csv
    const csvRes = await fetch(`${baseUrl}/api/risks/export/csv`);
    assert.equal(csvRes.status, 200);
    assert.ok((csvRes.headers.get('content-type') || '').includes('text/csv'), 'Expected text/csv content-type');
    const csvText = await csvRes.text();
    for (const col of ['ID', 'Framework', 'FrameworkControls', 'InherentScore', 'ResidualScore', 'Treatment', 'Status', 'AIGenerated']) {
      assert.ok(csvText.split('\n')[0].includes(col), `Expected CSV header to include ${col}`);
    }
    assert.ok(csvText.includes('ALT-2006'), 'Expected generated risk referencing ALT-2006 inside CSV export');

    // POST /api/risks/executive-summary
    const execRes = await fetch(`${baseUrl}/api/risks/executive-summary`, { method: 'POST' });
    assert.equal(execRes.status, 200);
    const execData = await execRes.json();
    assert.ok(execData.markdown.includes('Heatmap Distribution'), 'Expected heatmap distribution section in Executive Summary');
    assert.ok(execData.metrics && execData.metrics.heatmapZones, 'Expected structured metrics & heatmapZones');
  } finally {
    srv.kill();
    await new Promise((r) => setTimeout(r, 250));
  }

  console.log('✅ All SentinelAI smoke tests passed (engines, SQLite, migration, CRUD, AI generate, CSV & executive summary)!');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
