# SentinelAI — Complete Technical Documentation

**Version:** `2.0.0`  
**Runtime:** Node.js `>= 22.5.0` (tested on `v24.15.0`, built-in `node:sqlite`, zero external npm dependencies)  
**Default URL:** `http://127.0.0.1:3000`

---

## Table of Contents

1. [Overview](#1-overview)
2. [System Architecture](#2-system-architecture)
3. [Project Structure](#3-project-structure)
4. [Core Subsystems](#4-core-subsystems)
   - [4.1 Risk Assessment & Scoring Engine](#41-risk-assessment--scoring-engine)
   - [4.2 Multi-Layer Risk Detection System](#42-multi-layer-risk-detection-system)
   - [4.3 Autonomous Tool-Calling AI Agent](#43-autonomous-tool-calling-ai-agent)
   - [4.4 Persistent Data Store](#44-persistent-data-store)
   - [4.5 HTTP Server & Real-Time SSE Stream](#45-http-server--real-time-sse-stream)
5. [REST & SSE API Reference](#5-rest--sse-api-reference)
6. [Frontend Architecture & Views](#6-frontend-architecture--views)
7. [Configuration & Environment Variables](#7-configuration--environment-variables)
8. [Security Design & Production Hardening](#8-security-design--production-hardening)
9. [Running, Testing & Verification](#9-running-testing--verification)
10. [Extension Guide & Roadmap](#10-extension-guide--roadmap)

---

## 1. Overview

**SentinelAI** is a self-contained, full-stack web application that unifies three operational capabilities into a single Security Operations Center (SOC) interface:

1. **Risk Assessment Bot** — Evaluates structured risk scenarios across five enterprise domains, computes inherent and residual scores (`0–100`), identifies risk drivers, recommends prioritized mitigations (`P0`/`P1`/`P2`), maps relevant compliance frameworks, and persists records in a searchable Risk Register.
2. **Risk Detection System** — Analyzes raw text, server logs, emails, source code, IAM policies, and JSON transaction batches using signature rules, Luhn credit card verification, IP burst velocity heuristics, and robust statistical outlier detection (`median/MAD z-score`). Supports a live Server-Sent Events (SSE) telemetry monitor, dynamic custom regex rules, and alert triage workflows.
3. **Integrated Tool-Calling AI Agent** — Operates as both a dedicated **AI Agent Hub** and a quick-access slide-out **Copilot Drawer**. The agent does not merely generate text; it invokes **9 live backend tools** to inspect posture, scan payloads, create risk assessments, update statuses, triage/escalate alerts, add custom rules, and compile executive Markdown reports. It works **100% offline** via the Built-in Sentinel Engine and optionally integrates with **Google Gemini API** or any **OpenAI-compatible API** with native function calling.

---

## 2. System Architecture

SentinelAI uses a single-process Node.js architecture serving both the static ES-module SPA frontend and the REST/SSE API.

```mermaid
flowchart LR
    subgraph Browser["Frontend SPA (public/)"]
        UI["6 Views + Copilot Drawer"]
        API_C["api.js (REST Client)"]
        SSE_C["EventSource (/api/stream)"]
        SVG["charts.js (Pure SVG)"]
    end

    subgraph Server["Node.js Server (server.mjs)"]
        HTTP["HTTP Router & Static Guard"]
        SSE_S["SSE Broadcaster & Live Monitor"]
        SCORER["scorer.mjs (Scoring & Control Map)"]
        DET["detector.mjs (Detection Engine)"]
        AGENT["agent.mjs (AI Agent & Risk Drafter)"]
        STORE["store.mjs (node:sqlite Store)"]
    end

    subgraph External["Optional External LLMs"]
        GEM["Google Gemini API"]
        OAI["OpenAI-Compatible API"]
    end

    DB[("data/sentinelai.db")]
    LEGACY[("data/state.json (auto-migrated)")]

    UI --> API_C --> HTTP
    SSE_S --> SSE_C --> UI
    UI --> SVG

    HTTP --> SCORER
    HTTP --> DET
    HTTP --> AGENT
    HTTP --> STORE
    SSE_S --> DET
    SSE_S --> STORE

    AGENT --> SCORER
    AGENT --> DET
    AGENT --> STORE
    AGENT -. "optional" .-> GEM
    AGENT -. "optional" .-> OAI

    STORE <--> DB
    LEGACY -. "first-run migration" .-> STORE
```

### AI Agent Tool-Calling Flow

```mermaid
sequenceDiagram
    participant U as User (Hub or Drawer)
    participant S as POST /api/agent/chat
    participant A as server/agent.mjs
    participant LLM as Built-in / Gemini / OpenAI
    participant T as executeTool()
    participant D as store.mjs (data/sentinelai.db)

    U->>S: { message }
    S->>A: runAgentTurn(message)
    A->>D: Save user message to chatHistory
    A->>LLM: Send prompt + tool schemas (+ recent history)
    loop Up to 5 reasoning steps (live LLM)
        LLM-->>A: Tool call request (e.g., scan_content, create_risk_assessment)
        A->>T: Execute tool against live backend
        T->>D: Read/mutate state & log agent action
        T-->>A: Structured JSON tool output
        A-->>LLM: Return tool result
    end
    LLM-->>A: Final Markdown response
    A->>D: Save assistant message + toolTrace
    A-->>S: Reply + updated state snapshots
    S-->>U: Render Markdown, trace pills & live KPIs
```

---

## 3. Project Structure

```text
risk assessment and risk detection/
├── server.mjs               # Zero-dependency Node.js HTTP/SSE server & API router
├── package.json             # Scripts (start, dev, test) and Node engine requirement
├── .env.example             # Optional environment variables template
├── README.md                # Quick-start overview & UI highlights
├── DOCUMENTATION.md         # Full technical documentation (this file)
├── server/
│   ├── env.mjs              # Zero-dependency .env auto-loader
│   ├── scorer.mjs           # Risk scoring, ISO 27001 / NIST CSF control map & matrix helpers
│   ├── detector.mjs         # Multi-layer threat, PII, secret, phishing, IAM & z-score engine
│   ├── store.mjs            # SQLite store (node:sqlite) with auto-migration & seeded state
│   └── agent.mjs            # 9-tool AI agent, Risk Register drafter & Executive Summary
├── public/
│   ├── index.html           # App shell, fonts, blinking cursor, ticker bar, drawer & modal
│   ├── styles.css           # Cyber-Ops / Hacker Terminal HUD theme + @media print PDF layout
│   └── js/
│       ├── api.js           # Thin fetch() wrapper for all backend REST endpoints
│       ├── charts.js        # Neon SVG Risk Gauge, Trend Chart & Tactical 5×5 Threat Matrix
│       └── app.js           # SPA router, Risk Register UI, live ticker, decode loader & Ask Gemini
├── tests/
│   └── smoke.mjs            # Automated unit, SQLite, migration & REST API smoke tests
├── screenshots/             # Portfolio screenshot placeholders (.gitkeep)
└── data/
    └── sentinelai.db        # Auto-created SQLite database (migrated from state.json if present)
```

---

## 4. Core Subsystems

### 4.1 Risk Assessment & Scoring Engine

**File:** `server/scorer.mjs`

#### Supported Domains
- `Cybersecurity`
- `Financial / Fraud`
- `Data Privacy / PII`
- `Compliance / Legal`
- `Operational / Supply Chain`

If a domain is omitted or unrecognized, `inferDomain()` inspects the title and description via keyword heuristics (falling back to `Cybersecurity`).

#### Scoring Formulas

Inputs:
- `likelihood`: integer clamped to `1..5`
- `impact`: integer clamped to `1..5`
- `exposure`: one of `internal` (`0.85`), `partner` (`1.00`), `external` (`1.15`), `public` (`1.25`)
- `controlLevel`: one of `none` (`0.00`), `basic` (`0.18`), `managed` (`0.35`), `strong` (`0.52`), `optimized` (`0.65`)
- `controls`: free-text description of safeguards in place

Inherent risk score (`5..100`):

$$\text{inherentScore} = \text{clamp}\left(\text{round}\left(\frac{\text{likelihood} \times \text{impact}}{25} \times 82 \times M_{\text{exposure}} + 8\right), 5, 100\right)$$

Keyword control bonus (added to base control effectiveness, total capped at `72%`):
- `+0.04` if `controls` mentions `mfa`, `2fa`, `zero-trust`, or `sso`
- `+0.04` if `controls` mentions `encrypt`, `kms`, `aes`, or `tls`
- `+0.04` if `controls` mentions `waf`, `siem`, `edr`, `dlp`, or `rate-limit`
- `+0.03` if `controls` mentions `backup`, `failover`, `multi-region`, or `audit`

Residual risk score (`5..100`):

$$\text{residualScore} = \text{clamp}\left(\text{round}\left(\text{inherentScore} \times (1 - \text{effectiveControlPct})\right), 5, 100\right)$$

#### Risk Tiers & Colors

| Score Range | Tier | Accent Color |
| --- | --- | --- |
| `80–100` | `Critical` | `#ef4444` (Red) |
| `60–79` | `High` | `#f97316` (Orange) |
| `35–59` | `Medium` | `#f59e0b` (Amber) |
| `0–34` | `Low` | `#10b981` (Emerald) |

#### Automated Enrichment
Each assessment automatically generates:
- **Summary** — Narrative comparing inherent vs. residual score and control reduction percentage.
- **Key Risk Drivers** — Up to 5 contextual bullets based on score inputs and text cues (e.g., wildcard/root/0.0.0.0 mentions, unpatched/legacy/CVE references, missing controls).
- **Prioritized Mitigations (`M1..M4`)** — Domain-specific `P0`/`P1`/`P2` actions with effort rating (`Low`/`Medium`/`High`), `reductionPct`, and `estimatedNewScore`.
- **Compliance Alignment** — Maps domain to relevant standards (`NIST CSF`, `ISO 27001`, `SOC 2`, `OWASP Top 10`, `PCI-DSS v4.0`, `SOX ITGC`, `GDPR`, `CCPA/CPRA`, `ISO 22301`, `NIST 800-53`).

#### Built-in Scenario Templates (`ASSESSMENT_TEMPLATES`)
1. Public Cloud Storage Exposure (`tpl-cloud-bucket`)
2. Suspicious Off-Hours Wire Transfer (`tpl-wire-fraud`)
3. Unpatched Public API Gateway (`tpl-api-gateway`)
4. Third-Party SaaS Vendor Incident (`tpl-vendor-breach`)
5. Unlogged AI Prompt / PII Governance Gap (`tpl-ai-audit`)

---

### 4.2 Multi-Layer Risk Detection System

**File:** `server/detector.mjs`

`scanContent(content, { source, rules, sensitivity })` runs four independent detection layers and normalizes the combined findings into a `0–99` composite risk score.

#### Layer 1 — Built-in Signature & Regex Rules (9 rules)

| Rule ID | Name | Category | Severity | Weight | Tag |
| --- | --- | --- | --- | ---: | --- |
| `RULE-SQLI-01` | SQL Injection Pattern | Cybersecurity | Critical | 42 | `OWASP A03 / CWE-89` |
| `RULE-XSS-02` | Cross-Site Scripting (XSS) | Cybersecurity | High | 32 | `OWASP A03 / CWE-79` |
| `RULE-CMDI-03` | Command / Path Traversal Injection | Cybersecurity | Critical | 40 | `OWASP A01 / CWE-78` |
| `RULE-AUTH-04` | Brute-Force / Auth Failure Signal | Cybersecurity | High | 26 | `MITRE T1110` |
| `RULE-SEC-05` | Exposed API Key / Secret Token | Data Privacy / PII | Critical | 45 | `CWE-798 / Secret Leak` |
| `RULE-PII-06` | Unredacted PII (SSN / Email / Phone) | Data Privacy / PII | High | 28 | `GDPR Art. 32 / PII` |
| `RULE-PHISH-07` | Phishing & Social Engineering Cues | Cybersecurity | High | 30 | `MITRE T1566` |
| `RULE-IAM-08` | Cloud / IAM Misconfiguration | Compliance / Legal | Critical | 38 | `CIS Benchmark / IAM` |
| `RULE-FRAUD-09` | Suspicious Financial / Fraud Keyword | Financial / Fraud | High | 26 | `AML / Fraud Heuristic` |

- Up to **4 matches per line** are captured per rule (capped at **6 evidence snippets** stored per finding).
- Repeated hits of the same rule scale smoothly with diminishing weight: `1 + min(matches - 1, 5) × 0.14`.
- **Automatic Redaction**: matches from `RULE-SEC-05` (secrets) and `RULE-PII-06` (PII) are masked as `first6••••last4` (or `first2***` for short values) before being returned or stored.
- Users can toggle any rule on/off and add or delete custom regex rules at runtime.

#### Layer 2 — Payment Card Luhn Check (`RULE-PCI-LUHN`)
Scans 13–16 digit candidate numbers and verifies the **Luhn checksum** before raising a `Critical` `PCI-DSS v4.0 Req 3` finding. Matched card numbers are redacted as `CARD-XXXX••••XXXX`.

#### Layer 3 — Source IP Burst Velocity (`RULE-VEL-IP`)
Counts warning/failure/error/alert lines (`fail`, `denied`, `401`, `403`, `error`, `alert`, `warn`) per external IPv4 address (skipping `10.*` and `127.*`). Four or more occurrences in one batch raise a `High` (`Critical` at ≥ 6) burst anomaly finding.

#### Layer 4 — Statistical JSON Anomaly Detection (`RULE-STAT-Z`)
When input is a JSON array (or object containing `.transactions` or `.events`) with at least 4 numeric entries (`amount`, `value`, `latency`, or `cost`), it computes the **median** and **Median Absolute Deviation (MAD)** so extreme outliers do not mask themselves:

$$z_{\text{robust}} = \left|\frac{0.6745 \times (x - \text{median})}{\max(\text{MAD},\; 0.15 \times \text{median},\; 1)}\right|$$

Flags rows meeting any of:
- `robustZ >= 3.2` (extreme numeric outlier)
- `off-hours (00:00–04:59)` combined with `device === "new"` or `"unknown"`
- Structuring range: `$9,500 <= amount < $10,000` (just under reporting thresholds)

#### Composite Score Saturation Curve
To keep scores bounded and intuitive when multiple rules fire simultaneously:

$$\text{riskScore} = \begin{cases} 4 & \text{if } \text{rawScore} = 0 \\ \text{clamp}\left(\text{round}\left(100 \times (1 - e^{-\text{rawScore}/62})\right), 8, 99\right) & \text{otherwise} \end{cases}$$

#### Built-in Sample Payloads (`SAMPLE_PAYLOADS`)
1. `sample-sqli` — SQLi & Brute-Force Server Log (`edge-api-prod-01.log`)
2. `sample-fraud` — Fraudulent Transaction Batch JSON (`treasury-tx-batch.json`)
3. `sample-secret` — Leaked Secrets & Customer PII (`support-debug-dump.txt`)
4. `sample-phish` — Phishing Email Intercept (`mail-gateway-quarantine.eml`)
5. `sample-iam` — Over-Permissive IAM & Bucket Policy (`terraform-iam-policy.json`)

---

### 4.3 Autonomous Tool-Calling AI Agent

**File:** `server/agent.mjs`

#### Registered Tools (`TOOL_DEFS` — 9 tools)

| Tool Name | Required Args | Optional Args | Effect |
| --- | --- | --- | --- |
| `get_risk_summary` | — | — | Computes live risk index, domain/tier breakdown, top risks & active alerts. |
| `list_risks` | — | `domain`, `tier`, `status` | Queries up to 12 matching Risk Register records. |
| `create_risk_assessment` | `title` | `asset`, `domain`, `likelihood`, `impact`, `exposure`, `controlLevel`, `description`, `controls` | Scores and persists a new risk assessment (`source: "AI Agent"`). |
| `update_risk_status` | `riskId`, `status` | — | Updates risk status to `Open`, `Mitigating`, `Accepted`, or `Resolved`. |
| `scan_content` | `content` | `source`, `createAlert` | Runs the Detection Engine; auto-creates alert if score ≥ 35 (unless `createAlert: false`). |
| `list_alerts` | — | `severity`, `status` | Returns up to 10 matching detection alerts. |
| `triage_alert` | `alertId`, `action` | — | Performs `acknowledge`, `resolve`, or `escalate` (creates linked Risk Register entry). |
| `add_detection_rule` | `name`, `pattern` | `severity`, `category` | Validates regex and adds a live custom detection rule. |
| `generate_report` | — | — | Compiles a full executive Markdown risk posture report (`buildExecutiveReport()`). |

Every tool execution is recorded via `store.logAgentAction()` and surfaced in both the message's `toolTrace` badges and the Execution Trace Log.

#### Dual-Mode AI Providers

1. **Built-in Sentinel Engine (`builtin` — default, offline, zero API key)**
   Intent router in `runBuiltinSentinelAgent()` matches natural language across 8 workflows in priority order:
   1. Executive report generation (`report`, `board report`, `executive summary`)
   2. Dynamic rule creation (`add/create rule ... pattern/regex ...`)
   3. Alert triage by ID (`ALT-XXXX` + `escalate`/`acknowledge`/`resolve`)
   4. Risk status update by ID (`RSK-XXXX` + status keyword)
   5. Content scanning (explicit `scan:`/`detect:`/`analyze:` or auto-detected payload signature)
   6. New risk assessment creation (`assess`, `create risk`, `evaluate risk`)
   7. Alert filtering & listing (`alert`, `incident`, `threat`, `triage`)
   8. Default portfolio posture summary + filtered risk listing

2. **Google Gemini API (`gemini`)**
   Calls `POST https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` with native `function_declarations`, runs up to **5 tool-calling turns**, and uses `gemini-3.5-flash-lite` by default.

3. **OpenAI-Compatible API (`openai`)**
   Calls `POST {openaiBaseUrl}/chat/completions` with native `tools` (`tool_choice: "auto"`), runs up to **5 tool-calling turns**, and supports any OpenAI-compatible provider (OpenAI, LiteLLM, vLLM, Ollama proxy, etc.).

4. **Automatic Fallback**
   If a live provider is selected without a key or the upstream HTTP call throws an error, the agent seamlessly falls back to the **Built-in Sentinel Engine** and appends a clear diagnostic note to the reply.

---

### 4.4 Persistent SQLite Data Store

**File:** `server/store.mjs`  
**Database on disk:** `data/sentinelai.db` (configurable via `SQLITE_PATH`)  
**Engine:** Node.js built-in `node:sqlite` (`DatabaseSync`, WAL mode enabled, foreign keys on)

- **Relational tables:** `risks`, `alerts`, `scans`, `rules`, `trend`, `agent_logs`, `chat_history`, and `meta` (stores schema version, settings, and ID sequence counters).
- **Automatic legacy migration:** On first boot when the SQLite database is empty, if `data/state.json` exists, all risks, alerts, scans, rules, trend points, agent logs, chat history, settings, and counters are automatically migrated into SQLite inside a transaction. Legacy statuses are normalized (`Mitigating` → `In Progress`, `Resolved` → `Mitigated`).
- **Fresh demo seeding:** If both SQLite and `data/state.json` are absent (or on `POST /api/reset`), populates **7 realistic risks** (`RSK-001`..`RSK-007`, including an AI-drafted `Pending Review` item), **6 detection alerts** (`ALT-2001`..`ALT-2006`), **9 built-in rules**, **7 trend points**, **2 agent logs**, and a welcome assistant message.
- **Transactional writes:** Every `store.save()` commits inside `BEGIN TRANSACTION ... COMMIT` (with `ROLLBACK` on failure) for consistency.
- **Retention caps:** Up to `150` alerts, `50` scan records, `100` agent action logs, and `80` chat messages.
- **API key isolation:** `geminiApiKey` and `openaiApiKey` live **only in process memory** (`store.runtimeKeys`) and environment variables; they are **never written to SQLite** and never returned raw by `/api/settings` or `/api/bootstrap` (only boolean flags `hasGeminiKey` and `hasOpenaiKey`).

#### AI Risk Register Automation (`server/agent.mjs`)
- **`generateRisksFromFindings({ findingId, framework })`:** Accepts a specific alert/finding ID or scans unmapped High/Critical alerts (`severity IN ('Critical','High')` or `riskScore >= 60`).
  - Deduplicates against existing open risks via `sourceFindingId` match and title/asset keyword overlap.
  - Reuses the configured live AI provider (`gemini` or `openai`) to draft strict JSON aligned to `ISO 27001`, `NIST CSF`, or `Both`.
  - Falls back cleanly to a smart deterministic rule-based drafter using `detector.mjs` tags and `scorer.mjs` `mapFrameworkControls()` when no API key is configured or the live call fails.
  - Saves all drafted items with `status: 'Pending Review'`, `aiGenerated: true`, and `aiRationale` for human review.
- **`generateExecutiveSummary()`:** Compiles live top risks, 5×5 heatmap zone counts, unique mapped framework controls, status counts, and prioritized P0/P1 remediation actions in structured JSON + Markdown (uses live AI narrative when configured, deterministic Markdown offline).

#### Overall Risk Index Formula (`getSummary()`)
Computed over all active (non-`Mitigated`, non-`Accepted`) risks:

$$\text{riskIndex} = \text{clamp}\left(\text{round}\left(0.65 \times \text{avg}(\text{top 4 residual scores}) + 0.35 \times \text{avg}(\text{all active residual scores}) + \min(1.5 \times \text{activeAlerts},\; 10)\right), 5, 99\right)$$

If zero active risks remain, the baseline index is `12`.

---

### 4.5 HTTP Server & Real-Time SSE Stream

**File:** `server.mjs`

- Built with Node's native `http`, `fs`, `path`, and `crypto` modules.
- **JSON body limit:** `1,500,000` bytes (`~1.5 MB`).
- **Static file guard:** Resolves paths against `PUBLIC_DIR` and returns `403 Forbidden` on path-traversal attempts.
- **Live Monitor Simulator:** When started, emits a synthetic event every `4,500 ms`, scans it through the active rule set, broadcasts `telemetry` over SSE, creates alerts when score ≥ `35`, and **auto-escalates** alerts into the Risk Register when score ≥ `autoEscalateThreshold` (default `88`).

#### SSE Events (`GET /api/stream`)

| Event Name | Payload | Trigger |
| --- | --- | --- |
| `connected` | `{ monitorRunning, timestamp }` | Immediately on SSE open |
| `monitor` | `{ running }` | Live monitor toggled on/off |
| `telemetry` | `{ timestamp, source, line, riskScore, riskTier, flagged, alertId }` | Every 4.5s while monitor is active |
| `alert` | `{ alert, summary }` | When monitor flags a threat (`score >= 35`) |
| `state_update` | `{ summary, alert? }` | After CRUD, scan, triage, or agent turn |

---

## 5. REST & SSE API Reference

All endpoints accept and return `application/json` (except CSV download and SSE).

### System & Bootstrap

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check (`{ ok, service, monitorRunning, timestamp }`) |
| `GET` | `/api/bootstrap` | Full initial SPA payload (summary, risks, alerts, rules, scans, logs, chat, safe settings, domains, templates, samples) |
| `GET` | `/api/summary` | Live computed portfolio summary & heatmap |
| `GET` | `/api/stream` | Server-Sent Events real-time stream |
| `POST` | `/api/reset` | Stops monitor and resets `data/sentinelai.db` to seeded defaults |

### Risks & AI Risk Register

| Method | Path | Request Body / Query | Description |
| --- | --- | --- | --- |
| `GET` | `/api/risks` | `?status=&framework=&severity=&search=` | List/filter Risk Register entries + summary |
| `GET` | `/api/risks/:id` | — | Fetch a single risk entry by ID |
| `POST` | `/api/risks/preview` | Risk fields | Compute score, drivers, mitigations & compliance without saving |
| `POST` | `/api/risks` | Full Risk Register fields | Score and persist a new risk in SQLite (`201 Created`) |
| `PATCH` | `/api/risks/:id` | Any Risk Register field(s) | Update fields, recalculate inherent/residual scores & tiers |
| `DELETE` | `/api/risks/:id` | — | Delete/dismiss risk by ID (e.g., `RSK-001`) |
| `POST` | `/api/risks/generate` | `{ findingId?, framework? }` | Draft AI risks (`Pending Review`) for a finding or unmapped High/Critical alerts with deduplication (`ISO 27001` / `NIST CSF` / `Both`) |
| `GET` | `/api/risks/export/csv` | — | Download full Risk Register schema as CSV |
| `POST` | `/api/risks/executive-summary` | — | Generate structured Executive Summary (metrics, heatmap zones, priorities, Markdown) |

### Detection Scanner, Alerts & Rules

| Method | Path | Request Body | Description |
| --- | --- | --- | --- |
| `POST` | `/api/scan` | `{ content, source?, createAlert? }` | Scan content; returns `{ scan, alert, summary }` |
| `POST` | `/api/scan/gemini` | `{ content }` | Quick Gemini **Safe / Scam** verdict with short reason |
| `GET` | `/api/alerts` | — | List all detection alerts |
| `POST` | `/api/alerts/:id/acknowledge` | — | Mark alert `Acknowledged` |
| `POST` | `/api/alerts/:id/resolve` | — | Mark alert `Resolved` |
| `POST` | `/api/alerts/:id/escalate` | — | Mark alert `Escalated` and create linked Risk Register entry |
| `GET` | `/api/rules` | — | List built-in and custom detection rules |
| `POST` | `/api/rules` | `{ name, pattern, severity?, category? }` | Validate regex and add custom rule (`201 Created`) |
| `PATCH` | `/api/rules/:id` | `{ enabled?, severity? }` | Toggle rule or change severity |
| `DELETE` | `/api/rules/:id` | — | Delete custom rule (built-in rules return `400`) |
| `POST` | `/api/monitor/toggle` | `{ running? }` | Start or stop the live telemetry stream |

### AI Agent, Reports, Exports & Settings

| Method | Path | Request Body | Description |
| --- | --- | --- | --- |
| `POST` | `/api/agent/chat` | `{ message }` | Execute autonomous tool-calling agent turn |
| `DELETE` | `/api/agent/chat` | — | Clear chat history back to welcome message |
| `GET` | `/api/report` | — | Return executive report `{ markdown }` |
| `GET` | `/api/export/risks.csv` | — | Download Risk Register as CSV |
| `GET` | `/api/export/risks.json` | — | Download Risk Register as JSON |
| `GET` | `/api/settings` | — | Return settings with boolean API key flags |
| `PATCH` | `/api/settings` | `{ aiProvider?, geminiModel?, geminiApiKey?, openaiBaseUrl?, openaiModel?, openaiApiKey?, sensitivity?, autoEscalateThreshold?, clearKeys? }` | Update configuration & in-memory API keys |

---

## 6. Frontend Architecture, Cyber-Ops Theme & Views

- **Zero Build Step:** Pure HTML5, CSS custom properties, and native ES Modules (`<script type="module" src="/js/app.js">`). Loads `JetBrains Mono` and `Inter` from Google Fonts with crisp local monospace/sans fallbacks for offline use.
- **Cyber-Ops / Hacker Terminal Design System (`public/styles.css`):**
  - Deep void background (`#05080f`) with a faint `38px` cyan cyber grid and ultra-low-opacity `pointer-events: none` CRT scanline overlay (`body::after`).
  - Neon palette: Terminal Green (`#00ff9c`), Electric Cyan (`#00e5ff`), Alert Crimson (`#ff2a5f`), High Orange (`#ff6b2b`), and Amber (`#ffb000`).
  - Sharp glassmorphic panels, `1px` neon hover borders, and tactical corner brackets (`.hud-card` / `.score-hero`).
  - Blinking terminal cursor (`_`) on the brand header, pulsing `LIVE TELEMETRY` pill, glowing range sliders and chips, and stepped terminal decode loaders (`renderDecodeLoader()`).
  - Print-safe `@media print` stylesheet hides the CRT overlay, grid, sidebar, and ticker for crisp white-paper Executive Summary PDF exports.
- **XSS Safety:** All dynamic strings pass through `esc()`. The built-in Markdown renderer (`renderMd()`) escapes HTML **before** transforming headings, bold/italic, inline code, lists, blockquotes, and tables.
- **Visualizations (`public/js/charts.js`):**
  - `renderRiskGauge(score, size)` — 270° radial arc gauge with neon tick marks, SVG glow filter, and animated stroke offset
  - `renderTrendChart(points)` — Combined neon SVG line/area chart (risk index) + cyan-outlined bar chart (daily alert count)
  - `computeRiskHeatmap(risks, mode)` — Computes live 5×5 matrix from Risk Register items (`residual` or `inherent`)
  - `renderHeatmap(heatmap, options)` — Tactical 5×5 Threat Matrix with glowing neon cells, hot-zone borders, monospace coordinates (`L5I5` … `L1I1`), selected cell highlight, and click-to-filter
- **Live System Log Ticker (`#sys-ticker`):** Docked collapsible bar at the bottom of the workspace powered by `pushSysLog()` streaming timestamped `[DB]`, `[AI-AGENT]`, `[SCAN]`, `[GEMINI]`, `[TELEMETRY]`, and `[ALERT]` entries.

### Views
1. **Command Center (`dashboard`)** — KPIs, 7-day trend, posture gauge + domain bars, top exposures, 5×5 heatmap, recent alerts, and live SSE telemetry console.
2. **Risk Assessment Bot (`assess`)** — Scenario template chips, interactive slider/select intake form, and live-updating assessment preview panel.
3. **Risk Detection System (`detect`)** — Three sub-tabs:
   - *Payload & Log Scanner* (presets + file upload, **Ask Gemini** Safe/Scam check, and **Promote to Risk** on individual findings)
   - *Detection Alerts* (acknowledge/resolve/escalate, **Promote to Risk**, and Ask AI buttons)
   - *Detection Rules* (add custom regex rule, toggle switches, delete custom rules)
4. **AI Risk Register (`register`)** — Live 5×5 **Residual / Inherent** heatmap, status/framework coverage cards, **Pending Review** approval banner, framework selector + **Auto-Generate Risks with AI** button, filterable table (search, status, framework, severity, heatmap cell), inline status dropdown, full Edit/Create modal, one-click **Approve / Edit / Dismiss** for AI drafts, **Export CSV**, and print-ready **Executive Summary** modal (`.md` download & PDF print layout).
5. **AI Agent Hub (`agent`)** — Full chat workspace, quick playbook chips, registered 9-tool reference panel, and live Execution Trace Log.
6. **Settings & API (`settings`)** — Provider selector, Gemini/OpenAI settings, sensitivity (`0.5–2.0`), auto-escalation threshold (`50–99`), exports, and demo reset confirmation modal.
7. **Quick Copilot Drawer** — Accessible from any view via **Ask AI Agent** or any contextual **AI** / **Ask AI** button.

---

## 7. Configuration & Environment Variables

See `.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP server port |
| `HOST` | `127.0.0.1` | Bind interface (localhost by default) |
| `SQLITE_PATH` | `data/sentinelai.db` | Optional override path for the SQLite database file |
| `AI_PROVIDER` | `builtin` | Active engine: `builtin`, `gemini`, or `openai` |
| `GEMINI_API_KEY` | `""` | Google Gemini API key (optional, stored in memory only) |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Gemini model name |
| `OPENAI_API_KEY` | `""` | OpenAI-compatible bearer token (optional, stored in memory only) |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible API base URL |
| `OPENAI_MODEL` | `gpt-4o-mini` | Model name for OpenAI-compatible endpoint |

> **Note:** `server/env.mjs` automatically loads `.env` at server startup (without overwriting already-set shell environment variables). You can also configure providers directly in the **Settings & API** UI.

---

## 8. Security Design & Production Hardening

### Built-in Protections
- Localhost-only default binding (`127.0.0.1`).
- Strict static path-traversal guard (`resolved.startsWith(PUBLIC_DIR + path.sep)`).
- Request body cap (`1.5 MB`).
- Automatic secret & PII redaction in detection evidence snippets.
- API keys stored strictly in process memory (`store.runtimeKeys`), never written to disk or echoed in API responses.
- HTML escaping across all UI renders and Markdown conversion.
- Regex validation via `new RegExp()` before registering custom detection rules.

### Hardening Needed Before Public / Production Deployment
- **Authentication & RBAC:** The app currently has no login/auth layer (intended for local/single-operator use). Place behind SSO/OAuth2 or reverse-proxy auth before exposing beyond `127.0.0.1`.
- **Database Backend:** Migrate from embedded single-file SQLite (`data/sentinelai.db`) to PostgreSQL / Cloud SQL / Firestore for multi-user horizontal scaling, RBAC audit trails, and larger retention.
- **Secret Management:** Store LLM keys in a secret manager (e.g., GCP Secret Manager) rather than manual UI entry.
- **ReDoS Protection:** Add execution timeouts or `re2` safe regex matching if untrusted users can author custom detection rules.
- **Real Telemetry Ingestion:** Connect real log pipelines (SIEM, Pub/Sub, Cloud Logging, webhook collectors) to `POST /api/scan` instead of the built-in synthetic stream simulator.
- **Rate Limiting & HTTPS:** Terminate TLS at a reverse proxy and add per-IP rate limiting to `/api/agent/chat` and `/api/scan`.

---

## 9. Running, Testing & Verification

### Start the Server
```powershell
npm start
```
For auto-reload during development:
```powershell
npm run dev
```
With a `.env` file (Node 20.6+):
```powershell
node --env-file=.env server.mjs
```

### Run Smoke Tests
```powershell
npm test
```
`tests/smoke.mjs` verifies:
- Critical and Low tier calculations in `computeRiskAssessment()`
- Mitigation and compliance enrichment output
- Detection accuracy across all 5 sample payloads (`sample-sqli`, `sample-fraud`, `sample-secret`, `sample-phish`, `sample-iam`)
- Automatic redaction of AWS keys and credit card PANs in evidence snippets
- Zero false positives on clean health-check log lines
- Fresh SQLite initialization (`node:sqlite`), table creation, and demo seeding
- Automatic migration from legacy `state.json` → SQLite with status normalization (`Mitigating` → `In Progress`, `Resolved` → `Mitigated`)
- Live HTTP API checks against an isolated temp SQLite DB: `GET/POST/PATCH/DELETE /api/risks`, `POST /api/risks/generate` + duplicate protection, `GET /api/risks/export/csv`, and `POST /api/risks/executive-summary`

### Troubleshooting
- **Port 3000 already in use:** Start on another port with `$env:PORT=3005; npm start` (PowerShell) or `PORT=3005 npm start` (bash).
- **Live LLM says "Fell back to Built-in Sentinel Engine":** Verify the API key, model name, outbound internet access, and base URL in **Settings & API**.
- **Reset corrupted or messy test data:** Use **Settings & API → Reset Data to Defaults** or delete `data/sentinelai.db` (plus `-wal` / `-shm` files if present) and restart the server.

---

## 10. Extension Guide & Roadmap

- **Add a new built-in detection rule:** Append an entry to `BUILTIN_RULES` in `server/detector.mjs` with a unique `id`, `pattern`, `severity`, `scoreWeight`, and `category`.
- **Add a new AI Agent tool:**
  1. Add its JSON schema to `TOOL_DEFS` in `server/agent.mjs`.
  2. Add a `case` handler in `executeTool()`.
  3. Add a brief preview line in `summarizeToolOutput()`.
  4. Optionally add a natural-language intent branch inside `runBuiltinSentinelAgent()`. (Gemini and OpenAI modes discover it automatically from `TOOL_DEFS`.)
- **Suggested future enhancements:** Webhook/Slack/Email alerting for Critical events, role-based user auth, MITRE ATT&CK matrix view, and real BigQuery/SIEM log connectors.
