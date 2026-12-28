# SentinelAI

A **zero-dependency, Cyber-Ops inspired** Risk Assessment, Threat Detection, and AI-Automated Risk Register platform built with Node.js ES modules, built-in SQLite, and vanilla JavaScript.  
Turn raw security logs, phishing messages, cloud misconfigurations, and transaction anomalies into **ISO 27001 / NIST CSF** mapped risks—with a live **5×5 Threat Matrix**, **CSV & PDF Executive Summary exports**, and optional **Gemini AI** automation.

---

## Key Features

- **Multi-Layer Risk Detection Engine** — Scans server logs, emails, source code, IAM policies, and JSON transaction batches for SQLi, XSS, command/path traversal, brute-force bursts, leaked API keys/JWTs (auto-redacted), PII & Luhn-verified cards, phishing lures, and robust `median/MAD z-score` fraud anomalies. Includes a one-click **Ask Gemini** Safe/Scam check on the scanner screen.
- **Structured Risk Scoring Engine** — Calculates inherent and residual risk scores (`0–100`) across 5 enterprise domains using Likelihood × Impact, exposure multipliers, and control maturity—complete with risk drivers, prioritized P0/P1/P2 mitigations, and compliance tags.
- **AI-Automated Risk Register (Manual Trigger)** — One-click **Auto-Generate Risks with AI** (or **Promote to Risk** from any finding/alert) drafts deduplicated risks in strict JSON with `Pending Review` human-in-the-loop **Approve / Edit / Dismiss** controls and a smart deterministic offline fallback.
- **ISO 27001 / NIST CSF Control Mapping** — Automatically aligns every risk to specific control IDs (e.g., `A.8.28`, `A.5.17`, `PR.PS-06`, `PR.DS-01`) with selectable framework filtering (`ISO 27001`, `NIST CSF`, or `Both`).
- **Live 5×5 Risk Heatmap (Threat Matrix)** — Interactive **Residual / Inherent** toggle with glowing neon cells, monospace coordinates (`L5I5` … `L1I1`), and click-to-filter integration across the Risk Register.
- **CSV & Executive Summary Exports** — Download the full Risk Register as CSV (`/api/risks/export/csv`) or generate a structured Executive Summary modal with `.md` download and clean white-paper **Print / Save as PDF** styling.
- **Built-in SQLite Storage** — Zero-config persistence via Node's native `node:sqlite` (`data/sentinelai.db`, WAL mode), with automatic one-time migration from legacy `data/state.json` and realistic demo seed data for fresh launches.
- **Cyber-Ops / Hacker Terminal UI** — Obsidian grid background, ultra-faint CRT scanlines, corner-bracket HUD cards, `JetBrains Mono` + `Inter`, blinking cursor, pulsing **`LIVE TELEMETRY`** SSE feed, decode loading states, and a collapsible **`SYSTEM LOG // LIVE FEED`** ticker.

---

## Tech Stack

- **Backend:** Node.js (`>= 22.5.0`, ES Modules `.mjs`, zero external npm dependencies)
- **Database:** SQLite via built-in `node:sqlite` (`DatabaseSync`, WAL mode)
- **Frontend:** Vanilla JavaScript (ES Modules), HTML5, CSS3, Pure SVG visualizations
- **Real-Time:** Server-Sent Events (SSE) live telemetry stream
- **AI Integration:** Google Gemini API (optional, plus OpenAI-compatible support & built-in offline engine)

---

## Screenshots

Drop your screenshots into the [`screenshots/`](screenshots/) folder to render them below:

| Command Center | AI Risk Register & 5×5 Heatmap |
| :---: | :---: |
| ![Command Center Dashboard](screenshots/dashboard.png) | ![AI Risk Register](screenshots/risk-register.png) |

| Threat Scanner & Ask Gemini | Executive Summary Report |
| :---: | :---: |
| ![Threat Detection Scanner](screenshots/scanner.png) | ![Executive Summary Report](screenshots/executive-summary.png) |

---

## Quick Start

Requires **Node.js 22.5+ / 24+**.

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/sentinel-ai-risk-platform.git
cd sentinel-ai-risk-platform

# 2. Optional: run npm install (no external packages required — zero dependencies)
npm install

# 3. Create your local environment file
cp .env.example .env      # PowerShell: Copy-Item .env.example .env

# 4. (Optional) Add your GEMINI_API_KEY and set AI_PROVIDER=gemini in .env
#    Works 100% offline with the built-in Sentinel engine if left blank.

# 5. Start the server
npm start
```

Open **http://127.0.0.1:3000** in your browser.

### Run Smoke Tests

```bash
npm test
```

Verifies risk scoring, threat detection across all 5 attack payloads, secret redaction, SQLite initialization, legacy `state.json` migration, `/api/risks` CRUD, `/api/risks/generate` deduplication, CSV export, and Executive Summary generation.

---

## Architecture Overview

```text
├── server.mjs           # HTTP + SSE server, static guard & REST API router
├── server/
│   ├── env.mjs          # Zero-dependency .env auto-loader
│   ├── detector.mjs     # Signature, PII (Luhn), secret, IAM, phishing & z-score engine
│   ├── scorer.mjs       # Scoring math, ISO 27001 / NIST CSF control mapping & matrix helpers
│   ├── store.mjs        # Built-in SQLite store (node:sqlite), migration & demo seeding
│   └── agent.mjs        # 9-tool AI agent, Risk Register drafter & Executive Summary builder
├── public/
│   ├── index.html       # SPA shell, terminal cursor & collapsible live log ticker
│   ├── styles.css       # Cyber-Ops / Hacker Terminal HUD theme + @media print PDF layout
│   └── js/
│       ├── api.js       # Lightweight REST API client
│       ├── charts.js    # Pure SVG gauge, trend chart & tactical 5×5 threat matrix
│       └── app.js       # Views, Risk Register filters/modals, SSE stream & Ask Gemini UI
├── tests/
│   └── smoke.mjs        # End-to-end automated unit, SQLite & REST API smoke tests
├── screenshots/         # Portfolio screenshot assets (.gitkeep included)
├── .env.example         # Environment variable template (safe placeholders only)
└── DOCUMENTATION.md     # Full technical guide, SQLite schema & REST/SSE API reference
```

For full API contracts, scoring formulas, SQLite schema details, and security hardening guidance, see [DOCUMENTATION.md](DOCUMENTATION.md).

---

## License

Released under the [MIT License](https://opensource.org/licenses/MIT).
