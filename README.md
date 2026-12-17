# SentinelAI — Application Security & Vulnerability Triage Platform

SentinelAI is a full-stack static application security analysis (SAST) platform that clones public GitHub repositories into isolated temporary workspaces, executes Semgrep security rules, maps findings to **OWASP Top 10:2021**, computes deterministic **0–100 triage risk scores**, supports **scan-over-scan regression comparisons**, generates grounded AI remediation guidance, persists scan history in **SQLite**, and exports structured **CSV** and **PDF** assessment reports.

## Key Features

- **Automated Repository Scanning:** Validates public GitHub repository URLs, performs a shallow clone (`--depth=1`) into an isolated temporary folder, runs Semgrep (`p/security-audit`), extracts bounded source code excerpts around flagged lines, and cleans up temporary directories in a `finally` block.
- **OWASP Top 10:2021 Classification:** Maps Semgrep metadata and CWE identifiers to OWASP Top 10:2021 categories (`A01:2021`–`A10:2021`) with interactive dashboard cards, category filtering, and finding badges.
- **Deterministic Risk Scoring (`0–100`):** Calculates per-finding and repository-level triage risk scores from normalized severity and OWASP/CWE context, surfaced as an automated prioritization aid rather than confirmed exploitability.
- **Scan-over-Scan Diff Comparison:** Compares the active scan against a previous saved scan of the same repository to highlight risk score deltas and new, fixed, or unchanged findings.
- **Grounded AI Security Assistant:** Explains root cause, security impact, and secure code patches grounded strictly in the Semgrep rule, OWASP/CWE metadata, and flagged source excerpt (with automatic fallback when `GEMINI_API_KEY` is not set).
- **SQLite Scan History & Reporting:** Stores scan summaries and findings locally in SQLite (`better-sqlite3`) to reopen or delete past scans without re-running Semgrep, plus CSV export and printable PDF reports.

## Tech Stack

- **Frontend:** React, TypeScript, Vite
- **Backend:** Node.js, Express, `simple-git`, `better-sqlite3`
- **Static Analysis & AI:** Semgrep CLI, Gemini REST API (with deterministic AST/rule context fallback)

## Getting Started

```bash
npm install
npx tsx server/index.ts   # Starts backend API on http://localhost:5000
npm run dev               # Starts Vite frontend on http://localhost:5173

``` 
## API Endpoints

- `GET /api/health` — Backend and SQLite health check
- `POST /api/scan` — Clones a public GitHub repo, runs Semgrep, maps OWASP Top 10:2021, calculates risk scores, and persists results
- `POST /api/explain` — Generates a grounded root-cause explanation and patch for a selected finding
- `GET /api/scans` & `GET /api/scans/:id` — Lists and retrieves saved scan history entries
- `DELETE /api/scans/:id` — Deletes a saved scan entry
---
**Built by Priyanka S** | [Live Demo](https://sentinelai-1q92.onrender.com) | [GitHub](https://github.com/05-priyanka)
