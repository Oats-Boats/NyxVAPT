# NyxVAPT

**Privacy-preserving, local-first web vulnerability assessment and penetration testing workbench**

Template-driven scanning · Visual attack surface · Evidence vault · Local LLM intelligence

> **Naming note**  
> The workbench was originally called **AegisVAPT** during early development. You may still see references to “Aegis” or `aegis_vapt` in the code, database filenames, and comments. These are historical remnants and do not affect functionality. The project is now known as **NyxVAPT**.

![NyxVAPT](docs/images/hero.png)

> All scanning, analysis, evidence capture, and reporting stay on your machine by default.  
> Zero telemetry. No external AI calls unless you explicitly enable a local Ollama instance.

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Tauri](https://img.shields.io/badge/Tauri-2.x-blue)](https://tauri.app)
[![Python](https://img.shields.io/badge/Python-3.11+-green)](https://www.python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688)](https://fastapi.tiangolo.com)
[![Ollama](https://img.shields.io/badge/Ollama-local-orange)](https://ollama.com)

## Highlights

- **Local-first architecture** — Tauri desktop shell + React UI + FastAPI backend + SQLite. Nothing leaves the machine unless you choose.
- **Template-driven check engine** — Built-in logic + extensible JSON templates for security headers (CSP quality, HSTS, framing, cookies), CORS, TLS/SNI, sensitive-file exposure, directory listing, and selected active probes.
- **Authenticated scanning** — Basic, bearer, cookie, and custom-header credentials.
- **Modern analyst interface** — Visual attack-surface graph, evidence vault (request/response + screenshots), live scan timeline, calculated risk score, and command palette (`Ctrl+K`).
- **Rich exports** — HTML, JSON, CSV, SARIF 2.1.0, and pure-Python PDF.
- **Automatic compliance mapping** — OWASP Top 10, PCI-DSS, and ISO 27001.
- **Local LLM assistance** — Optional Ollama integration for structured executive summaries and interactive chat over findings (grounded, with deterministic fallback).
- **Operational controls** — Passive-only mode, resumable scans, rate limiting, and a headless CLI suitable for CI.
- **Self-hardened engine** — The backend applies the same classes of controls it evaluates (strict headers, restricted CORS, `security.txt`).

## Evaluation Snapshot

Across a purposive, stratified testbed of **11 web domains** (intentionally vulnerable sandboxes → commercial SMB → Indian state government portals → regional rural banks → high-profile cybersecurity vendors and Tier-1 commercial banks):

- 5,421 validated findings across 1,745 affected URLs
- 1,176 cumulative pages of native PDF reports
- 97.07% of findings concentrated in OWASP A05:2021 (Security Misconfiguration) and A08:2021 (Software and Data Integrity Failures)
- Local Ollama (`llama3.2:latest`) produced full generative executive synthesis on 9 of 11 scans (81.82%) with zero hallucinated CVEs or fabricated domains
- 100% end-to-end report completion via graceful deterministic fallback
- Zero crashes and zero external telemetry leakage

See [docs/evaluation.md](docs/evaluation.md) for the full summary and [the major project report](docs/NyxVAPT-Major-Project-Report.pdf) for complete methodology and results.

## Quick Start

### Prerequisites

- Node.js 18+
- Python 3.11+
- Rust + Tauri prerequisites (for desktop builds)
- Optional: [Ollama](https://ollama.com) with a model such as `llama3.2:latest`

### Backend

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium
uvicorn main:app --host 127.0.0.1 --port 8765
```

### Desktop

```powershell
npm install
npm run tauri:dev
```

### Headless CLI (CI-friendly)

```bash
cd backend
python cli.py scan --target https://example.com --profile quick --passive-only --export report.sarif.json --fail-on high
```

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  Tauri + React  │────▶│  FastAPI Backend │────▶│   SQLite DB     │
│  (Presentation) │◀────│  (Orchestration) │◀────│  + Evidence     │
└─────────────────┘     └──────────────────┘     └─────────────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │  Check Engine       │
                    │  + JSON Templates   │
                    │  + Crawler          │
                    │  + Rate Limiter     │
                    └─────────────────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │  Local Ollama       │
                    │  (optional summaries│
                    │   & chat)           │
                    └─────────────────────┘
```

Detailed architecture notes are in [docs/architecture.md](docs/architecture.md).

## Features

| Capability                    | Status |
|-------------------------------|--------|
| Visual attack-surface graph   | ✅     |
| Evidence vault + screenshots  | ✅     |
| Live scan timeline            | ✅     |
| Risk scoring                  | ✅     |
| Authenticated scanning        | ✅     |
| Passive-only mode             | ✅     |
| Resumable scans               | ✅     |
| SARIF 2.1.0 export            | ✅     |
| Native PDF export             | ✅     |
| Compliance mapping            | ✅     |
| Local Ollama summaries & chat | ✅     |
| Headless CLI                  | ✅     |
| Extensible JSON templates     | ✅     |

## Custom Check Templates

Drop a JSON file into `backend/checks/templates/`. Templates are auto-loaded at startup and respect `passive_only`.

```json
{
  "id": "tpl_example",
  "name": "Example Check",
  "type": "passive",
  "severity": "Low",
  "owasp_category": "A05:2021 - Security Misconfiguration",
  "cwe_id": "CWE-200",
  "description": "What was detected.",
  "remediation": "How to fix it.",
  "match": {
    "header_present": ["x-debug-token"],
    "status_codes": [200],
    "body_contains": ["debug"]
  }
}
```

Active templates support an `active_probe` object with `method` and either `path` or `query_payload`.

## Evolution from Minor Project

NyxVAPT is a direct evolution of a Semester 3 minor-project prototype (single-process CustomTkinter application). The earlier tool offered broad reconnaissance and scanning but lacked persistence, structured evidence, authenticated scanning, modern reporting, visual surface mapping, and any form of intelligent summarisation. NyxVAPT systematically addresses those limitations while retaining and expanding coverage.

A copy of the minor-project script is preserved in `legacy/` for reference.

## Documentation

- [Security Policy](docs/01-security-policy.md)
- [Security Headers Technical Guide](docs/02-security-headers-technical-guide.md)
- [Vulnerability Disclosure Policy](docs/04-vulnerability-disclosure-policy.md)
- [Compliance & Regulatory Mapping](docs/06-compliance-and-regulatory.md)
- [Evaluation Summary](docs/evaluation.md)
- [Full Major Project Report](docs/NyxVAPT-Major-Project-Report.pdf)

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

NyxVAPT is an academic and research-oriented local assessment workbench. Always obtain proper authorisation before scanning any system you do not own. The author accepts no liability for misuse.
