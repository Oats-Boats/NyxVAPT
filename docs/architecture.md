# Architecture

NyxVAPT is a modular, local-first desktop workbench. All components run on the user’s machine by default.

## High-Level Overview

```mermaid
flowchart TB
    subgraph Presentation["Presentation Layer"]
        UI["React + TypeScript UI<br/>Visual Surface · Timeline · Findings<br/>Command Palette · Evidence Vault"]
        Tauri["Tauri 2.x Desktop Shell"]
    end

    subgraph Backend["Backend Orchestration"]
        API["FastAPI (127.0.0.1:8765)"]
        Engine["Scan Engine"]
        Crawler["Crawler + Rate Limiter"]
        Auth["Auth Handler<br/>(basic / bearer / cookie / header)"]
    end

    subgraph Checks["Check Engine"]
        BuiltIn["Built-in Checks<br/>Headers · CORS · TLS · Cookies"]
        Templates["JSON Templates<br/>(auto-loaded)"]
    end

    subgraph Persistence["Persistence & Evidence"]
        SQLite["SQLite<br/>(scans, frontier, findings)"]
        Evidence["Evidence Vault<br/>request/response + screenshots"]
    end

    subgraph AI["Optional Local AI"]
        Ollama["Ollama Client<br/>(llama3.2 or other local model)"]
    end

    subgraph Export["Exporters"]
        Reports["HTML · JSON · CSV<br/>SARIF 2.1.0 · Native PDF"]
    end

    UI --> Tauri
    Tauri --> API
    API --> Engine
    Engine --> Crawler
    Engine --> Auth
    Engine --> BuiltIn
    Engine --> Templates
    Engine --> SQLite
    Engine --> Evidence
    Engine --> Ollama
    Engine --> Reports

    style Presentation fill:#0f172a,stroke:#22c55e,color:#e2e8f0
    style Backend fill:#0f172a,stroke:#22c55e,color:#e2e8f0
    style Checks fill:#0f172a,stroke:#22c55e,color:#e2e8f0
    style Persistence fill:#0f172a,stroke:#22c55e,color:#e2e8f0
    style AI fill:#0f172a,stroke:#22c55e,color:#e2e8f0
    style Export fill:#0f172a,stroke:#22c55e,color:#e2e8f0
```

## Component Responsibilities

### Presentation Layer (Tauri + React)
- Desktop shell and window management
- Visual attack-surface graph
- Live scan timeline
- Findings table with filtering and risk scoring display
- Evidence vault viewer
- Command palette (`Ctrl+K`)
- Export triggers and Ollama chat interface

### Backend (FastAPI)
- Scan lifecycle orchestration (create, start, pause, resume, stop)
- REST and WebSocket endpoints for the UI
- Security headers, restricted CORS, and `security.txt` on the engine itself
- Coordination of crawling, checks, persistence, and optional AI summarisation

### Check Engine
- Registry of built-in checks (security headers including CSP quality analysis, HSTS, framing protection, cookie flags, CORS, TLS/SNI, sensitive-file and directory-listing probes)
- Auto-loading of declarative JSON templates from `backend/checks/templates/`
- Support for both passive and active probe types
- Compliance tagging (OWASP, PCI-DSS, ISO 27001) and risk-score calculation

### Persistence & Evidence
- SQLite store for scans, crawl frontier, completed checks, and findings
- Evidence vault that retains request/response pairs and associated screenshot paths
- Resumable scan state

### Local AI Layer
- Optional integration with a locally hosted Ollama instance
- Structured executive summary generation
- Interactive chat grounded in the collected findings
- Deterministic fallback when the model is unavailable or times out

### Exporters & CLI
- Multi-format export: HTML, JSON, CSV, SARIF 2.1.0, pure-Python PDF
- Headless CLI for CI/CD use (`backend/cli.py`) with fail-on severity thresholds

## Data Flow (Typical Scan)

1. User configures target(s), profile, and optional authentication in the UI.
2. FastAPI creates a scan record and hands control to the Scan Engine.
3. The crawler builds a frontier while the rate limiter enforces politeness.
4. Applicable built-in checks and JSON templates are executed against discovered URLs.
5. Findings, evidence, and timeline events are written to SQLite.
6. On completion, optional Ollama summarisation runs locally.
7. Results are available for interactive review and multi-format export.

## Design Principles

- **Local-first / zero-egress** by default
- **Modular and extensible** via JSON templates
- **Evidence-centric** rather than pure text logs
- **Human-in-the-loop** — the local LLM assists but does not replace analyst review
- **Self-hardened** — the workbench applies controls similar to those it evaluates
