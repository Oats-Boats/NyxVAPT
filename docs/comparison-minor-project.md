# Comparison with the Semester 3 Minor-Project Prototype

NyxVAPT was developed as a direct evolution of a minor-project prototype created in the previous semester. This document summarises the architectural and capability delta.

## Minor-Project Prototype (Semester 3)

- Single-process Python application
- CustomTkinter desktop GUI
- Broad reconnaissance and scanning coverage:
  - WHOIS and DNS enumeration
  - Subdomain discovery (passive + active)
  - Security-header analysis
  - CORS checks
  - Directory fuzzing
  - Full TCP/UDP Nmap scanning with vulnerability scripts
- Monolithic executable
- No persistent storage of findings
- Basic text-based output only
- No authenticated scanning
- No structured evidence
- No intelligent summarisation or compliance mapping
- Limited situational awareness during longer assessments
- Results difficult to revisit, compare, or export in standard formats

A copy of the original script is preserved in the `legacy/` directory for reference.

## NyxVAPT (Major Project)

| Area | Minor Project | NyxVAPT |
|------|---------------|---------|
| Architecture | Monolithic Python + CustomTkinter | Modular Tauri + React + FastAPI + SQLite |
| Persistence | None | Full SQLite store (scans, frontier, findings) |
| Evidence | None | Evidence vault (request/response + screenshots) |
| Authentication | None | Basic, bearer, cookie, custom header |
| Interface | Basic text log | Visual attack-surface graph, live timeline, command palette, risk scores |
| Exports | JSON only | HTML, JSON, CSV, SARIF 2.1.0, native PDF |
| Compliance | None | Automatic OWASP, PCI-DSS, ISO 27001 mapping |
| Intelligence | None | Optional local Ollama summaries + chat |
| Operational control | Limited | Passive-only mode, resumable scans, rate limiting |
| Extensibility | Code changes required | Declarative JSON templates + built-in checks |
| Hardening of tool itself | Minimal | Strict headers, restricted CORS, security.txt |
| Reporting quality | Raw JSON | Structured multi-format reports + optional generative executive summary |

## Outcome

The new workbench reduced the effort required to organise, revisit, and report results while adding visual surface mapping, persistent storage, automated visual evidence capture, modern export formats, compliance mapping, and privacy-preserving analytical assistance. Evaluation across the 11-domain testbed confirmed reliable end-to-end operation with zero external telemetry leakage.
