# Security Policy

## Supported Versions

NyxVAPT is an academic major-project workbench. Security updates are provided on a best-effort basis for the current main branch.

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

If you discover a security issue in NyxVAPT itself (the workbench, its backend, or its desktop shell):

1. Email the maintainer at the address listed in the repository or use GitHub’s private vulnerability reporting if enabled.
2. Include:
   - A clear description of the issue
   - Steps to reproduce
   - Affected component (frontend, backend, template engine, exporter, etc.)
   - Potential impact
   - Any suggested mitigation (optional)

We aim to acknowledge reports within 7 days and will coordinate disclosure timing with you.

## Scope

This policy covers vulnerabilities in the NyxVAPT application code.

It does **not** cover:

- Findings produced by NyxVAPT when scanning third-party targets (those should be reported to the respective target owners according to their disclosure policies).
- Issues arising from misconfiguration of the local environment (e.g., exposing the FastAPI backend beyond localhost, running with elevated privileges unnecessarily, or enabling external network access for Ollama when not intended).

## Secure Defaults

NyxVAPT is designed with a local-first, zero-egress posture:

- Backend binds to `127.0.0.1` by default
- CORS is restricted to local and Tauri origins
- The engine applies strict security headers, a restricted CORS policy, and serves a `security.txt` endpoint
- Optional Ollama integration talks only to a user-configured local endpoint
- No telemetry is sent by default

See also the detailed [Vulnerability Disclosure Policy](docs/04-vulnerability-disclosure-policy.md) and [Security Policy](docs/01-security-policy.md) in the documentation folder.
