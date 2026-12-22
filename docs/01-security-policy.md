# 1. Comprehensive Security Policy

## Purpose & Scope
This policy defines baseline security controls for organizations deploying, operating, or assessing web applications with **NyxVAPT**. It applies to production and staging web services, APIs, reverse proxies, CI/CD pipelines, and engineering personnel.

## Core Security Measures
- **Defense-in-Depth Transport & Browser Controls:** Enforce TLS 1.2/1.3, HSTS (`max-age=31536000; includeSubDomains`), strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and `CORP`.
- **Least Privilege & Access Control:** Enforce role-based access control (RBAC), MFA for administrative interfaces, and server-side authorization checks on every state-changing endpoint.
- **Data Protection:** Encrypt sensitive data in transit and at rest; never store secrets in client-side JavaScript or source control.
- **Local-First Workbench Posture:** NyxVAPT itself binds to `127.0.0.1:8765`, restricts CORS to local/Tauri origins, emits hardened security headers via middleware, and publishes `/.well-known/security.txt`.

## Vulnerability Management & Incident Response Alignment
- Critical and High findings discovered by NyxVAPT must be triaged immediately and tracked to verified remediation (see `07-incident-response-plan.md`).
- External researchers may report security issues under the Vulnerability Disclosure Policy (`04-vulnerability-disclosure-policy.md`).

## Policy Review
This policy is reviewed annually and after any major architectural change or security incident.
