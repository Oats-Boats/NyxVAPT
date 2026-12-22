# 5. Security Auditing and Penetration Testing Process

## Frequency & Triggers
- **Continuous / Per-Release:** Automated passive & active scans using NyxVAPT in staging before production deployment.
- **Quarterly:** Full authenticated VAPT across critical customer-facing web applications and APIs.
- **Annual / Major Change:** Independent third-party penetration test and architecture review.

## Standard Assessment Scope
1. **Reconnaissance & Attack Surface Mapping:** Crawl seed targets, inspect `robots.txt`, `/.well-known/security.txt`, JavaScript bundles, and form endpoints.
2. **Passive Security Posture Review:** Evaluate TLS/SNI, HSTS, CSP quality, framing protection, CORS, cookie flags, SRI, mixed content, and server version headers (`passive_only = true` for production-safe baselines).
3. **Active Vulnerability Verification:** Test query parameters and endpoints for Reflected XSS, error-based SQLi, Open Redirect, Path Traversal, SSRF indicators, risky HTTP methods, and exposed sensitive files (authorized environments only).
4. **Triage, Diff & Reporting:** Review evidence (raw HTTP request/response + screenshots), confirm findings, compare against baseline scans using **Scan Diff**, and export SARIF/JSON/PDF reports.
