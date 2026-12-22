# 6. Compliance and Regulatory Mapping

NyxVAPT maps each finding to OWASP Top 10 (2021), CWE, PCI-DSS, and ISO/IEC 27001 controls in `backend/core/compliance.py`. Below is the cross-framework alignment for audit documentation:

| Vulnerability Domain | OWASP Top 10 (2021) | PCI-DSS (v3.2.1 / v4.0) | ISO/IEC 27001 | HIPAA / GDPR Relevance |
| :--- | :--- | :--- | :--- | :--- |
| Access Control, Path Traversal, Open Redirect, CSRF | A01:2021 | 6.5.1, 6.5.10 / Req 6.2.4 | A.9.4.1, A.14.2.1 | HIPAA §164.312(a)(1); GDPR Art. 32 |
| TLS/HSTS, Mixed Content, Hardcoded Secrets | A02:2021 | 4.1, 6.5.3 / Req 4.2.1 | A.10.1.1, A.14.1.3 | HIPAA §164.312(e)(1); GDPR Art. 32(1)(a) |
| SQL Injection, Reflected XSS | A03:2021 | 6.5.1, 6.5.7 / Req 6.2.4 | A.14.2.5, A.12.6.1 | HIPAA §164.308(a)(1); GDPR Art. 32 |
| Security Headers, CSP, CORS, Clickjacking, Sensitive Files | A05:2021 | 6.5.5, 6.5.9 / Req 6.4.1 | A.14.1.2, A.13.1.1 | GDPR Art. 25 (Security by Design) |
| Insecure Cookie Flags (`HttpOnly`/`Secure`/`SameSite`) | A07:2021 | 8.2, 8.3 / Req 8.3 | A.9.2.1, A.9.4.2 | HIPAA §164.312(d); GDPR Art. 32 |
| Missing Subresource Integrity (SRI) | A08:2021 | 6.5.6, 11.5 / Req 6.4.3 | A.14.2.1, A.12.2.1 | Integrity controls under GDPR Art. 32(1)(b) |
| SSRF Indicators | A10:2021 | 1.3, 6.5.1 / Req 1.3, 6.2.4 | A.13.1.1, A.14.2.5 | Network segmentation & boundary defense |

## Audit Evidence Artifacts
Export signed-off scan outputs from NyxVAPT in **PDF** (executive/auditor review), **SARIF 2.1.0** (CI/CD & code scanning), **CSV** (remediation tracking), and **JSON** (archival evidence including raw HTTP exchanges and screenshot paths).
