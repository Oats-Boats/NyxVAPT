# 9. Code Review & Secure Development Lifecycle (SDL)

## Secure Development Lifecycle Phases
1. **Design & Threat Modeling:** Identify trust boundaries, authentication flows, and sensitive data before writing code.
2. **Secure Implementation:** Follow framework-native protections (parameterized queries, auto-escaping templates, CSRF middleware, centralized security headers).
3. **Peer Code Review:** Every pull request requires at least one peer approval; security-sensitive changes (auth, crypto, parsers, proxy/middleware, file I/O) require a security checklist pass.
4. **Automated Verification:** Run static analysis, dependency audits, unit tests, and NyxVAPT scans against staging environments before release.

## Mandatory Security Code Review Checklist
- **Injection:** Are all SQL queries parameterized? Are shell calls avoided or strictly allowlisted without shell interpolation?
- **XSS & Framing:** Is untrusted output context-encoded? Are CSP and `X-Frame-Options` preserved on all routes?
- **Auth & Sessions:** Are authorization checks enforced server-side? Do cookies set `HttpOnly`, `Secure`, and `SameSite`?
- **Path & URL Safety:** Are file paths canonicalized and bounded to allowed roots (`is_relative_to`)? Are outbound URLs validated against SSRF?
- **Secrets & Errors:** Are credentials loaded from environment/secret managers rather than hardcoded? Are stack traces suppressed in production responses?
