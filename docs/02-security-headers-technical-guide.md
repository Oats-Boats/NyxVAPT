# 2. Technical Documentation: Security Headers, CSP & X-Frame-Options

## Content-Security-Policy (CSP)
- **Purpose:** Mitigates Cross-Site Scripting (XSS), data injection, and clickjacking by declaring an explicit allowlist of origins from which the browser may load scripts, styles, frames, images, and network connections.
- **Key Directives:**
  - `default-src 'self'` — baseline fallback restricting all unconfigured resource types to same-origin.
  - `script-src 'self' 'nonce-<random>'` — prevents execution of injected inline scripts; avoid `'unsafe-inline'`, `'unsafe-eval'`, and `*`.
  - `frame-ancestors 'none'` (or `'self'`) — modern replacement for `X-Frame-Options` controlling who may embed the page.
  - `base-uri 'self'` and `form-action 'self'` — blocks `<base>` tag hijacking and unauthorized form exfiltration.
  - `object-src 'none'` — disables legacy plugin execution.
- **Rollout Strategy:** Deploy with `Content-Security-Policy-Report-Only` first to observe violations before enforcing.

## X-Frame-Options (XFO)
- **Purpose:** Prevents clickjacking (UI redressing) in legacy browsers that do not enforce CSP `frame-ancestors`.
- **Recommended Values:**
  - `DENY` — blocks all framing, including same-origin (preferred default).
  - `SAMEORIGIN` — permits framing only by pages on the exact same scheme, host, and port.
- **Best Practice:** Send **both** `X-Frame-Options: DENY` and `Content-Security-Policy: frame-ancestors 'none'` on every response, including the root URL and error pages.

## Supporting Defense-in-Depth Headers
| Header | Recommended Value | Security Purpose |
| :--- | :--- | :--- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Forces HTTPS and prevents SSL stripping / downgrade attacks. |
| `X-Content-Type-Options` | `nosniff` | Prevents browsers from MIME-sniffing responses into executable scripts. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Limits leakage of sensitive URL paths and query parameters to third parties. |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` | Disables unused browser hardware APIs to reduce post-XSS impact. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates browsing context from cross-origin windows (Spectre/XS-Leaks defense). |
| `Cross-Origin-Resource-Policy` | `same-origin` | Prevents unauthorized cross-origin reads of static or sensitive responses. |
| `Public-Key-Pins` (HPKP) | **Remove / Do not use** | Deprecated; misconfiguration can permanently lock out users. |
