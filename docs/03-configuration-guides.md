# 3. Configuration Guides for Security Headers

## Nginx
Add inside the `server` block (use `always` so headers apply to error responses as well):
```nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=(), payment=(), usb=()" always;
add_header Cross-Origin-Opener-Policy "same-origin" always;
add_header Cross-Origin-Resource-Policy "same-origin" always;
server_tokens off;
```

## Apache HTTP Server (`mod_headers`)
```apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
Header always set X-Frame-Options "DENY"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
Header always set Cross-Origin-Opener-Policy "same-origin"
Header always set Cross-Origin-Resource-Policy "same-origin"
ServerTokens Prod
ServerSignature Off
```

## Caddy
```caddyfile
header {
    Strict-Transport-Security "max-age=31536000; includeSubDomains"
    Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    X-Frame-Options "DENY"
    X-Content-Type-Options "nosniff"
    Referrer-Policy "strict-origin-when-cross-origin"
    Permissions-Policy "geolocation=(), microphone=(), camera=()"
    Cross-Origin-Opener-Policy "same-origin"
    Cross-Origin-Resource-Policy "same-origin"
    -Server
}
```

## FastAPI / Starlette Middleware (as implemented in `backend/main.py`)
```python
response.headers["X-Frame-Options"] = "DENY"
response.headers["Content-Security-Policy"] = (
    "default-src 'self'; script-src 'self'; object-src 'none'; "
    "base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
)
response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
response.headers["X-Content-Type-Options"] = "nosniff"
```

## Framing Protection Quick Reference (`X-Frame-Options` + `frame-ancestors`)
- **Block all framing:** `X-Frame-Options: DENY` + `Content-Security-Policy: frame-ancestors 'none'`
- **Allow same-origin framing only:** `X-Frame-Options: SAMEORIGIN` + `Content-Security-Policy: frame-ancestors 'self'`
- **Allow specific partner domain:** Omit `X-Frame-Options` (or rely on CSP) and set `Content-Security-Policy: frame-ancestors 'self' https://partner.example.com`
