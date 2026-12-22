# 10. Continuous Monitoring and Improvement Plan

## Monitoring Cadence
- **Daily / Automated:** Monitor application health, WAF blocks, TLS certificate expiry (<30 days alert), and error-rate anomalies.
- **Per-Deployment:** Run NyxVAPT in `quick` or `standard` profile against staging builds and export SARIF results to track regressions.
- **Monthly:** Run full authenticated scans and compare against the prior month using NyxVAPT **Scan Diff** (`New`, `Fixed`, `Still Present`).

## Key Performance Indicators (KPIs)
- Mean Time to Remediate (MTTR) by severity tier (Critical/High/Medium).
- Percentage of production endpoints passing all core security header checks (CSP, HSTS, XFO, COOP, CORP, `nosniff`).
- Number of recurring vulnerability classes (target: downward trend quarter-over-quarter).

## Continuous Improvement Loop
- Translate every newly discovered bug class or post-incident finding into a reusable JSON template under `backend/checks/templates/` so NyxVAPT automatically guards against regressions in future scans.
