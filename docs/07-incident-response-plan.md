# 7. Incident Response Plan

Aligned with NIST SP 800-61, this plan defines procedures for responding to confirmed web application security incidents.

## 1. Preparation
- Maintain an up-to-date asset inventory, contact roster (Security Lead, Engineering Lead, Legal/Compliance), centralized logs, and offline backups.
- Keep baseline NyxVAPT scan exports to compare pre- and post-incident configurations.

## 2. Detection & Triage
- Triage alerts from WAF/IDS, SIEM, user reports, or `security.txt` disclosures.
- Classify severity (SEV-1 Critical through SEV-4 Low) based on data sensitivity, active exploitation, and blast radius.

## 3. Containment
- **Short-Term:** Block offending IPs/ASNs at WAF/edge, revoke compromised session tokens/API keys, disable vulnerable endpoints or feature flags.
- **Evidence Preservation:** Snapshot volatile logs, HTTP traces, and affected containers/VMs before modifying state.

## 4. Eradication
- Patch root-cause vulnerabilities (e.g., parameterize SQL queries, fix output encoding, rotate leaked credentials, enforce strict headers).
- Verify no backdoors, rogue admin accounts, or unauthorized scheduled tasks remain.

## 5. Recovery
- Restore services from verified clean artifacts, re-enable traffic gradually, and re-run a targeted **NyxVAPT** scan + **Scan Diff** to confirm remediation.

## 6. Post-Incident Review
- Conduct a blameless post-mortem within 5 business days documenting timeline, root cause, detection gaps, and preventive action items (including adding custom NyxVAPT JSON check templates in `backend/checks/templates/`).
