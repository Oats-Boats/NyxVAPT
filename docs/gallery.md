# Screenshot Gallery

Curated screenshots from the NyxVAPT evaluation across the 11-domain testbed.  
Full per-target documentation (including native PDF reports) was produced during the academic assessment.

## Recommended Selection for the Repository

Place the following high-impact images in `docs/images/` and reference them here.

### Core UI Surfaces

| Image | Description | Suggested filename |
|-------|-------------|--------------------|
| Initiate / Target configuration | Scan setup screen | `01-initiate.png` |
| Live scan in progress | Timeline + progress | `02-scan-live.png` |
| Findings table (general) | Severity, risk score, OWASP mapping | `03-findings.png` |
| Attack-surface graph / radar | Visual surface mapping | `04-surface.png` |
| Site tree view | Hierarchical URL structure | `05-site-tree.png` |
| Evidence vault | Request/response + screenshot | `06-evidence.png` |
| Report export preview | PDF / HTML / SARIF options | `07-report.png` |
| Ollama summary / chat | Local LLM interaction over findings | `08-ollama.png` |

### Example Target Categories (optional)

- Intentionally vulnerable sandbox (e.g. testphp, Zero Web App Security)
- Commercial / government portal
- High-profile vendor or banking target (redacted where appropriate)

## How to Add Images

1. Copy selected PNGs into `docs/images/`.
2. Update the table above or embed them directly:

```markdown
![Findings view](images/03-findings.png)
*Findings table with risk scoring and compliance tags*
```

3. Keep file sizes reasonable (compress large screenshots if needed).
4. Avoid including sensitive or identifying information from real targets in public images.

## Notes

- The original evaluation produced 145 PNGs and 11 native PDF reports organised by target.
- For the public repository, 8–12 carefully chosen screenshots provide the best balance of impact and repository size.
- A short animated GIF of the surface graph or timeline can be especially effective in the root README.
