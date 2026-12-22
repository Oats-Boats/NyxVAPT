# Contributing to NyxVAPT

Thank you for your interest in improving NyxVAPT. This project began as an academic major project focused on privacy-preserving, local-first web vulnerability assessment. Contributions that strengthen the check coverage, reporting quality, usability, or documentation are welcome.

## Ways to Contribute

- **New or improved JSON check templates** (highest-impact, lowest barrier)
- Bug fixes in the check engine, crawler, exporters, or UI
- Documentation improvements
- UI/UX refinements (React + Tauri)
- Headless CLI enhancements
- Evaluation notes or additional redacted sample reports

## Adding a Check Template

1. Create a new `.json` file in `backend/checks/templates/`.
2. Follow the schema used by existing templates (see `tpl_*.json` examples).
3. Required fields typically include:
   - `id`, `name`, `type` (`passive` or `active`)
   - `severity`, `owasp_category`, `cwe_id`
   - `description`, `remediation`
   - `match` object (and `active_probe` for active checks)
4. Restart the backend; templates are auto-loaded.
5. Test against a local vulnerable application or a known-good target in passive-only mode first.
6. Open a pull request with a short description of what the template detects and why it is useful.

## Development Setup

### Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium
uvicorn main:app --reload --host 127.0.0.1 --port 8765
```

### Frontend / Desktop
```powershell
npm install
npm run tauri:dev
```

## Code Style & Expectations

- Python: follow existing style (type hints where practical, clear naming).
- TypeScript/React: match the existing component and styling patterns (Tailwind + Fluent UI).
- Prefer small, focused changes.
- All AI-assisted code must be reviewed and understood by the contributor before submission. The original project used structured AI assistance with full human review and integration.
- Do not introduce external network calls, telemetry, or cloud dependencies by default.

## Pull Request Process

1. Fork the repository and create a feature branch.
2. Make your changes and test locally (especially any new template or check).
3. Ensure the backend still starts cleanly and the desktop UI loads.
4. Update documentation if you change behaviour or add a significant feature.
5. Open a pull request with a clear description of the change and its motivation.
6. Reference any related issue.

## Reporting Issues

- Use GitHub Issues for bugs, feature requests, and documentation gaps.
- For security vulnerabilities in NyxVAPT itself, follow [SECURITY.md](SECURITY.md).
- When reporting a bug, include:
  - Steps to reproduce
  - Expected vs actual behaviour
  - Relevant logs (backend console or UI)
  - Target type (if applicable) and scan profile

## License

By contributing, you agree that your contributions will be licensed under the same MIT License that covers the project.

## Questions

Open a Discussion or an Issue if you are unsure where to start. Contributions that improve template coverage or evidence quality are especially valuable.
