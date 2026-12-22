#!/usr/bin/env python3
"""Headless CLI for NyxVAPT — suitable for CI/CD.

Usage:
  python cli.py scan --target https://example.com --profile quick --passive-only --export report.sarif.json
  python cli.py scan --config scan.json --export-dir ./out --fail-on high
"""
from __future__ import annotations
import argparse
import asyncio
import json
import logging
import sys
import uuid
from pathlib import Path

# Ensure backend is on path
sys.path.insert(0, str(Path(__file__).resolve().parent))

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

from core.models import FindingStatus, ScanConfig, ScanCreateRequest, ScanProfile
from core.engine import ScanEngine
from db.store import ScanStore
from reporting.exporters import (
    to_csv_report,
    to_html_report,
    to_json_report,
    to_pdf_report,
    to_sarif_report,
)


async def run_scan(args: argparse.Namespace) -> int:
    data_dir = Path(__file__).resolve().parent / "data"
    data_dir.mkdir(exist_ok=True)
    store = ScanStore(data_dir / "aegis_vapt.db", Path(__file__).resolve().parent / "db" / "schema.sql")
    await store.init()
    engine = ScanEngine(store, data_dir / "evidence")

    if args.config:
        cfg_data = json.loads(Path(args.config).read_text(encoding="utf-8"))
        req = ScanCreateRequest(**cfg_data)
    else:
        targets = args.target if isinstance(args.target, list) else [args.target]
        profile = ScanProfile(args.profile)
        config = ScanConfig(passive_only=args.passive_only)
        req = ScanCreateRequest(name=args.name or f"CLI Scan {targets[0]}", targets=targets, profile=profile, config=config)

    scan_id = str(uuid.uuid4())
    await store.create_scan(scan_id, req)
    print(f"[+] Scan started: {scan_id}")
    await engine.start_or_resume(scan_id)

    # Wait for completion with CI-friendly timeout
    loop = asyncio.get_running_loop()
    deadline = loop.time() + float(getattr(args, "timeout", 600) or 600)
    while True:
        rec = await store.get_scan(scan_id)
        if not rec or rec.status in ("completed", "failed", "stopped"):
            break
        if loop.time() > deadline:
            print("[!] Scan timed out")
            logger.warning("Scan %s timed out after %s seconds", scan_id, args.timeout)
            return 3
        await asyncio.sleep(1.0)

    findings = await store.list_findings(scan_id)
    scan = await store.get_scan(scan_id)
    if not scan:
        print("[!] Scan record missing after run")
        return 1
    print(f"[+] Finished: {scan.status} — {len(findings)} findings")

    export_dir = Path(args.export_dir or ".")
    export_dir.mkdir(parents=True, exist_ok=True)

    if args.export:
        raw_exp = str(args.export).strip()
        fmt = raw_exp.lower()
        name_only = Path(raw_exp).name
        findings_dicts = [f.model_dump() for f in findings]
        scan_dict = scan.model_dump()

        if fmt.endswith(".sarif") or fmt.endswith(".sarif.json") or fmt == "sarif":
            content = to_sarif_report(scan.name, findings_dicts)
            fname = name_only if "." in name_only else "report.sarif.json"
            out = export_dir / fname
            out.write_text(content, encoding="utf-8")
        elif fmt.endswith(".html") or fmt == "html":
            content = to_html_report(scan_dict, findings_dicts)
            fname = name_only if "." in name_only else "report.html"
            out = export_dir / fname
            out.write_text(content, encoding="utf-8")
        elif fmt.endswith(".csv") or fmt == "csv":
            content = to_csv_report(findings_dicts)
            fname = name_only if "." in name_only else "report.csv"
            out = export_dir / fname
            out.write_text(content, encoding="utf-8")
        elif fmt.endswith(".pdf") or fmt == "pdf":
            pdf_bytes = to_pdf_report(scan_dict, findings_dicts)
            fname = name_only if "." in name_only else "report.pdf"
            out = export_dir / fname
            out.write_bytes(pdf_bytes)
        else:
            content = to_json_report(scan_dict, findings_dicts)
            fname = name_only if "." in name_only else "report.json"
            out = export_dir / fname
            out.write_text(content, encoding="utf-8")
        print(f"[+] Exported to {out}")

    # Exit code based on severity threshold (excluding False Positives)
    threshold = (args.fail_on or "").lower()
    if threshold in ("critical", "high", "medium"):
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        limit = order.get(threshold, 0)
        bad = [
            f for f in findings
            if f.status != FindingStatus.FALSE_POSITIVE and order.get(f.severity.value.lower(), 0) >= limit
        ]
        if bad:
            print(f"[!] {len(bad)} findings at or above {threshold}")
            return 2
    return 0 if scan.status == "completed" else 1


def main() -> None:
    p = argparse.ArgumentParser(description="NyxVAPT headless CLI")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Run a scan")
    s.add_argument("--target", action="append", help="Target URL (repeatable)")
    s.add_argument("--name", default="")
    s.add_argument("--profile", default="quick", choices=["quick", "standard", "deep", "custom"])
    s.add_argument("--passive-only", action="store_true")
    s.add_argument("--config", help="JSON config file (ScanCreateRequest)")
    s.add_argument("--export", help="Export format (json/csv/sarif/html/pdf) or output filename")
    s.add_argument("--export-dir", default=".")
    s.add_argument("--timeout", type=int, default=600, help="Max seconds to wait")
    s.add_argument("--fail-on", choices=["critical", "high", "medium"], help="Non-zero exit if findings meet threshold")
    args = p.parse_args()
    if args.cmd == "scan":
        if not args.target and not args.config:
            p.error("Provide --target or --config")
        code = asyncio.run(run_scan(args))
        sys.exit(code)


if __name__ == "__main__":
    main()
