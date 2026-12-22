from __future__ import annotations
import json
import logging
from pathlib import Path
from typing import Any
import aiosqlite
from core.compliance import compute_risk_score
from core.models import FindingRecord, ScanConfig, ScanCreateRequest, ScanProfile, ScanRecord, utc_now_iso

logger = logging.getLogger(__name__)


def _row_to_finding(row: aiosqlite.Row) -> FindingRecord:
    d = dict(row)
    raw_tags = d.get("compliance_tags")
    if isinstance(raw_tags, str):
        try:
            d["compliance_tags"] = json.loads(raw_tags)
        except Exception:
            d["compliance_tags"] = []
    elif raw_tags is None:
        d["compliance_tags"] = []
    if d.get("risk_score") is None:
        d["risk_score"] = 0
    return FindingRecord(**d)


class ScanStore:
    def __init__(self, db_path: Path, schema_path: Path):
        self.db_path = db_path
        self.schema_path = schema_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    async def init(self) -> None:
        schema_sql = self.schema_path.read_text(encoding="utf-8")
        async with aiosqlite.connect(self.db_path) as db:
            await db.executescript(schema_sql)
            # Safe migrations for existing databases
            for stmt in (
                "ALTER TABLE findings ADD COLUMN compliance_tags TEXT DEFAULT '[]'",
                "ALTER TABLE findings ADD COLUMN risk_score INTEGER DEFAULT 0",
                "ALTER TABLE scans ADD COLUMN ollama_summary_json TEXT",
                "ALTER TABLE scans ADD COLUMN error_message TEXT",
            ):
                try:
                    await db.execute(stmt)
                except Exception as exc:
                    # Column already exists on subsequent runs — expected
                    if "duplicate column name" not in str(exc).lower():
                        logger.debug("Migration statement skipped: %s", exc)
            now = utc_now_iso()
            await db.execute(
                "UPDATE crawl_frontier SET state = 'pending', updated_at = ? WHERE state = 'inflight'",
                (now,),
            )
            await db.execute(
                """
                UPDATE scans
                SET status = 'paused', phase = 'interrupted_restart', updated_at = ?
                WHERE status = 'running'
                """,
                (now,),
            )
            await db.commit()

    async def create_scan(self, scan_id: str, req: ScanCreateRequest) -> ScanRecord:
        now = utc_now_iso()
        targets_clean = [t.strip() for t in req.targets if t.strip()]
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO scans (id, name, targets_json, profile, config_json, status, phase, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'queued', 'queued', ?, ?)
                """,
                (
                    scan_id,
                    req.name.strip() or f"Scan-{scan_id[:8]}",
                    json.dumps(targets_clean),
                    req.profile.value,
                    req.config.model_dump_json(),
                    now,
                    now,
                ),
            )
            await db.commit()
        return await self.get_scan(scan_id)  # type: ignore[return-value]

    async def get_scan(self, scan_id: str) -> ScanRecord | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = await cur.fetchone()
            if not row:
                return None

            f_cur = await db.execute(
                "SELECT state, COUNT(*) AS cnt FROM crawl_frontier WHERE scan_id = ? GROUP BY state",
                (scan_id,),
            )
            frontier_counts = {r["state"]: r["cnt"] for r in await f_cur.fetchall()}

            fi_cur = await db.execute(
                "SELECT severity, COUNT(*) AS cnt FROM findings WHERE scan_id = ? AND status != 'False Positive' GROUP BY severity",
                (scan_id,),
            )
            sev_counts = {r["severity"]: r["cnt"] for r in await fi_cur.fetchall()}

        status = row["status"]
        pending_work = frontier_counts.get("pending", 0) + frontier_counts.get("inflight", 0)
        resumable = status in ("paused", "stopped", "failed") or (status == "queued" and pending_work > 0)

        return ScanRecord(
            id=row["id"],
            name=row["name"],
            targets=json.loads(row["targets_json"]),
            profile=ScanProfile(row["profile"]),
            config=ScanConfig.model_validate_json(row["config_json"]),
            status=status,
            phase=row["phase"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            completed_at=row["completed_at"],
            resumable=resumable,
            counts={
                "pending": frontier_counts.get("pending", 0),
                "visited": frontier_counts.get("visited", 0),
                "failed": frontier_counts.get("failed", 0),
                "findings": sum(sev_counts.values()),
                "critical": sev_counts.get("Critical", 0),
                "high": sev_counts.get("High", 0),
                "medium": sev_counts.get("Medium", 0),
                "low": sev_counts.get("Low", 0),
                "info": sev_counts.get("Info", 0),
            },
            ollama_summary=json.loads(row["ollama_summary_json"]) if row["ollama_summary_json"] else None,
            error_message=row["error_message"],
        )

    async def list_scans(self) -> list[ScanRecord]:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute("SELECT id FROM scans ORDER BY created_at DESC")
            ids = [r["id"] for r in await cur.fetchall()]
        result: list[ScanRecord] = []
        for sid in ids:
            rec = await self.get_scan(sid)
            if rec:
                result.append(rec)
        return result

    async def set_scan_status(
        self, scan_id: str, status: str, phase: str | None = None, error_message: str | None = None
    ) -> None:
        now = utc_now_iso()
        completed_at = now if status == "completed" else None
        async with aiosqlite.connect(self.db_path) as db:
            if phase is not None:
                await db.execute(
                    """
                    UPDATE scans
                    SET status = ?, phase = ?, updated_at = ?, completed_at = COALESCE(?, completed_at), error_message = ?
                    WHERE id = ?
                    """,
                    (status, phase, now, completed_at, error_message, scan_id),
                )
            else:
                await db.execute(
                    """
                    UPDATE scans
                    SET status = ?, updated_at = ?, completed_at = COALESCE(?, completed_at), error_message = ?
                    WHERE id = ?
                    """,
                    (status, now, completed_at, error_message, scan_id),
                )
            await db.commit()

    async def save_ollama_summary(self, scan_id: str, summary: dict[str, Any]) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                "UPDATE scans SET ollama_summary_json = ?, updated_at = ? WHERE id = ?",
                (json.dumps(summary), utc_now_iso(), scan_id),
            )
            await db.commit()

    async def enqueue_urls(
        self, scan_id: str, entries: list[tuple[str, str, str, int, str | None]]
    ) -> None:
        """entries: (url, url_hash, method, depth, source_url)"""
        if not entries:
            return
        now = utc_now_iso()
        async with aiosqlite.connect(self.db_path) as db:
            await db.executemany(
                """
                INSERT OR IGNORE INTO crawl_frontier
                    (scan_id, url, url_hash, method, depth, source_url, state, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                [(scan_id, u, h, m, d, s, now) for (u, h, m, d, s) in entries],
            )
            await db.commit()

    async def pop_pending_batch(self, scan_id: str, limit: int) -> list[dict[str, Any]]:
        now = utc_now_iso()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute(
                """
                SELECT id, url, url_hash, method, depth, source_url
                FROM crawl_frontier
                WHERE scan_id = ? AND state = 'pending'
                ORDER BY depth ASC, id ASC
                LIMIT ?
                """,
                (scan_id, limit),
            )
            rows = await cur.fetchall()
            if not rows:
                return []
            ids = [r["id"] for r in rows]
            placeholders = ",".join("?" for _ in ids)
            await db.execute(
                f"UPDATE crawl_frontier SET state = 'inflight', updated_at = ? WHERE id IN ({placeholders})",
                [now, *ids],
            )
            await db.commit()
            return [dict(r) for r in rows]

    async def mark_frontier_done(
        self, scan_id: str, url_hash: str, method: str, state: str, status_code: int | None, content_type: str | None
    ) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                UPDATE crawl_frontier
                SET state = ?, status_code = ?, content_type = ?, updated_at = ?
                WHERE scan_id = ? AND url_hash = ? AND method = ?
                """,
                (state, status_code, content_type, utc_now_iso(), scan_id, url_hash, method),
            )
            await db.commit()

    async def is_check_completed(self, scan_id: str, url_hash: str, check_id: str) -> bool:
        async with aiosqlite.connect(self.db_path) as db:
            cur = await db.execute(
                "SELECT 1 FROM completed_checks WHERE scan_id = ? AND url_hash = ? AND check_id = ?",
                (scan_id, url_hash, check_id),
            )
            return (await cur.fetchone()) is not None

    async def mark_check_completed(self, scan_id: str, url_hash: str, check_id: str) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT OR IGNORE INTO completed_checks (scan_id, url_hash, check_id, completed_at)
                VALUES (?, ?, ?, ?)
                """,
                (scan_id, url_hash, check_id, utc_now_iso()),
            )
            await db.commit()

    async def add_finding(self, finding: FindingRecord) -> bool:
        async with aiosqlite.connect(self.db_path) as db:
            cur = await db.execute(
                "SELECT id FROM findings WHERE scan_id = ? AND fingerprint = ?",
                (finding.scan_id, finding.fingerprint),
            )
            if await cur.fetchone():
                return False
            await db.execute(
                """
                INSERT INTO findings (
                    id, scan_id, fingerprint, title, check_id, owasp_category, cwe_id,
                    severity, status, url, parameter, description, remediation,
                    request_raw, response_raw, screenshot_path, notes, created_at,
                    compliance_tags, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.id,
                    finding.scan_id,
                    finding.fingerprint,
                    finding.title,
                    finding.check_id,
                    finding.owasp_category,
                    finding.cwe_id,
                    finding.severity.value,
                    finding.status.value,
                    finding.url,
                    finding.parameter,
                    finding.description,
                    finding.remediation,
                    finding.request_raw,
                    finding.response_raw,
                    finding.screenshot_path,
                    finding.notes,
                    finding.created_at,
                    json.dumps(finding.compliance_tags),
                    finding.risk_score,
                ),
            )
            await db.commit()
            return True

    async def get_finding(self, finding_id: str) -> FindingRecord | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
            row = await cur.fetchone()
            return _row_to_finding(row) if row else None

    async def list_findings(self, scan_id: str) -> list[FindingRecord]:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cur = await db.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY created_at DESC",
                (scan_id,),
            )
            rows = await cur.fetchall()
            return [_row_to_finding(r) for r in rows]

    async def update_finding(self, finding_id: str, patch: dict[str, Any]) -> FindingRecord | None:
        sets: list[str] = []
        vals: list[Any] = []
        for col in ("severity", "status", "notes"):
            if col in patch and patch[col] is not None:
                val = patch[col]
                if hasattr(val, "value"):
                    val = val.value
                sets.append(f"{col} = ?")
                vals.append(val)
        if not sets:
            return None
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            if "severity" in patch and patch["severity"] is not None:
                f_cur = await db.execute("SELECT scan_id, parameter FROM findings WHERE id = ?", (finding_id,))
                f_row = await f_cur.fetchone()
                if f_row:
                    s_cur = await db.execute("SELECT config_json FROM scans WHERE id = ?", (f_row["scan_id"],))
                    s_row = await s_cur.fetchone()
                    crit = 5
                    if s_row:
                        try:
                            crit = ScanConfig.model_validate_json(s_row["config_json"]).asset_criticality
                        except Exception:
                            crit = 5
                    sev_val = patch["severity"].value if hasattr(patch["severity"], "value") else str(patch["severity"])
                    sets.append("risk_score = ?")
                    vals.append(compute_risk_score(sev_val, crit, bool(f_row["parameter"])))
            vals.append(finding_id)
            await db.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", vals)
            await db.commit()
            cur = await db.execute("SELECT * FROM findings WHERE id = ?", (finding_id,))
            row = await cur.fetchone()
            return _row_to_finding(row) if row else None

    async def discard_scan(self, scan_id: str) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            await db.commit()

    async def compare_scans(self, base_scan_id: str, target_scan_id: str) -> dict[str, Any]:
        base = {f.fingerprint: f for f in await self.list_findings(base_scan_id)}
        target = {f.fingerprint: f for f in await self.list_findings(target_scan_id)}
        new_items = [f.model_dump() for fp, f in target.items() if fp not in base]
        fixed_items = [f.model_dump() for fp, f in base.items() if fp not in target]
        unchanged_items = [f.model_dump() for fp, f in target.items() if fp in base]
        return {
            "base_scan_id": base_scan_id,
            "target_scan_id": target_scan_id,
            "new": new_items,
            "fixed": fixed_items,
            "still_present": unchanged_items,
        }
