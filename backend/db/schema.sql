PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    profile TEXT NOT NULL,
    config_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued','running','paused','stopped','completed','failed')),
    phase TEXT NOT NULL DEFAULT 'init',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    ollama_summary_json TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS crawl_frontier (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    method TEXT NOT NULL DEFAULT 'GET',
    depth INTEGER NOT NULL DEFAULT 0,
    source_url TEXT,
    state TEXT NOT NULL CHECK (state IN ('pending','inflight','visited','failed')) DEFAULT 'pending',
    status_code INTEGER,
    content_type TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(scan_id, url_hash, method)
);

CREATE INDEX IF NOT EXISTS idx_frontier_scan_state ON crawl_frontier(scan_id, state);

CREATE TABLE IF NOT EXISTS completed_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url_hash TEXT NOT NULL,
    check_id TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    UNIQUE(scan_id, url_hash, check_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    check_id TEXT NOT NULL,
    owasp_category TEXT NOT NULL,
    cwe_id TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low','Info')),
    status TEXT NOT NULL CHECK (status IN ('Open','Confirmed','False Positive','Mitigated')) DEFAULT 'Open',
    url TEXT NOT NULL,
    parameter TEXT,
    description TEXT NOT NULL,
    remediation TEXT NOT NULL,
    request_raw TEXT,
    response_raw TEXT,
    screenshot_path TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    compliance_tags TEXT DEFAULT '[]',
    risk_score INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, severity);

CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    targets_json TEXT NOT NULL,
    profile TEXT NOT NULL,
    config_json TEXT NOT NULL,
    interval_minutes INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT NOT NULL
);
