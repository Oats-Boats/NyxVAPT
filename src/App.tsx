import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  FluentProvider,
  webDarkTheme,
  Button,
  Input,
  Textarea,
  Select,
  Switch,
} from "@fluentui/react-components";
import { api } from "./api/client";
import { AuthConfig, FindingRecord, FindingStatus, ScanConfig, ScanDiffResult, ScanProfile, ScanRecord, Severity } from "./types/scan";
import {
  LiveCrawlRadar,
  LiveRequestStrip,
  RequestFlowStream,
  ScanPhaseBar,
  SiteTree,
  CheckHeatmap,
  SeverityDistribution,
  type RadarNode,
  type StreamItem,
} from "./components/LiveVisuals";

const DEFAULT_CONFIG: ScanConfig = {
  max_depth: 3,
  max_urls: 250,
  concurrency: 8,
  requests_per_second: 5.0,
  polite_delay_ms: 100,
  request_timeout_s: 12.0,
  user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NyxVAPT/1.0",
  proxy_url: "",
  enable_js_rendering: false,
  enable_port_scan: false,
  enable_subdomain_enum: true,
  enable_tls_audit: true,
  enabled_checks: [],
  auth: { mode: "none", cookies: {}, headers: {}, username: "", password: "", token: "" },
  ollama: { enabled: false, host: "http://localhost:11434", model: "llama3.2:latest", timeout_seconds: 90 },
  passive_only: false,
  asset_criticality: 5,
  enable_screenshots: true,
  enable_oob: false,
};

type NavTab = "new" | "active" | "results" | "graph" | "timeline" | "history" | "reports" | "ai" | "settings";
type CorrelationMode = "all" | "url" | "category";

const ALL_CHECK_IDS = [
  "security_headers", "csp_analysis", "hpkp_check", "hsts_check",
  "tls_audit", "cors_misconfig", "cookie_security", "clickjacking",
  "server_disclosure", "missing_sri", "mixed_content", "form_security",
  "well_known_recon", "reflected_xss", "sqli_error", "open_redirect",
  "path_traversal", "ssrf_probe", "http_methods", "js_secrets",
  "sensitive_files", "tpl_debug_headers", "tpl_ds_store_exposure",
  "tpl_admin_panel", "tpl_aws_keys", "tpl_backup_files", "tpl_directory_listing",
  "tpl_env_exposure", "tpl_git_exposure", "tpl_graphql_introspection",
  "tpl_missing_xcto", "tpl_phpinfo", "tpl_private_key", "tpl_server_banner",
  "tpl_stack_trace", "tpl_swagger_unauth", "tpl_weak_referrer", "tpl_wp_config",
];

const ACTIVE_CHECK_SET = new Set([
  "reflected_xss", "sqli_error", "open_redirect", "path_traversal",
  "ssrf_probe", "http_methods", "sensitive_files", "tpl_ds_store_exposure",
]);

function parseKeyValueLines(raw: string, separator: "=" | ":"): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const idx = line.indexOf(separator);
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function SeverityBadge({ severity }: { severity: Severity }) {
  const cls =
    severity === "Critical" ? "sev-critical" :
    severity === "High" ? "sev-high" :
    severity === "Medium" ? "sev-medium" :
    severity === "Low" ? "sev-low" : "sev-info";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${cls}`}>
      {severity}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const cls =
    status === "running" ? "status-running" :
    status === "completed" ? "status-completed" :
    status === "paused" ? "status-paused" :
    status === "stopped" ? "status-stopped" :
    status === "failed" ? "status-failed" : "status-queued";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium capitalize ${cls}`}>
      {status}
    </span>
  );
}

export default function App() {
  const [tab, setTab] = useState<NavTab>("new");
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingRecord | null>(null);
  const [screenshotUrl, setScreenshotUrl] = useState<string | null>(null);
  const [screenshotError, setScreenshotError] = useState<boolean>(false);
  const [findingNotes, setFindingNotes] = useState<string>("");
  const [notesSaved, setNotesSaved] = useState<boolean>(false);

  const [scanName, setScanName] = useState("Target Assessment");
  const [targetsRaw, setTargetsRaw] = useState("https://example.com");
  const [profile, setProfile] = useState<ScanProfile>("standard");
  const [config, setConfig] = useState<ScanConfig>(() => {
    try {
      const saved = localStorage.getItem("nyx_ollama_config");
      if (saved) {
        return {
          ...DEFAULT_CONFIG,
          ollama: { ...DEFAULT_CONFIG.ollama, ...JSON.parse(saved) },
        };
      }
    } catch { /* ignore malformed storage */ }
    return DEFAULT_CONFIG;
  });
  const [authCookiesRaw, setAuthCookiesRaw] = useState("");
  const [authHeadersRaw, setAuthHeadersRaw] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);

  const [baseScanId, setBaseScanId] = useState("");
  const [targetScanId, setTargetScanId] = useState("");
  const [diffResult, setDiffResult] = useState<ScanDiffResult | null>(null);
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [ollamaStatus, setOllamaStatus] = useState<{ state: string; message: string }>({ state: "idle", message: "" });
  const [ollamaGenerating, setOllamaGenerating] = useState(false);

  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState("");
  const [timeline, setTimeline] = useState<{ id: string; time: string; event: string; detail: string }[]>([]);
  const [radarNodes, setRadarNodes] = useState<RadarNode[]>([]);
  const [streamItems, setStreamItems] = useState<StreamItem[]>([]);
  const [checkActivity, setCheckActivity] = useState<Record<string, number>>({});
  const [selectedSurfaceUrl, setSelectedSurfaceUrl] = useState<string | null>(null);
  const [livePhase, setLivePhase] = useState<string>("idle");
  const [liveVisited, setLiveVisited] = useState<number | null>(null);
  const [correlationMode, setCorrelationMode] = useState<CorrelationMode>("all");
  const [selectedCorrelationKey, setSelectedCorrelationKey] = useState<string | null>(null);
  const [aiMessages, setAiMessages] = useState<{ role: "user" | "assistant"; text: string }[]>([]);
  const [aiInput, setAiInput] = useState("");
  const [aiSending, setAiSending] = useState(false);

  const refreshScans = useCallback(async () => {
    try {
      const list = await api.listScans();
      setScans(list);
      setSelectedScanId((prev) => {
        if (prev && list.some((s) => s.id === prev)) return prev;
        return list.length > 0 ? list[0].id : null;
      });
    } catch { /* backend starting */ }
  }, []);

  const loadFindings = useCallback(async (sid: string) => {
    try {
      const items = await api.getFindings(sid);
      setFindings(items);
      setSelectedFinding((prev) => {
        if (prev) {
          const match = items.find((f) => f.id === prev.id);
          if (match) return match;
        }
        return items[0] ?? null;
      });
    } catch {
      setFindings([]);
      setSelectedFinding(null);
    }
  }, []);

  useEffect(() => {
    refreshScans();
    const t = setInterval(refreshScans, 2000);
    return () => clearInterval(t);
  }, [refreshScans]);

  useEffect(() => {
    setTimeline([]);
    setRadarNodes([]);
    setStreamItems([]);
    setCheckActivity({});
    setSelectedSurfaceUrl(null);
    setLivePhase("idle");
    setLiveVisited(null);
    setSelectedCorrelationKey(null);
    if (selectedScanId) {
      loadFindings(selectedScanId);
    } else {
      setFindings([]);
      setSelectedFinding(null);
    }
  }, [selectedScanId, loadFindings]);

  useEffect(() => {
    if (!selectedScanId) return;
    const ws = new WebSocket(`ws://127.0.0.1:8765/ws/scans/${selectedScanId}`);
    ws.onmessage = (e) => {
      try {
        const ev = JSON.parse(e.data);
        const time = new Date().toLocaleTimeString();
        const evId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        if (ev.type === "check" && ev.check_id) {
          setCheckActivity((prev) => ({ ...prev, [ev.check_id]: Date.now() }));
          setLivePhase(ACTIVE_CHECK_SET.has(ev.check_id) ? "active" : "passive");
        } else if (ev.type === "timeline") {
          setTimeline((prev) =>
            [{ id: evId, time, event: `${ev.event} (${ev.status ?? "err"})`, detail: ev.url || "" }, ...prev].slice(0, 200)
          );
          if (ev.url) {
            setRadarNodes((prev) => {
              const exists = prev.find((n) => n.url === ev.url);
              if (exists) return prev.map((n) => n.url === ev.url ? { ...n, status: ev.status, lastActivity: Date.now() } : n);
              return [{ url: ev.url, status: ev.status, findings: [], lastActivity: Date.now() }, ...prev].slice(0, 48);
            });
            setLivePhase((p) => (p === "idle" ? "crawling" : p));
            setStreamItems((prev) =>
              [{ id: evId, time, url: ev.url, method: "GET", status: ev.status ?? "err", kind: "crawl" as const, detail: ev.url }, ...prev].slice(0, 40)
            );
          }
        } else if (ev.type === "finding" && ev.finding) {
          setTimeline((prev) =>
            [{ id: evId, time, event: `Finding: ${ev.finding.severity}`, detail: `${ev.finding.title} — ${ev.finding.url}` }, ...prev].slice(0, 200)
          );
          const f = ev.finding as FindingRecord;
          setRadarNodes((prev) => {
            const exists = prev.find((n) => n.url === f.url);
            if (exists) {
              return prev.map((n) => n.url === f.url ? { ...n, findings: [...n.findings, f], lastActivity: Date.now() } : n);
            }
            return [{ url: f.url, findings: [f], lastActivity: Date.now() }, ...prev].slice(0, 48);
          });
          setStreamItems((prev) => {
            const updated = prev.map((it) =>
              it.url === f.url && !it.severity ? { ...it, severity: f.severity } : it
            );
            return [{ id: evId, time, url: f.url, method: "GET", status: "HIT", kind: "finding" as const, detail: f.title, severity: f.severity }, ...updated].slice(0, 40);
          });
          if (f.check_id) {
            setCheckActivity((prev) => ({ ...prev, [f.check_id]: Date.now() }));
          }
          setFindings((prev) => (prev.some((x) => x.id === f.id) ? prev : [f, ...prev]));
          setSelectedFinding((prev) => prev ?? f);
        } else if (ev.type === "progress" && typeof ev.visited === "number") {
          setLiveVisited(ev.visited);
        } else if (ev.type === "status") {
          if (ev.status === "completed") {
            setLivePhase("completed");
            loadFindings(selectedScanId);
          }
          setTimeline((prev) =>
            [{ id: evId, time, event: `Status: ${ev.status}`, detail: ev.error || "" }, ...prev].slice(0, 200)
          );
          refreshScans();
        }
      } catch { /* ignore malformed ws event */ }
    };
    return () => ws.close();
  }, [selectedScanId, loadFindings, refreshScans]);

  useEffect(() => {
    let active = true;
    let objectUrl: string | null = null;
    setScreenshotUrl(null);
    setScreenshotError(false);
    setFindingNotes(selectedFinding?.notes ?? "");
    setNotesSaved(false);

    if (selectedFinding?.id && selectedFinding.screenshot_path) {
      api.getScreenshotBlob(selectedFinding.id)
        .then((blob) => {
          if (!active) return;
          objectUrl = URL.createObjectURL(blob);
          setScreenshotUrl(objectUrl);
        })
        .catch(() => {
          if (active) setScreenshotError(true);
        });
    }

    return () => {
      active = false;
      if (objectUrl) URL.revokeObjectURL(objectUrl);
    };
  }, [selectedFinding?.id, selectedFinding?.screenshot_path]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
      if (e.key === "Escape") setCmdOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const activeScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? scans[0] ?? null,
    [scans, selectedScanId]
  );

  const handleCreateScan = async () => {
    const targets = targetsRaw.split(/\r?\n|,/).map((s) => s.trim()).filter(Boolean);
    if (!targets.length) return;
    setActionError(null);
    try {
      const authPayload = {
        ...config.auth,
        cookies: config.auth.mode === "cookie" ? parseKeyValueLines(authCookiesRaw, "=") : {},
        headers: config.auth.mode === "header" ? parseKeyValueLines(authHeadersRaw, ":") : {},
      };
      const created = await api.createScan({
        name: scanName,
        targets,
        profile,
        config: { ...config, auth: authPayload, proxy_url: config.proxy_url || null },
      });
      setSelectedScanId(created.id);
      setTab("active");
      setTimeline([]);
      await refreshScans();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to start scan");
    }
  };

  const handleFindingPatch = async (findingId: string, patch: { severity?: Severity; status?: FindingStatus; notes?: string }) => {
    try {
      const updated = await api.updateFinding(findingId, patch);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? updated : f)));
      setSelectedFinding(updated);
      refreshScans();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to update finding");
    }
  };

  const handleCompare = async () => {
    if (!baseScanId || !targetScanId) return;
    try {
      setDiffResult(await api.compareScans(baseScanId, targetScanId));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to compare scans");
    }
  };

  async function handleExport(fmt: "html" | "json" | "csv" | "sarif" | "pdf") {
    if (!activeScan) return;
    setExportStatus(`Preparing ${fmt.toUpperCase()}...`);
    try {
      await api.downloadExport(activeScan.id, fmt, activeScan.name);
      setExportStatus(`${fmt.toUpperCase()} saved to Downloads.`);
      setTimeout(() => setExportStatus(null), 4000);
    } catch (err) {
      setExportStatus(`Export failed: ${err instanceof Error ? err.message : "error"}`);
      setTimeout(() => setExportStatus(null), 5000);
    }
  }

  async function handleRegenerateOllamaSummary() {
    if (!activeScan) return;
    setOllamaGenerating(true);
    setActionError(null);
    try {
      await api.regenerateOllamaSummary(activeScan.id, {
        host: config.ollama.host,
        model: config.ollama.model,
        enabled: true,
      });
      await refreshScans();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to generate Ollama summary");
    } finally {
      setOllamaGenerating(false);
    }
  }

  async function handleSaveAndTestOllama() {
    localStorage.setItem("nyx_ollama_config", JSON.stringify(config.ollama));
    setOllamaStatus({ state: "testing", message: "Testing..." });
    try {
      const data = await api.testOllama({ host: config.ollama.host, model: config.ollama.model });
      setOllamaStatus({ state: data.ok ? "success" : "error", message: data.message });
    } catch (err) {
      setOllamaStatus({ state: "error", message: err instanceof Error ? err.message : "Backend unreachable on :8765" });
    }
  }

  const handleAiSend = async () => {
    if (!aiInput.trim() || !activeScan || aiSending) return;
    const prompt = aiInput;
    setAiSending(true);
    setAiMessages((m) => [...m, { role: "user", text: prompt }]);
    setAiInput("");
    setAiMessages((m) => [...m, { role: "assistant", text: "Thinking..." }]);
    try {
      const data = await api.aiChat({
        scan_id: activeScan.id,
        prompt,
        model: config.ollama.model,
        host: config.ollama.host,
      });
      setAiMessages((m) => m.slice(0, -1).concat({ role: "assistant", text: data.reply || "No response." }));
    } catch {
      setAiMessages((m) => m.slice(0, -1).concat({ role: "assistant", text: "AI endpoint unavailable." }));
    } finally {
      setAiSending(false);
    }
  };

  const cmdActions = [
    { label: "New Scan", action: () => setTab("new") },
    { label: "Active Scans", action: () => setTab("active") },
    { label: "Results", action: () => setTab("results") },
    { label: "Attack Surface Graph", action: () => setTab("graph") },
    { label: "Timeline", action: () => setTab("timeline") },
    { label: "Scan Diff", action: () => setTab("history") },
    { label: "AI Chat", action: () => setTab("ai") },
    { label: "Reports", action: () => setTab("reports") },
    { label: "Settings", action: () => setTab("settings") },
    { label: "Start Scan", action: handleCreateScan },
  ].filter((a) => a.label.toLowerCase().includes(cmdQuery.toLowerCase()));

  const activeFindings = useMemo(() => findings.filter((f) => f.status !== "False Positive"), [findings]);
  const riskTotal = activeFindings.reduce((s, f) => s + (f.risk_score || 0), 0);
  const maxRisk = Math.max(1, activeFindings.length * 40);
  const compositeRiskPct = Math.min(100, Math.round((riskTotal / maxRisk) * 100));

  const correlationGroups = useMemo(() => {
    if (correlationMode === "all") return [];
    const map = new Map<string, number>();
    for (const f of findings) {
      const key =
        correlationMode === "url"
          ? f.url
          : `${f.owasp_category || "Other"} (${f.cwe_id || "—"})`;
      map.set(key, (map.get(key) || 0) + 1);
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
  }, [findings, correlationMode]);

  const filteredFindings = useMemo(() => {
    let list = findings;
    if (selectedSurfaceUrl) {
      list = list.filter((f) => f.url === selectedSurfaceUrl);
    }
    if (correlationMode === "url" && selectedCorrelationKey) {
      list = list.filter((f) => f.url === selectedCorrelationKey);
    } else if (correlationMode === "category" && selectedCorrelationKey) {
      list = list.filter((f) => `${f.owasp_category || "Other"} (${f.cwe_id || "—"})` === selectedCorrelationKey);
    }
    return list;
  }, [findings, selectedSurfaceUrl, correlationMode, selectedCorrelationKey]);

  return (
    <FluentProvider theme={webDarkTheme}>
      <div className="min-h-screen flex" style={{ background: "#000", color: "#d4d4d4", fontFamily: "Cascadia Mono, Consolas, monospace" }}>
        {/* Sidebar */}
        <aside className="sidebar w-60 flex flex-col justify-between p-4" style={{ borderRight: "1px solid #1a1a1a" }}>
          <div>
            <div className="mb-8">
              <div className="text-lg font-semibold tracking-wide" style={{ color: "#22c55e" }}>NYX</div>
              <div className="text-[11px] mt-0.5" style={{ color: "#525252" }}>VAPT</div>
            </div>
            <nav className="sidebar-nav" aria-label="Primary Navigation">
              {(
                [
                  ["new", "New Scan"],
                  ["active", "Active"],
                  ["results", "Findings"],
                  ["graph", "Surface"],
                  ["timeline", "Timeline"],
                  ["history", "Diff"],
                  ["reports", "Reports"],
                  ["ai", "AI Chat"],
                  ["settings", "Settings"],
                ] as [NavTab, string][]
              ).map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  className={`sidebar-nav-btn ${tab === value ? "active" : ""}`}
                  aria-current={tab === value ? "page" : undefined}
                  onClick={() => setTab(value)}
                >
                  {label}
                </button>
              ))}
            </nav>
          </div>
          <div className="text-[10px] px-1" style={{ color: "#3f3f3f" }}>
            ⌘K / Ctrl+K
          </div>
        </aside>

        <main className="flex-1 p-5 overflow-y-auto">
          {actionError && (
            <div className="pro-card p-3 mb-4 flex items-center justify-between text-xs" style={{ color: "#f87171", borderColor: "#7f1d1d" }}>
              <span>{actionError}</span>
              <Button size="small" appearance="subtle" onClick={() => setActionError(null)}>Dismiss</Button>
            </div>
          )}

          {tab === "new" && (
            <div className="pro-card p-6 max-w-4xl">
              <div className="section-title">NEW SCAN</div>
              <div className="section-sub">Configure target, profile, and options.</div>
              <div className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Name</label>
                  <Input value={scanName} onChange={(_, d) => setScanName(d.value)} />
                </div>
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Profile</label>
                  <Select value={profile} onChange={(_, d) => setProfile(d.value as ScanProfile)}>
                    <option value="quick">Quick</option>
                    <option value="standard">Standard</option>
                    <option value="deep">Deep</option>
                    <option value="custom">Custom</option>
                  </Select>
                </div>
              </div>
              <div>
                <label className="text-xs" style={{ color: "#737373" }}>Targets</label>
                <Textarea rows={3} value={targetsRaw} onChange={(_, d) => setTargetsRaw(d.value)} />
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Depth</label>
                  <Input type="number" value={String(config.max_depth)} onChange={(_, d) => setConfig({ ...config, max_depth: Number(d.value) || 1 })} />
                </div>
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Concurrency</label>
                  <Input type="number" value={String(config.concurrency)} onChange={(_, d) => setConfig({ ...config, concurrency: Number(d.value) || 4 })} />
                </div>
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Rate</label>
                  <Input type="number" step="0.5" value={String(config.requests_per_second)} onChange={(_, d) => setConfig({ ...config, requests_per_second: Number(d.value) || 1 })} />
                </div>
                <div>
                  <label className="text-xs" style={{ color: "#737373" }}>Criticality 1-10</label>
                  <Input type="number" value={String(config.asset_criticality)} onChange={(_, d) => setConfig({ ...config, asset_criticality: Number(d.value) || 5 })} />
                </div>
              </div>
              <div className="flex flex-wrap gap-4">
                <Switch label="Passive only" checked={config.passive_only} onChange={(_, d) => setConfig({ ...config, passive_only: d.checked })} />
                <Switch label="TLS Audit" checked={config.enable_tls_audit} onChange={(_, d) => setConfig({ ...config, enable_tls_audit: d.checked })} />
                <Switch label="JS Rendering" checked={config.enable_js_rendering} onChange={(_, d) => setConfig({ ...config, enable_js_rendering: d.checked })} />
                <Switch label="Screenshots" checked={config.enable_screenshots} onChange={(_, d) => setConfig({ ...config, enable_screenshots: d.checked })} />
                <Switch label="OOB Listener" checked={config.enable_oob} onChange={(_, d) => setConfig({ ...config, enable_oob: d.checked })} />
                <Switch label="Ollama" checked={config.ollama.enabled} onChange={(_, d) => setConfig({ ...config, ollama: { ...config.ollama, enabled: d.checked } })} />
              </div>
              <div>
                <label className="text-xs" style={{ color: "#737373" }}>Auth Mode</label>
                <Select value={config.auth.mode} onChange={(_, d) => setConfig({ ...config, auth: { ...config.auth, mode: d.value as AuthConfig["mode"] } })}>
                  <option value="none">None</option>
                  <option value="basic">Basic</option>
                  <option value="bearer">Bearer</option>
                  <option value="cookie">Cookie</option>
                  <option value="header">Header</option>
                </Select>
                {config.auth.mode === "basic" && (
                  <div className="grid grid-cols-2 gap-2 mt-2">
                    <Input placeholder="Username" value={config.auth.username} onChange={(_, d) => setConfig({ ...config, auth: { ...config.auth, username: d.value } })} />
                    <Input placeholder="Password" type="password" value={config.auth.password} onChange={(_, d) => setConfig({ ...config, auth: { ...config.auth, password: d.value } })} />
                  </div>
                )}
                {config.auth.mode === "bearer" && (
                  <Input className="mt-2" placeholder="Token" value={config.auth.token} onChange={(_, d) => setConfig({ ...config, auth: { ...config.auth, token: d.value } })} />
                )}
                {config.auth.mode === "cookie" && (
                  <Textarea
                    className="mt-2 w-full"
                    rows={2}
                    placeholder={"session_id=abc123\ncsrftoken=xyz789"}
                    value={authCookiesRaw}
                    onChange={(_, d) => setAuthCookiesRaw(d.value)}
                  />
                )}
                {config.auth.mode === "header" && (
                  <Textarea
                    className="mt-2 w-full"
                    rows={2}
                    placeholder={"X-API-Key: secret\nX-Custom-Auth: token"}
                    value={authHeadersRaw}
                    onChange={(_, d) => setAuthHeadersRaw(d.value)}
                  />
                )}
              </div>
              <Button appearance="primary" onClick={handleCreateScan}>START</Button>
              </div>
            </div>
          )}

          {tab === "active" && (
            <div className="space-y-3">
              <div className="section-title">ACTIVE SCANS</div>
              <div className="section-sub">Monitor, resume, or inspect running assessments.</div>
              {scans.length === 0 && (
                <div className="pro-card p-8 text-center" style={{ color: "#525252" }}>
                  No scans yet. Create one from New Scan.
                </div>
              )}
              {scans.map((s) => (
                <div key={s.id} className="pro-card p-3 flex items-center justify-between">
                  <div>
                    <div className="flex items-center gap-2">
                      <span>{s.name}</span>
                      <StatusBadge status={s.status} />
                      {s.phase && <span className="text-xs" style={{ color: "#737373" }}>{s.phase}</span>}
                    </div>
                    <div className="text-xs" style={{ color: "#737373" }}>
                      visited {s.counts.visited ?? 0}/{s.config.max_urls} · findings {s.counts.findings ?? 0} · confidence{" "}
                      <span style={{ color: "#a3e635" }}>
                        {s.status === "completed"
                          ? "100%"
                          : `${Math.min(99, Math.round(((s.counts.visited ?? 0) / Math.max(1, s.config.max_urls || 1)) * 100))}%`}
                      </span>
                    </div>
                    {s.error_message && (
                      <div className="text-xs mt-1" style={{ color: "#f87171" }}>
                        {s.error_message.slice(0, 180)}
                      </div>
                    )}
                  </div>
                  <div className="flex gap-2">
                    {s.resumable && <Button size="small" onClick={() => api.resumeScan(s.id).then(refreshScans).catch((e) => setActionError(e instanceof Error ? e.message : "Failed to resume scan"))}>Resume</Button>}
                    {s.status === "running" && <Button size="small" onClick={() => api.pauseScan(s.id).then(refreshScans).catch((e) => setActionError(e instanceof Error ? e.message : "Failed to pause scan"))}>Pause</Button>}
                    {(s.status === "running" || s.status === "paused") && (
                      <Button size="small" onClick={() => api.stopScan(s.id).then(refreshScans).catch((e) => setActionError(e instanceof Error ? e.message : "Failed to stop scan"))}>Stop</Button>
                    )}
                    <Button size="small" onClick={() => { setSelectedScanId(s.id); setTab("results"); }}>Open</Button>
                    <Button size="small" onClick={() => api.deleteScan(s.id).then(refreshScans).catch((e) => setActionError(e instanceof Error ? e.message : "Failed to delete scan"))}>Delete</Button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {tab === "results" && (
            <>
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 mb-4">
                <div className="lg:col-span-5">
                  <SeverityDistribution findings={filteredFindings} />
                </div>
                <div className="lg:col-span-7 pro-card p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div className="section-title">FINDINGS CORRELATION</div>
                    <div className="flex gap-1.5">
                      {(
                        [
                          ["all", "All"],
                          ["url", "By URL"],
                          ["category", "By OWASP / CWE"],
                        ] as [CorrelationMode, string][]
                      ).map(([mode, label]) => (
                        <button
                          key={mode}
                          type="button"
                          className="px-2 py-1 text-xs rounded border"
                          style={{
                            borderColor: correlationMode === mode ? "#22c55e" : "#1f1f1f",
                            color: correlationMode === mode ? "#a3e635" : "#737373",
                            background: correlationMode === mode ? "rgba(34,197,94,0.12)" : "transparent",
                          }}
                          onClick={() => {
                            setCorrelationMode(mode);
                            setSelectedCorrelationKey(null);
                          }}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                  {selectedSurfaceUrl && (
                    <div className="flex items-center justify-between gap-2 mb-2 px-2 py-1 rounded text-xs" style={{ background: "#0a1a10", border: "1px solid #14532d", color: "#a3e635" }}>
                      <span className="truncate">Filtered to URL: {selectedSurfaceUrl}</span>
                      <button
                        type="button"
                        className="text-[11px] underline shrink-0"
                        onClick={() => setSelectedSurfaceUrl(null)}
                      >
                        Clear
                      </button>
                    </div>
                  )}
                  {correlationMode === "all" ? (
                    <div className="text-xs" style={{ color: "#737373" }}>
                      Showing all {filteredFindings.length} finding(s). Switch to &ldquo;By URL&rdquo; or &ldquo;By OWASP / CWE&rdquo; to correlate and filter.
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-1.5 max-h-24 overflow-y-auto">
                      {correlationGroups.map(([key, count]) => {
                        const active = selectedCorrelationKey === key;
                        return (
                          <button
                            key={key}
                            type="button"
                            className="px-2 py-1 text-xs rounded border flex items-center gap-1.5 max-w-full"
                            style={{
                              borderColor: active ? "#22c55e" : "#1f1f1f",
                              color: active ? "#a3e635" : "#d4d4d4",
                              background: active ? "rgba(34,197,94,0.14)" : "#050505",
                            }}
                            onClick={() => setSelectedCorrelationKey(active ? null : key)}
                          >
                            <span className="truncate" style={{ maxWidth: 220 }}>{key}</span>
                            <span className="px-1 rounded text-[10px]" style={{ background: "#14281b", color: "#4ade80" }}>{count}</span>
                          </button>
                        );
                      })}
                      {correlationGroups.length === 0 && (
                        <div className="text-xs" style={{ color: "#525252" }}>No findings to group.</div>
                      )}
                    </div>
                  )}
                </div>
              </div>
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 space-y-2">
                <div className="flex justify-between items-center mb-2">
                  <div>
                    <div className="section-title">FINDINGS</div>
                    <div className="text-xs" style={{ color: "#525252" }}>{filteredFindings.length} items · Risk {compositeRiskPct}</div>
                  </div>
                  <Select value={selectedScanId ?? ""} onChange={(_, d) => setSelectedScanId(d.value)}>
                    {scans.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                  </Select>
                </div>
                <div className="text-xs mb-2" style={{ color: "#a3e635" }}>
                  Composite risk score based on severity, asset criticality, and exploitability.
                </div>
                {filteredFindings.length === 0 && (
                  <div className="pro-card p-5 text-xs text-center" style={{ color: "#525252" }}>
                    {findings.length === 0 ? "No findings recorded for this scan yet." : "No findings match the current filter."}
                  </div>
                )}
                {filteredFindings.map((f) => (
                  <div
                    key={f.id}
                    className={`finding-item p-2 cursor-pointer ${selectedFinding?.id === f.id ? "selected" : ""}`}
                    onClick={() => setSelectedFinding(f)}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <span className="text-sm leading-snug flex-1 min-w-0">{f.title}</span>
                      <span className="shrink-0"><SeverityBadge severity={f.severity} /></span>
                    </div>
                    <div className="text-xs truncate" style={{ color: "#737373" }}>{f.url}</div>
                    <div className="text-[10px]" style={{ color: "#525252" }}>
                      risk {f.risk_score || 0} · {f.compliance_tags?.slice(0, 2).join(", ")}
                    </div>
                  </div>
                ))}
              </div>
              <div className="lg:col-span-7">
                {selectedFinding ? (
                  <div className="pro-card p-4 space-y-3">
                    <div className="flex items-start justify-between gap-6">
                      <h3 className="text-base font-medium leading-snug flex-1 min-w-0">{selectedFinding.title}</h3>
                      <span
                        className="text-xs shrink-0 text-right px-2 py-0.5 rounded"
                        style={{ color: "#22C55E", background: "#050505", border: "1px solid #14281b", maxWidth: "42%" }}
                      >
                        {selectedFinding.owasp_category}
                      </span>
                    </div>
                    <div className="text-xs" style={{ color: "#737373" }}>{selectedFinding.url}</div>
                    <p className="text-sm">{selectedFinding.description}</p>
                    <div className="text-sm">{selectedFinding.remediation}</div>
                    <div className="text-xs" style={{ color: "#A3E635" }}>
                      Compliance: {selectedFinding.compliance_tags?.join(" · ") || "—"}
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <Select value={selectedFinding.status} onChange={(_, d) => handleFindingPatch(selectedFinding.id, { status: d.value as FindingStatus })}>
                        <option value="Open">Open</option>
                        <option value="Confirmed">Confirmed</option>
                        <option value="False Positive">False Positive</option>
                        <option value="Mitigated">Mitigated</option>
                      </Select>
                      <Select value={selectedFinding.severity} onChange={(_, d) => handleFindingPatch(selectedFinding.id, { severity: d.value as Severity })}>
                        <option value="Critical">Critical</option>
                        <option value="High">High</option>
                        <option value="Medium">Medium</option>
                        <option value="Low">Low</option>
                        <option value="Info">Info</option>
                      </Select>
                    </div>
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <label className="text-xs m-0" style={{ color: "#737373" }}>Analyst Notes</label>
                        {notesSaved && <span className="text-[11px]" style={{ color: "#22C55E" }}>Saved</span>}
                      </div>
                      <Textarea
                        className="w-full"
                        rows={2}
                        placeholder="Add triage notes, reproduction steps, or ticket ID..."
                        value={findingNotes}
                        onChange={(_, d) => { setFindingNotes(d.value); setNotesSaved(false); }}
                      />
                      <Button
                        size="small"
                        onClick={async () => {
                          await handleFindingPatch(selectedFinding.id, { notes: findingNotes });
                          setNotesSaved(true);
                        }}
                      >
                        Save Notes
                      </Button>
                    </div>
                    <pre
                      key={selectedFinding.id}
                      className="text-xs p-3 rounded"
                      style={{ background: "#0A0A0A", color: "#d4d4d4", border: "1px solid #1a1a1a", maxHeight: 220, overflow: "auto" }}
                    >
                      {selectedFinding.request_raw || "—"}{"\n---\n"}{selectedFinding.response_raw || "—"}
                    </pre>
                    {selectedFinding.screenshot_path && (
                      <div className="p-2 rounded space-y-2" style={{ background: "#0A0A0A", border: "1px solid #1a1a1a" }}>
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] uppercase tracking-wider" style={{ color: "#22C55E" }}>
                            Screenshot Evidence
                          </span>
                          <span className="text-[10px] truncate" style={{ color: "#737373" }} title={selectedFinding.screenshot_path}>
                            {selectedFinding.screenshot_path}
                          </span>
                        </div>
                        {screenshotUrl ? (
                          <img
                            src={screenshotUrl}
                            alt={`Screenshot for ${selectedFinding.title}`}
                            className="w-full rounded border object-contain"
                            style={{ maxHeight: 260, borderColor: "#14281b", background: "#000" }}
                          />
                        ) : screenshotError ? (
                          <div className="text-xs" style={{ color: "#737373" }}>
                            Screenshot file not found at saved path.
                          </div>
                        ) : (
                          <div className="text-xs" style={{ color: "#525252" }}>
                            Loading screenshot…
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="pro-card p-6 text-sm" style={{ color: "#737373" }}>Select a finding.</div>
                )}
              </div>
            </div>
            </>
          )}

          {tab === "graph" && (
            <div>
              <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
                <div className="xl:col-span-7">
                  <LiveCrawlRadar
                    nodes={radarNodes}
                    findings={findings}
                    isScanning={activeScan?.status === "running"}
                    selectedUrl={selectedSurfaceUrl}
                    onSelectUrl={(u) => setSelectedSurfaceUrl((prev) => (prev === u ? null : u))}
                  />
                </div>
                <div className="xl:col-span-5">
                  <SiteTree
                    nodes={radarNodes}
                    findings={findings}
                    seedTargets={activeScan?.targets ?? []}
                    selectedUrl={selectedSurfaceUrl}
                    onSelectUrl={(u) => setSelectedSurfaceUrl(u)}
                    onFilterFindings={(u) => {
                      setSelectedSurfaceUrl(u);
                      setTab("results");
                    }}
                  />
                </div>
              </div>
              <ScanPhaseBar
                status={activeScan?.status ?? "idle"}
                phase={activeScan?.phase === "analyzing" ? "analyzing" : livePhase}
                visited={Math.max(activeScan?.counts.visited ?? 0, liveVisited ?? 0, radarNodes.length)}
                maxUrls={activeScan?.config.max_urls ?? 250}
                checksCompleted={Object.keys(checkActivity).length}
                totalChecks={ALL_CHECK_IDS.length}
                passiveOnly={Boolean(activeScan?.config.passive_only)}
              />
              <LiveRequestStrip items={streamItems} />
              <RequestFlowStream items={streamItems} />
              <CheckHeatmap activity={checkActivity} checks={ALL_CHECK_IDS} />
            </div>
          )}

          {tab === "timeline" && (
            <div className="pro-card p-5 max-w-2xl">
              <div className="section-title">TIMELINE</div>
              <div className="section-sub">Events captured during the current or last scan.</div>
              {timeline.length === 0 && <div className="text-sm" style={{ color: "#737373" }}>Events appear here during a live scan.</div>}
              {timeline.map((ev) => (
                <div key={ev.id} className="timeline-item">
                  <div className="text-xs" style={{ color: "#A3E635" }}>{ev.time}</div>
                  <div className="text-sm">{ev.event}</div>
                  <div className="text-xs" style={{ color: "#737373" }}>{ev.detail}</div>
                </div>
              ))}
            </div>
          )}

          {tab === "history" && (
            <div className="pro-card p-5 max-w-2xl">
              <div className="section-title">SCAN DIFF</div>
              <div className="section-sub">Compare two scans to see new, fixed, and persistent findings.</div>
              <div className="flex gap-2">
                <Select value={baseScanId} onChange={(_, d) => setBaseScanId(d.value)}>
                  <option value="">Baseline</option>
                  {scans.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                </Select>
                <Select value={targetScanId} onChange={(_, d) => setTargetScanId(d.value)}>
                  <option value="">Target</option>
                  {scans.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                </Select>
                <Button onClick={handleCompare}>Run</Button>
              </div>
              {(!baseScanId || !targetScanId) && (
                <div className="text-xs mt-3" style={{ color: "#525252" }}>Select both a Baseline and Target scan to compare.</div>
              )}
              {diffResult && (
                <div className="space-y-3 mt-4">
                  <div className="grid grid-cols-3 gap-3">
                    <div className="pro-card p-3 text-center"><div className="text-xs">New</div><div className="text-2xl" style={{ color: "#f87171" }}>{diffResult.new?.length ?? 0}</div></div>
                    <div className="pro-card p-3 text-center"><div className="text-xs">Fixed</div><div className="text-2xl" style={{ color: "#22C55E" }}>{diffResult.fixed?.length ?? 0}</div></div>
                    <div className="pro-card p-3 text-center"><div className="text-xs">Still</div><div className="text-2xl" style={{ color: "#A3E635" }}>{diffResult.still_present?.length ?? 0}</div></div>
                  </div>
                  {diffResult.new.length > 0 && (
                    <div className="text-xs space-y-1">
                      <div style={{ color: "#f87171" }}>New Findings</div>
                      {diffResult.new.slice(0, 15).map((f) => (
                        <div key={f.id} className="truncate" style={{ color: "#d4d4d4" }}>+ [{f.severity}] {f.title} — {f.url}</div>
                      ))}
                    </div>
                  )}
                  {diffResult.fixed.length > 0 && (
                    <div className="text-xs space-y-1">
                      <div style={{ color: "#22C55E" }}>Fixed Findings</div>
                      {diffResult.fixed.slice(0, 15).map((f) => (
                        <div key={f.id} className="truncate" style={{ color: "#737373" }}>- [{f.severity}] {f.title} — {f.url}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {tab === "reports" && (
            activeScan ? (
              <div className="pro-card p-5 max-w-3xl space-y-3">
                <div className="section-title">EXPORT</div>
                <div className="section-sub">{activeScan.name}</div>
                <div className="flex flex-wrap gap-2">
                  {(["html", "json", "csv", "sarif", "pdf"] as const).map((fmt) => (
                    <Button key={fmt} appearance="outline" onClick={() => handleExport(fmt)}>
                      {fmt.toUpperCase()}
                    </Button>
                  ))}
                </div>
                {exportStatus && <div className="text-sm" style={{ color: "#A3E635" }}>{exportStatus}</div>}
                <div className="text-xs" style={{ color: "#737373" }}>Files land in Downloads as native HTML, JSON, CSV, SARIF, or PDF.</div>
                <div className="pt-4 border-t space-y-4" style={{ borderColor: "#1a1a1a" }}>
                  <div className="flex items-center justify-between">
                    <div className="text-sm font-semibold" style={{ color: "#22C55E" }}>
                      Ollama AI Report
                      {activeScan.ollama_summary?.source && (
                        <span className="ml-2 text-xs font-normal" style={{ color: "#737373" }}>
                          ({activeScan.ollama_summary.source})
                        </span>
                      )}
                    </div>
                    <Button size="small" onClick={handleRegenerateOllamaSummary} disabled={ollamaGenerating}>
                      {ollamaGenerating ? "Generating..." : activeScan.ollama_summary ? "Regenerate AI Report" : "Generate AI Report"}
                    </Button>
                  </div>

                  {activeScan.ollama_summary ? (
                    <div className="space-y-3">
                      <div>
                        <div className="text-xs uppercase tracking-wider" style={{ color: "#A3E635" }}>Executive Summary</div>
                        <p className="text-sm mt-1" style={{ color: "#e5e5e5" }}>
                          {activeScan.ollama_summary.executive_summary || "No executive summary generated."}
                        </p>
                      </div>

                      {activeScan.ollama_summary.business_impact && (
                        <div>
                          <div className="text-xs uppercase tracking-wider" style={{ color: "#A3E635" }}>Business Impact</div>
                          <p className="text-sm mt-1" style={{ color: "#d4d4d4" }}>
                            {activeScan.ollama_summary.business_impact}
                          </p>
                        </div>
                      )}

                      {activeScan.ollama_summary.prioritized_narrative && activeScan.ollama_summary.prioritized_narrative.length > 0 && (
                        <div>
                          <div className="text-xs uppercase tracking-wider" style={{ color: "#A3E635" }}>Prioritized Narrative</div>
                          <ul className="list-disc pl-5 mt-1 space-y-1 text-sm" style={{ color: "#d4d4d4" }}>
                            {activeScan.ollama_summary.prioritized_narrative.map((item, idx) => (
                              <li key={idx}>{item}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {activeScan.ollama_summary.remediation_guidance && activeScan.ollama_summary.remediation_guidance.length > 0 && (
                        <div>
                          <div className="text-xs uppercase tracking-wider" style={{ color: "#A3E635" }}>Remediation Guidance</div>
                          <ul className="list-disc pl-5 mt-1 space-y-1 text-sm" style={{ color: "#d4d4d4" }}>
                            {activeScan.ollama_summary.remediation_guidance.map((item, idx) => (
                              <li key={idx}>{item}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="text-sm" style={{ color: "#737373" }}>
                      No AI report generated for this scan yet. Click "Generate AI Report" above (or enable Ollama when starting a scan).
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="pro-card p-6 text-sm" style={{ color: "#737373" }}>No scan selected. Create or select a scan to export reports.</div>
            )
          )}

          {tab === "ai" && (
            <div className="pro-card p-5 max-w-3xl space-y-3">
              <div className="section-title">AI CHAT</div>
              <div className="section-sub">
                {activeScan ? `Ask questions about findings from "${activeScan.name}".` : "Select or run a scan first to chat over findings."}
              </div>
              <div className="space-y-2 max-h-96 overflow-y-auto">
                {aiMessages.length === 0 && (
                  <div className="text-xs" style={{ color: "#525252" }}>
                    {activeScan ? "No messages yet. Ask about severity, remediation, or business impact." : "No active scan selected."}
                  </div>
                )}
                {aiMessages.map((m, i) => (
                  <div key={i} className="text-sm" style={{ color: m.role === "user" ? "#A3E635" : "#d4d4d4" }}>
                    <span style={{ color: "#22C55E" }}>{m.role === "user" ? "> " : "ai "}</span>
                    {m.text}
                  </div>
                ))}
              </div>
              <div className="flex gap-2">
                <Input
                  className="flex-1"
                  disabled={!activeScan || aiSending}
                  value={aiInput}
                  onChange={(_, d) => setAiInput(d.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleAiSend()}
                  placeholder={activeScan ? "Explain this finding to a stakeholder..." : "Run or select a scan to enable AI chat"}
                />
                <Button disabled={!activeScan || aiSending} onClick={handleAiSend}>
                  {aiSending ? "..." : "Send"}
                </Button>
              </div>
            </div>
          )}

          {tab === "settings" && (
            <div className="pro-card p-5 max-w-xl space-y-3">
              <div className="section-title">SETTINGS</div>
              <div className="section-sub">Ollama connection and model.</div>
              <Switch label="Enable Ollama" checked={config.ollama.enabled} onChange={(_, d) => setConfig({ ...config, ollama: { ...config.ollama, enabled: d.checked } })} />
              <Input value={config.ollama.host} onChange={(_, d) => setConfig({ ...config, ollama: { ...config.ollama, host: d.value } })} />
              <Input value={config.ollama.model} onChange={(_, d) => setConfig({ ...config, ollama: { ...config.ollama, model: d.value } })} />
              <Button onClick={handleSaveAndTestOllama}>Test Connection</Button>
              {ollamaStatus.state !== "idle" && (
                <div className="text-sm" style={{ color: ollamaStatus.state === "success" ? "#22C55E" : "#f87171" }}>
                  {ollamaStatus.message}
                </div>
              )}
            </div>
          )}
        </main>
      </div>

      {cmdOpen && (
        <div className="cmd-overlay" onClick={() => setCmdOpen(false)}>
          <div className="cmd-box" onClick={(e) => e.stopPropagation()}>
            <Input
              autoFocus
              placeholder="Type a command..."
              value={cmdQuery}
              onChange={(_, d) => setCmdQuery(d.value)}
              style={{ border: "none", background: "transparent", fontFamily: "monospace" }}
            />
            <div className="max-h-64 overflow-y-auto">
              {cmdActions.map((a) => (
                <div
                  key={a.label}
                  className="cmd-item px-3 py-2 cursor-pointer text-sm"
                  style={{ borderTop: "1px solid #1a1a1a" }}
                  onClick={() => { a.action(); setCmdOpen(false); setCmdQuery(""); }}
                >
                  {a.label}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </FluentProvider>
  );
}
