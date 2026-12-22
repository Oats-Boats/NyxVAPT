import React, { useEffect, useMemo, useState } from "react";
import { FindingRecord, Severity } from "../types/scan";

export interface RadarNode {
  url: string;
  status?: number;
  method?: string;
  findings: FindingRecord[];
  lastActivity: number;
}

export interface StreamItem {
  id: string;
  time: string;
  url: string;
  method?: string;
  status?: number | string;
  kind: "crawl" | "finding" | "status";
  detail: string;
  severity?: Severity;
}

const SEV_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

const SEV_COLOR: Record<Severity, string> = {
  Critical: "#f87171",
  High: "#fb923c",
  Medium: "#facc15",
  Low: "#a3e635",
  Info: "#22c55e",
};

function highestSeverity(list: FindingRecord[]): Severity | undefined {
  let best: Severity | undefined;
  let bestRank = 0;
  for (const f of list) {
    const r = SEV_RANK[f.severity] || 0;
    if (r > bestRank) {
      bestRank = r;
      best = f.severity;
    }
  }
  return best;
}

interface RadarProps {
  nodes: RadarNode[];
  findings: FindingRecord[];
  isScanning?: boolean;
  selectedUrl?: string | null;
  onSelectUrl?: (url: string) => void;
}

export function LiveCrawlRadar({ nodes, findings, isScanning = false, selectedUrl = null, onSelectUrl }: RadarProps) {
  const effectiveNodes = useMemo(() => {
    if (nodes.length > 0) return nodes;
    const byUrl = new Map<string, FindingRecord[]>();
    for (const f of findings) {
      const bucket = byUrl.get(f.url) ?? [];
      bucket.push(f);
      byUrl.set(f.url, bucket);
    }
    return Array.from(byUrl.entries()).map(([url, list]) => ({
      url,
      findings: list,
      lastActivity: 0,
    }));
  }, [nodes, findings]);

  const unique = effectiveNodes.slice(0, 36);
  const centerX = 400;
  const centerY = 220;
  const maxR = 180;

  return (
    <div className="pro-card p-5">
      <div className="flex items-center justify-between gap-2">
        <div>
          <div className="section-title">LIVE CRAWL RADAR</div>
          <div className="section-sub">Real-time scan theater — click any node to inspect or filter findings.</div>
        </div>
        {isScanning && (
          <span className="text-[11px] px-2 py-0.5 rounded" style={{ background: "#0a1a10", color: "#4ade80", border: "1px solid #14532d" }}>
            SWEEPING
          </span>
        )}
      </div>
      <svg width="100%" height="440" viewBox="0 0 800 440" style={{ background: "#000", borderRadius: 8, border: "1px solid #14281b", boxShadow: "inset 0 0 40px rgba(34, 197, 94, 0.04)" }}>
        <defs>
          <radialGradient id="nyxSweepGrad" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#22c55e" stopOpacity="0.45" />
            <stop offset="60%" stopColor="#22c55e" stopOpacity="0.12" />
            <stop offset="100%" stopColor="#22c55e" stopOpacity="0" />
          </radialGradient>
          <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="coloredBlur" />
            <feMerge>
              <feMergeNode in="coloredBlur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        {/* concentric rings */}
        {[1, 2, 3, 4].map((i) => (
          <circle
            key={i}
            cx={centerX}
            cy={centerY}
            r={(maxR / 4) * i}
            fill="none"
            stroke="#14281b"
            strokeWidth={i === 4 ? "1.2" : "0.8"}
            strokeOpacity={0.8}
          />
        ))}
        {/* subtle crosshairs */}
        <line x1={centerX - maxR} y1={centerY} x2={centerX + maxR} y2={centerY} stroke="#0f1f15" strokeWidth="0.8" />
        <line x1={centerX} y1={centerY - maxR} x2={centerX} y2={centerY + maxR} stroke="#0f1f15" strokeWidth="0.8" />

        {/* rotating radar sweep wedge */}
        <g className={isScanning ? "radar-sweep" : undefined} opacity={isScanning ? 1 : 0.3}>
          <path
            d={`M ${centerX} ${centerY} L ${centerX} ${centerY - maxR} A ${maxR} ${maxR} 0 0 1 ${centerX + Math.round(maxR * 0.5)} ${centerY - Math.round(maxR * 0.866)} Z`}
            fill="url(#nyxSweepGrad)"
          />
          <line x1={centerX} y1={centerY} x2={centerX} y2={centerY - maxR} stroke="#a3e635" strokeWidth="1.5" strokeOpacity="0.85" filter="url(#glow)" />
        </g>

        {/* docking arcs & nodes */}
        {unique.map((n, i) => {
          const angle = (i / Math.max(unique.length, 1)) * Math.PI * 2 - Math.PI / 2;
          const r = 68 + (i % 5) * 26;
          const x = centerX + Math.cos(angle) * r;
          const y = centerY + Math.sin(angle) * r;
          const hasFinding = n.findings.length > 0;
          const sev = highestSeverity(n.findings);
          const stroke = sev ? SEV_COLOR[sev] : "#22c55e";
          const isSelected = selectedUrl === n.url;
          return (
            <g
              key={n.url}
              style={{ cursor: onSelectUrl ? "pointer" : "default" }}
              onClick={() => onSelectUrl?.(n.url)}
            >
              <line
                className="radar-arc"
                x1={centerX}
                y1={centerY}
                x2={x}
                y2={y}
                stroke={stroke}
                strokeWidth={isSelected ? "1.4" : "0.7"}
                strokeOpacity={isSelected ? "0.7" : "0.28"}
              />
              {hasFinding && (
                <circle
                  key={`${n.url}-${n.findings.length}`}
                  className="radar-pulse-once"
                  cx={x}
                  cy={y}
                  r="14"
                  fill="none"
                  stroke={stroke}
                  strokeWidth="1.5"
                />
              )}
              {isSelected && (
                <circle cx={x} cy={y} r="15" fill="none" stroke="#a3e635" strokeWidth="1.5" strokeDasharray="3 2" />
              )}
              <circle
                className="radar-node"
                cx={x}
                cy={y}
                r={isSelected ? "11" : "9"}
                fill="#0c0c0c"
                stroke={stroke}
                strokeWidth={isSelected ? "2" : "1.5"}
              />
              <text x={x} y={y + 21} textAnchor="middle" fill={isSelected ? "#a3e635" : "#737373"} fontSize="8" fontFamily="monospace">
                {n.url.replace(/^https?:\/\//, "").slice(0, 18)}
              </text>
            </g>
          );
        })}

        {/* center target */}
        <circle cx={centerX} cy={centerY} r="26" fill="#0c0c0c" stroke="#22c55e" strokeWidth="2" />
        <text x={centerX} y={centerY + 4} textAnchor="middle" fill="#a3e635" fontSize="11" fontFamily="monospace">
          TARGET
        </text>
        <text x="16" y="24" fill="#22c55e" fontSize="12" fontFamily="monospace">
          {effectiveNodes.length} URLs · {findings.length} findings
        </text>
      </svg>
    </div>
  );
}

interface PhaseBarProps {
  status: string;
  phase: string;
  visited: number;
  maxUrls: number;
  checksCompleted: number;
  totalChecks: number;
  passiveOnly: boolean;
}

const PHASE_STEPS = [
  { id: "crawling", label: "Crawling" },
  { id: "passive", label: "Passive checks" },
  { id: "active", label: "Active checks" },
  { id: "analysis", label: "Analysis" },
] as const;

export function ScanPhaseBar({
  status,
  phase,
  visited,
  maxUrls,
  checksCompleted,
  totalChecks,
  passiveOnly,
}: PhaseBarProps) {
  const safeMax = Math.max(1, maxUrls || 1);
  const progressPct =
    status === "completed"
      ? 100
      : Math.min(99, Math.round((visited / safeMax) * 100));

  const urlRatio = status === "completed" ? 1 : Math.min(1, visited / safeMax);
  const checkRatio = Math.min(1, checksCompleted / Math.max(1, totalChecks));
  const confidencePct = Math.round((urlRatio * 0.55 + checkRatio * 0.45) * 100);

  const activeIdx =
    status === "completed"
      ? 4
      : phase === "analyzing"
      ? 3
      : phase === "active"
      ? 2
      : phase === "passive"
      ? 1
      : visited > 0 || status === "running"
      ? 0
      : -1;

  return (
    <div className="pro-card p-4 mt-3">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
        <div className="flex items-center gap-2 flex-wrap">
          {PHASE_STEPS.map((step, idx) => {
            const skipped = passiveOnly && step.id === "active";
            const done = activeIdx > idx && !skipped;
            const current = activeIdx === idx && !skipped;
            return (
              <div
                key={step.id}
                className="px-2.5 py-1 rounded text-xs border"
                style={{
                  borderColor: current ? "#22c55e" : done ? "#14532d" : "#1f1f1f",
                  color: skipped ? "#525252" : current ? "#a3e635" : done ? "#4ade80" : "#737373",
                  background: current ? "rgba(34,197,94,0.14)" : done ? "rgba(34,197,94,0.06)" : "transparent",
                  textDecoration: skipped ? "line-through" : "none",
                }}
              >
                {idx + 1}. {step.label}
              </div>
            );
          })}
        </div>
        <div className="flex items-center gap-4 text-xs">
          <span style={{ color: "#737373" }}>
            Progress <strong style={{ color: "#a3e635" }}>{progressPct}%</strong>
          </span>
          <span style={{ color: "#737373" }}>
            Coverage Confidence{" "}
            <strong style={{ color: confidencePct >= 70 ? "#22c55e" : confidencePct >= 35 ? "#facc15" : "#a3a3a3" }}>
              {confidencePct}%
            </strong>
          </span>
        </div>
      </div>
      <div className="w-full h-1.5 rounded overflow-hidden" style={{ background: "#111" }}>
        <div
          className="h-full rounded transition-all duration-300"
          style={{ width: `${progressPct}%`, background: "linear-gradient(90deg, #16a34a, #a3e635)" }}
        />
      </div>
    </div>
  );
}

interface SiteTreeProps {
  nodes: RadarNode[];
  findings: FindingRecord[];
  seedTargets: string[];
  selectedUrl: string | null;
  onSelectUrl: (url: string) => void;
  onFilterFindings: (url: string) => void;
}

export function SiteTree({
  nodes,
  findings,
  seedTargets,
  selectedUrl,
  onSelectUrl,
  onFilterFindings,
}: SiteTreeProps) {
  const [collapsedHosts, setCollapsedHosts] = useState<Record<string, boolean>>({});
  const [filterText, setFilterText] = useState("");

  const grouped = useMemo(() => {
    const findingsByUrl = new Map<string, FindingRecord[]>();
    for (const f of findings) {
      const list = findingsByUrl.get(f.url) ?? [];
      list.push(f);
      findingsByUrl.set(f.url, list);
    }

    const allUrls = new Set<string>();
    for (const t of seedTargets) allUrls.add(t);
    for (const n of nodes) allUrls.add(n.url);
    for (const f of findings) allUrls.add(f.url);

    const byOrigin = new Map<string, { url: string; path: string; findings: FindingRecord[] }[]>();
    const q = filterText.trim().toLowerCase();

    for (const u of allUrls) {
      if (q && !u.toLowerCase().includes(q)) continue;
      let origin = u;
      let path = "/";
      try {
        const parsed = new URL(u);
        origin = parsed.origin;
        path = (parsed.pathname || "/") + (parsed.search || "");
      } catch {
        origin = u;
        path = "/";
      }
      const bucket = byOrigin.get(origin) ?? [];
      bucket.push({ url: u, path, findings: findingsByUrl.get(u) ?? [] });
      byOrigin.set(origin, bucket);
    }

    for (const list of byOrigin.values()) {
      list.sort((a, b) => a.path.localeCompare(b.path));
    }
    return Array.from(byOrigin.entries());
  }, [nodes, findings, seedTargets, filterText]);

  return (
    <div className="pro-card p-4">
      <div className="flex items-center justify-between gap-2 mb-2">
        <div>
          <div className="section-title">SITE TREE</div>
          <div className="section-sub">Hierarchical attack surface — click a path to highlight or filter findings.</div>
        </div>
        <input
          type="text"
          value={filterText}
          onChange={(e) => setFilterText(e.target.value)}
          placeholder="Filter paths..."
          className="px-2 py-1 text-xs rounded border outline-none"
          style={{ background: "#000", borderColor: "#1f1f1f", color: "#d4d4d4", width: 170 }}
        />
      </div>
      <div className="max-h-72 overflow-y-auto space-y-2 pr-1">
        {grouped.length === 0 && (
          <div className="text-xs" style={{ color: "#525252" }}>
            No endpoints discovered yet.
          </div>
        )}
        {grouped.map(([origin, children]) => {
          const isCollapsed = Boolean(collapsedHosts[origin]);
          const hostFindings = children.reduce((sum, c) => sum + c.findings.length, 0);
          return (
            <div key={origin} className="border rounded" style={{ borderColor: "#1a1a1a", background: "#050505" }}>
              <button
                type="button"
                className="w-full flex items-center justify-between px-3 py-1.5 text-left text-xs"
                style={{ color: "#22c55e" }}
                onClick={() => setCollapsedHosts((prev) => ({ ...prev, [origin]: !prev[origin] }))}
              >
                <span className="truncate font-semibold">
                  {isCollapsed ? "▸ " : "▾ "}
                  {origin}
                </span>
                <span className="flex items-center gap-2 shrink-0">
                  <span style={{ color: "#737373" }}>{children.length} paths</span>
                  {hostFindings > 0 && (
                    <span className="px-1.5 py-0.5 rounded text-[10px]" style={{ background: "#1a0a0a", color: "#f87171", border: "1px solid #3f1a1a" }}>
                      {hostFindings}
                    </span>
                  )}
                </span>
              </button>
              {!isCollapsed && (
                <div className="border-t divide-y" style={{ borderColor: "#141414" }}>
                  {children.slice(0, 120).map((child) => {
                    const isSel = selectedUrl === child.url;
                    const sev = highestSeverity(child.findings);
                    return (
                      <div
                        key={child.url}
                        className="flex items-center justify-between gap-2 px-4 py-1 text-xs cursor-pointer"
                        style={{
                          background: isSel ? "rgba(34,197,94,0.12)" : "transparent",
                          borderColor: "#111",
                        }}
                        onClick={() => onSelectUrl(child.url)}
                      >
                        <span className="truncate" style={{ color: isSel ? "#a3e635" : "#d4d4d4" }} title={child.url}>
                          {child.path}
                        </span>
                        <div className="flex items-center gap-2 shrink-0">
                          {child.findings.length > 0 && (
                            <span
                              className="px-1.5 py-0.5 rounded text-[10px]"
                              style={{
                                background: "#111",
                                color: sev ? SEV_COLOR[sev] : "#a3e635",
                                border: `1px solid ${sev ? SEV_COLOR[sev] : "#22c55e"}44`,
                              }}
                            >
                              {child.findings.length}
                            </span>
                          )}
                          <button
                            type="button"
                            className="text-[10px] px-1.5 py-0.5 rounded border"
                            style={{ borderColor: "#1f1f1f", color: "#4ade80" }}
                            onClick={(e) => {
                              e.stopPropagation();
                              onFilterFindings(child.url);
                            }}
                          >
                            Findings
                          </button>
                        </div>
                      </div>
                    );
                  })}
                  {children.length > 120 && (
                    <div className="px-4 py-1 text-[10px]" style={{ color: "#525252" }}>
                      Showing first 120 of {children.length} paths — use filter above to narrow.
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface RequestStripProps {
  items: StreamItem[];
}

export function LiveRequestStrip({ items }: RequestStripProps) {
  const [open, setOpen] = useState(true);
  const recent = items.slice(0, 10);

  return (
    <div className="pro-card p-3 mt-3">
      <div className="flex items-center justify-between">
        <div className="text-xs font-semibold tracking-wider" style={{ color: "#22c55e" }}>
          LIVE REQUEST STRIP ({recent.length})
        </div>
        <button
          type="button"
          className="text-[11px] px-2 py-0.5 rounded border"
          style={{ borderColor: "#1f1f1f", color: "#a3e635" }}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? "Collapse" : "Expand"}
        </button>
      </div>
      {open && (
        <div className="mt-2 space-y-1 max-h-40 overflow-y-auto">
          {recent.length === 0 && (
            <div className="text-xs" style={{ color: "#525252" }}>
              No live requests captured yet.
            </div>
          )}
          {recent.map((it) => (
            <div key={it.id} className="stream-item flex items-center gap-2 text-xs py-0.5 border-b border-[#141414]">
              <span className="px-1 rounded text-[10px]" style={{ background: "#0a1a10", color: "#4ade80" }}>
                {it.method || "GET"}
              </span>
              <span style={{ color: "#a3e635", minWidth: 36 }}>
                {it.status ?? "—"}
              </span>
              <span className="truncate flex-1" style={{ color: "#d4d4d4" }} title={it.url}>
                {it.url.replace(/^https?:\/\//, "").slice(0, 64)}
              </span>
              {it.severity && (
                <span
                  className="inline-block w-2 h-2 rounded-full shrink-0"
                  title={`${it.severity} finding raised`}
                  style={{ background: SEV_COLOR[it.severity], boxShadow: `0 0 6px ${SEV_COLOR[it.severity]}` }}
                />
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

interface StreamProps {
  items: StreamItem[];
}

export function RequestFlowStream({ items }: StreamProps) {
  return (
    <div className="pro-card p-4 mt-4">
      <div className="section-title">REQUEST FLOW</div>
      <div className="section-sub">Recent requests and findings as they occur.</div>
      <div className="space-y-1 max-h-48 overflow-y-auto">
        {items.length === 0 && <div className="text-xs" style={{ color: "#525252" }}>Waiting for activity…</div>}
        {items.slice(0, 12).map((it) => (
          <div key={it.id} className="stream-item flex items-center gap-2 text-xs py-1 border-b border-[#1a1a1a]">
            <span style={{ color: "#525252", minWidth: 64 }}>{it.time}</span>
            <span
              className="px-1.5 py-0.5 rounded"
              style={{
                background: it.kind === "finding" ? "#1a0a0a" : "#0a1a10",
                color: it.kind === "finding" ? "#f87171" : "#4ade80",
              }}
            >
              {it.kind}
            </span>
            <span className="truncate" style={{ color: "#d4d4d4" }}>{it.detail || it.url}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

interface HeatmapProps {
  activity: Record<string, number>;
  checks: string[];
}

export function CheckHeatmap({ activity, checks }: HeatmapProps) {
  const [now, setNow] = useState(() => Date.now());
  const hasRecent = Object.values(activity).some((ts) => now - ts < 4000);

  useEffect(() => {
    if (!hasRecent) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [hasRecent, activity]);

  return (
    <div className="pro-card p-4 mt-4">
      <div className="section-title">CHECK ACTIVITY</div>
      <div className="section-sub">Which checks have recently run.</div>
      <div className="flex flex-wrap gap-2 mt-2">
        {checks.map((cid) => {
          const active = Boolean(activity[cid] && now - activity[cid] < 4000);
          return (
            <div
              key={cid}
              className={`heatmap-cell px-2 py-1 text-xs rounded border ${active ? "flash" : ""}`}
              style={{
                borderColor: active ? "#22c55e" : "#1f1f1f",
                color: active ? "#a3e635" : "#737373",
                background: active ? "rgba(34,197,94,0.08)" : "transparent",
              }}
            >
              {cid}
            </div>
          );
        })}
      </div>
    </div>
  );
}

interface SevProps {
  findings: FindingRecord[];
}

export function SeverityDistribution({ findings }: SevProps) {
  const counts: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  findings.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  const total = findings.length || 1;
  const order: Severity[] = ["Critical", "High", "Medium", "Low", "Info"];
  const colors: Record<Severity, string> = {
    Critical: "#f87171",
    High: "#fb923c",
    Medium: "#facc15",
    Low: "#86efac",
    Info: "#a3a3a3",
  };

  return (
    <div className="pro-card p-4">
      <div className="section-title">SEVERITY</div>
      <div className="space-y-1.5 mt-2">
        {order.map((s) => (
          <div key={s} className="flex items-center gap-2 text-xs">
            <span style={{ width: 64, color: colors[s] }}>{s}</span>
            <div className="flex-1 h-2 bg-[#111] rounded overflow-hidden">
              <div
                className="severity-bar h-full rounded"
                style={{ width: `${(counts[s] / total) * 100}%`, background: colors[s] }}
              />
            </div>
            <span style={{ width: 28, textAlign: "right", color: "#737373" }}>{counts[s]}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
