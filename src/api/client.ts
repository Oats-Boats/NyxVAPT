import {
  AiChatResponse,
  FindingRecord,
  FindingStatus,
  OllamaTestResponse,
  OpenApiImportResponse,
  ScanConfig,
  ScanDiffResult,
  ScanProfile,
  ScanRecord,
  Severity,
  TrafficListResponse,
  TrafficRecordItem,
} from "../types/scan";

const BASE = "http://127.0.0.1:8765";

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`API ${res.status}: ${errText || res.statusText}`);
  }
  return res.json();
}

export const api = {
  listScans: (): Promise<ScanRecord[]> => jsonFetch(`${BASE}/scans`),
  createScan: (payload: { name: string; targets: string[]; profile: ScanProfile; config: ScanConfig }): Promise<ScanRecord> =>
    jsonFetch(`${BASE}/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  resumeScan: (id: string): Promise<ScanRecord> =>
    jsonFetch(`${BASE}/scans/${id}/resume`, { method: "POST" }),
  pauseScan: (id: string): Promise<ScanRecord> =>
    jsonFetch(`${BASE}/scans/${id}/pause`, { method: "POST" }),
  stopScan: (id: string): Promise<ScanRecord> =>
    jsonFetch(`${BASE}/scans/${id}/stop`, { method: "POST" }),
  deleteScan: async (id: string): Promise<void> => {
    const res = await fetch(`${BASE}/scans/${id}`, { method: "DELETE" });
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`Delete failed (${res.status}): ${errText || res.statusText}`);
    }
  },
  getFindings: (scanId: string): Promise<FindingRecord[]> =>
    jsonFetch(`${BASE}/scans/${scanId}/findings`),
  getScreenshotBlob: async (findingId: string): Promise<Blob> => {
    const res = await fetch(`${BASE}/findings/${findingId}/screenshot`);
    if (!res.ok) throw new Error(`Screenshot unavailable (${res.status})`);
    return res.blob();
  },
  updateFinding: (findingId: string, patch: { severity?: Severity; status?: FindingStatus; notes?: string }): Promise<FindingRecord> =>
    jsonFetch(`${BASE}/findings/${findingId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    }),
  regenerateOllamaSummary: (scanId: string, payload: { host: string; model: string; enabled: boolean }): Promise<ScanRecord> =>
    jsonFetch(`${BASE}/scans/${scanId}/ollama-summary`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  testOllama: (payload: { host: string; model: string }): Promise<OllamaTestResponse> =>
    jsonFetch(`${BASE}/ollama/test`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  aiChat: (payload: { scan_id: string; prompt: string; host: string; model: string }): Promise<AiChatResponse> =>
    jsonFetch(`${BASE}/ai/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  compareScans: (baseId: string, targetId: string): Promise<ScanDiffResult> =>
    jsonFetch(`${BASE}/compare/${baseId}/${targetId}`),
  importOpenApi: (payload: { base_url: string; spec: Record<string, unknown> }): Promise<OpenApiImportResponse> =>
    jsonFetch(`${BASE}/openapi/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  recordTraffic: (item: Omit<TrafficRecordItem, "id">): Promise<{ ok: boolean; id: string }> =>
    jsonFetch(`${BASE}/traffic/record`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(item),
    }),
  listTraffic: (): Promise<TrafficListResponse> => jsonFetch(`${BASE}/traffic`),
  clearTraffic: (): Promise<{ ok: boolean }> =>
    jsonFetch(`${BASE}/traffic/clear`, { method: "POST" }),
  exportUrl: (scanId: string, fmt: "json" | "csv" | "sarif" | "html" | "pdf") =>
    `${BASE}/scans/${scanId}/export/${fmt}`,

  downloadExport: async (scanId: string, fmt: "json" | "csv" | "sarif" | "html" | "pdf", scanName: string) => {
    const url = `${BASE}/scans/${scanId}/export/${fmt}`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Export failed (${res.status})`);
    const blob = await res.blob();

    const ext = fmt === "sarif" ? "sarif.json" : fmt;
    const safeName = scanName.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 60) || "scan";
    const filename = `NyxVAPT_${safeName}.${ext}`;

    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = objectUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(objectUrl);
  },
};
