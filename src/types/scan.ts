export type ScanProfile = "quick" | "standard" | "deep" | "custom";
export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";
export type FindingStatus = "Open" | "Confirmed" | "False Positive" | "Mitigated";

export interface AuthConfig {
  mode: "none" | "cookie" | "header" | "basic" | "bearer";
  cookies: Record<string, string>;
  headers: Record<string, string>;
  username: string;
  password: string;
  token: string;
}

export interface OllamaConfig {
  enabled: boolean;
  host: string;
  model: string;
  timeout_seconds: number;
}

export interface ScanConfig {
  max_depth: number;
  max_urls: number;
  concurrency: number;
  requests_per_second: number;
  polite_delay_ms: number;
  request_timeout_s: number;
  user_agent: string;
  proxy_url?: string | null;
  enable_js_rendering: boolean;
  enable_port_scan: boolean;
  enable_subdomain_enum: boolean;
  enable_tls_audit: boolean;
  enabled_checks: string[];
  auth: AuthConfig;
  ollama: OllamaConfig;
  passive_only?: boolean;
  asset_criticality?: number;
  enable_screenshots?: boolean;
  enable_oob?: boolean;
}

export interface ScanRecord {
  id: string;
  name: string;
  targets: string[];
  profile: ScanProfile;
  config: ScanConfig;
  status: string;
  phase: string;
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
  resumable: boolean;
  counts: Record<string, number>;
  ollama_summary?: {
    source?: string;
    executive_summary?: string;
    prioritized_narrative?: string[];
    business_impact?: string;
    remediation_guidance?: string[];
  } | null;
  error_message?: string | null;
}

export interface FindingRecord {
  id: string;
  scan_id: string;
  fingerprint: string;
  title: string;
  check_id: string;
  owasp_category: string;
  cwe_id: string;
  severity: Severity;
  status: FindingStatus;
  url: string;
  parameter?: string | null;
  description: string;
  remediation: string;
  request_raw?: string | null;
  response_raw?: string | null;
  screenshot_path?: string | null;
  notes: string;
  created_at: string;
  compliance_tags?: string[];
  risk_score?: number;
}

export interface ScanDiffResult {
  base_scan_id: string;
  target_scan_id: string;
  new: FindingRecord[];
  fixed: FindingRecord[];
  still_present: FindingRecord[];
}

export interface OllamaTestResponse {
  ok: boolean;
  message: string;
}

export interface AiChatResponse {
  reply: string;
}

export interface OpenApiSeed {
  method: string;
  url: string;
}

export interface OpenApiImportResponse {
  seeds: OpenApiSeed[];
  count: number;
}

export interface TrafficRecordItem {
  id: string;
  method: string;
  url: string;
  status?: number | null;
  size?: number | null;
  request_headers?: Record<string, string>;
  request_body?: string;
  response_headers?: Record<string, string>;
  response_body?: string;
  created_at?: string;
}

export interface TrafficListResponse {
  items: TrafficRecordItem[];
  count?: number;
}
