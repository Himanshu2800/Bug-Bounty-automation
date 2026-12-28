export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface AuthMe {
  user: string;
  method: "session" | "api_key";
  role: "admin" | "guest";
  workspace?: "main" | "demo";
}

export interface ApiMeta {
  stages: string[];
  passive_sources: string[];
  checks: string[];
  statuses: string[];
  suppressed_statuses: string[];
  severities: Severity[];
  pdf_available: boolean;
  queue_backend: string;
}

export interface ScanRecord {
  scan_id: string;
  program: string;
  engine_run_id: number | null;
  worker_task_id: string | null;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  stages: string[];
  passive: string[];
  checks: string[] | null;
  force: boolean;
  format: "md" | "json" | "pdf";
  current_stage: string | null;
  stats: Record<string, unknown> | null;
  error: string | null;
  cancel_requested: boolean;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  created_by: string;
}

export interface ScanEvent {
  id: number;
  ts: string;
  scan_id: string;
  program_slug: string;
  event: string;
  stage: string | null;
  message: string;
}

export interface DashboardMetrics {
  program_count: number;
  hosts: number;
  live_services: number;
  endpoints: number;
  urls: number;
  requests_sent: number;
  finding_groups: number;
  open_findings: number;
  by_severity: Record<Severity, number>;
  active_scans: number;
  recent_scans: ScanRecord[];
}

export interface ProgramRecord {
  slug: string;
  name: string;
  policy_digest: string;
  in_scope: string[];
  out_of_scope: string[];
  policy: Record<string, unknown>;
  counts: Record<string, unknown>;
  last_run: number | null;
  active_scan_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScopeCheckResult {
  target: string;
  allowed: boolean;
  reason: string;
  rule: string | null;
}

export interface AssetRecord {
  id: number;
  program: string;
  kind: string;
  value: string;
  host: string | null;
  live: number;
  sources: string[];
  tags: string[];
  risk_score: number;
  first_seen: string;
  last_seen: string;
  probe: Record<string, unknown> | null;
  fingerprint: Record<string, unknown> | null;
}

export interface FindingGroup {
  group_id: string;
  program: string;
  category: string;
  title: string;
  severity: Severity;
  confidence: string;
  score: number;
  low_signal: boolean;
  status: string;
  affected: string[];
  detail: string;
  reproduction: string[];
  verify: string;
  first_seen: string;
  is_new: boolean;
  finding_ids: string[];
  evidence_ids: number[];
}

export interface EvidenceItem {
  id: number;
  ts: string;
  run_id: number;
  check_name: string;
  url: string;
  method: string;
  request_text: string;
  status: number | null;
  response_head: string;
  body_snippet: string;
}

export interface FindingDetail extends FindingGroup {
  evidence: EvidenceItem[];
  submission_draft: string;
}

export interface ReportRecord {
  report_id: string;
  program: string;
  format: "md" | "json" | "pdf";
  filename: string;
  min_severity: Severity;
  include_suppressed: boolean;
  created_at: string;
  created_by: string;
}
