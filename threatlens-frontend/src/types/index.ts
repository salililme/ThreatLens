/**
 * Mirrors backend/app/schemas.py and models.py.
 *
 * `severity` and `status` are plain strings on the backend (no enum
 * constraint in models.py), so the UI treats unrecognized values as a
 * neutral fallback rather than assuming a fixed set.
 */

export interface Vulnerability {
  id: number;
  vulnerability_type: string;
  severity: string;
  description: string;
  evidence: string | null;
  remediation: string | null;
}

export interface OpenPort {
  port?: number;
  service?: string;
  protocol?: string;
  [key: string]: unknown;
}

export interface Scan {
  id: number;
  target: string;
  status: string;
  overall_score: number | null;
  scan_date: string; // ISO datetime
  open_ports: OpenPort[];
  dns_security_records: Record<string, string>;
  https_enforced: boolean | null;
  vulnerabilities: Vulnerability[];
}

export interface ScanSummary {
  id: number;
  status: string;
  overall_score: number | null;
  scan_date: string;
}

export interface ScoreTrendPoint {
  scan_id: number;
  scan_date: string;
  overall_score: number | null;
}

export interface DriftFinding {
  vulnerability_type: string;
  severity: string;
  description: string;
  evidence: string | null;
  remediation: string | null;
  status: "new" | "resolved" | "persistent";
  first_seen: string | null;
  days_open: number | null;
  regression: boolean | null;
}

export interface Drift {
  target: string;
  has_baseline: boolean;
  latest_scan_id: number | null;
  previous_scan_id: number | null;
  score_delta: number | null;
  score_trend: ScoreTrendPoint[];
  new: DriftFinding[];
  resolved: DriftFinding[];
  persistent: DriftFinding[];
}

export interface ChatTurn {
  role: "user" | "assistant";
  content: string;
}

export interface ExplainResponse {
  vulnerability_id: number;
  answer: string;
}

export interface ReportAskResponse {
  target: string;
  answer: string;
}

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;
export type NormalizedSeverity = (typeof SEVERITY_ORDER)[number];
