import type { ChatTurn, Drift, ExplainResponse, ReportAskResponse, Scan, ScanSummary } from "@/types";

// FastAPI serves everything under /api/v1 (see backend/app/routers/scans.py).
const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000").replace(/\/$/, "");

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      headers: { Accept: "application/json", ...(init?.headers ?? {}) },
      ...init,
    });
  } catch {
    throw new ApiError(0, `Couldn't reach the ThreatLens API at ${API_BASE}. Is the backend running?`);
  }

  if (!res.ok) {
    // FastAPI's HTTPException serializes as { "detail": "..." }
    let detail = res.statusText;
    try {
      const body = await res.json();
      if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      // response wasn't JSON — fall back to statusText
    }
    throw new ApiError(res.status, detail);
  }

  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/**
 * Runs a new passive scan against `domain`.
 * POST /api/v1/scans/{domain} — this makes live outbound requests on the
 * backend (ports, DNS, HTTPS) so it can take a while; callers should show
 * a loading state and may pass an AbortSignal to let the user cancel.
 */
export function createScan(domain: string, signal?: AbortSignal): Promise<Scan> {
  return request<Scan>(`/api/v1/scans/${encodeURIComponent(domain)}`, {
    method: "POST",
    signal,
  });
}

/** GET /api/v1/scans/{scan_id} — fetch one previously completed scan. */
export function getScan(scanId: number): Promise<Scan> {
  return request<Scan>(`/api/v1/scans/${scanId}`);
}

/**
 * GET /api/v1/targets/{domain}/scans — scan history for a target.
 * Returns [] for a domain that has never been scanned (not a 404).
 */
export function listScansForTarget(domain: string): Promise<ScanSummary[]> {
  return request<ScanSummary[]>(`/api/v1/targets/${encodeURIComponent(domain)}/scans`);
}

/**
 * GET /api/v1/targets/{domain}/drift — posture drift vs. the previous scan
 * (new / resolved / persistent findings) plus the score trend across all
 * completed scans. 404s if the target has no completed scans yet.
 */
export function getDrift(domain: string): Promise<Drift> {
  return request<Drift>(`/api/v1/targets/${encodeURIComponent(domain)}/drift`);
}

/**
 * POST /api/v1/vulnerabilities/{id}/explain — chat scoped to ONE finding.
 * `history` is resent each call since the backend keeps no chat state.
 */
export function explainFinding(
  vulnerabilityId: number,
  question: string | undefined,
  history: ChatTurn[]
): Promise<ExplainResponse> {
  return request<ExplainResponse>(`/api/v1/vulnerabilities/${vulnerabilityId}/explain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, history }),
  });
}

/**
 * POST /api/v1/targets/{domain}/ask — chat scoped to a target's latest
 * scan + drift history. Same stateless-history pattern as explainFinding.
 */
export function askAboutReport(
  domain: string,
  question: string | undefined,
  history: ChatTurn[]
): Promise<ReportAskResponse> {
  return request<ReportAskResponse>(`/api/v1/targets/${encodeURIComponent(domain)}/ask`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, history }),
  });
}
