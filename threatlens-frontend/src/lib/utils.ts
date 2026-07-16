import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { NormalizedSeverity } from "@/types";
import { SEVERITY_ORDER } from "@/types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** Backend severity is a free-text string; fold it onto a known bucket for styling. */
export function normalizeSeverity(raw: string): NormalizedSeverity {
  const v = raw.trim().toLowerCase();
  if ((SEVERITY_ORDER as readonly string[]).includes(v)) return v as NormalizedSeverity;
  if (v.startsWith("crit")) return "critical";
  if (v.startsWith("high") || v === "severe") return "high";
  if (v.startsWith("med") || v === "moderate") return "medium";
  if (v.startsWith("low") || v === "minor") return "low";
  return "info";
}

export const SEVERITY_LABEL: Record<NormalizedSeverity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const SEVERITY_COLOR_VAR: Record<NormalizedSeverity, string> = {
  critical: "var(--color-critical)",
  high: "var(--color-critical)",
  medium: "var(--color-warning)",
  low: "var(--color-accent)",
  info: "var(--color-text-faint)",
};

/**
 * `overall_score` semantics aren't documented in the backend files we have
 * (scan_service.py wasn't provided) — treated as a RISK score, 0-100,
 * where lower is better, matching the product copy already in this repo
 * ("Risk score", with a decreasing delta shown as positive).
 */
export function riskBand(score: number | null): { label: string; colorVar: string } {
  if (score === null) return { label: "Unknown", colorVar: "var(--color-text-faint)" };
  if (score >= 70) return { label: "Critical risk", colorVar: "var(--color-critical)" };
  if (score >= 40) return { label: "Elevated risk", colorVar: "var(--color-warning)" };
  if (score >= 15) return { label: "Low risk", colorVar: "var(--color-accent)" };
  return { label: "Minimal risk", colorVar: "var(--color-success)" };
}

/** Loose heuristic for DNS record status values like "pass" / "missing" / "not configured". */
export function dnsRecordTone(value: string): "good" | "bad" | "neutral" {
  const v = value.toLowerCase();
  if (/(pass|valid|present|enabled|configured|ok)(?!.*not)/.test(v) && !/not\s/.test(v)) return "good";
  if (/(fail|missing|invalid|absent|disabled|not\s)/.test(v)) return "bad";
  return "neutral";
}

export function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
}

export function formatRelativeTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const diffMs = Date.now() - d.getTime();
  const diffSec = Math.round(diffMs / 1000);
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000],
    ["month", 2592000],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  for (const [unit, secs] of units) {
    if (Math.abs(diffSec) >= secs) {
      return rtf.format(Math.round(-diffSec / secs), unit);
    }
  }
  return "just now";
}

export function statusTone(status: string): "good" | "bad" | "pending" | "neutral" {
  const v = status.toLowerCase();
  if (["completed", "complete", "success", "done", "finished"].includes(v)) return "good";
  if (["failed", "error"].includes(v)) return "bad";
  if (["pending", "running", "queued", "in_progress", "scanning"].includes(v)) return "pending";
  return "neutral";
}

/** Normalizes a domain/hostname the way a user is likely to type it (strips scheme, path, trailing slash). */
export function cleanDomainInput(raw: string): string {
  let v = raw.trim();
  v = v.replace(/^https?:\/\//i, "");
  v = v.split("/")[0];
  return v;
}
