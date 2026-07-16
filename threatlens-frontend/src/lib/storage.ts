/**
 * The backend has no "list all targets" endpoint, so ThreatLens can't show
 * a real cross-domain target list. Instead we remember, per-browser, which
 * domains this user has scanned so they're one click away again — this is
 * a client-side convenience only, not a source of truth for scan data.
 */
const KEY = "threatlens.recentDomains";
const MAX = 8;

export function getRecentDomains(): string[] {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((d) => typeof d === "string") : [];
  } catch {
    return [];
  }
}

export function pushRecentDomain(domain: string): string[] {
  const current = getRecentDomains().filter((d) => d.toLowerCase() !== domain.toLowerCase());
  const next = [domain, ...current].slice(0, MAX);
  try {
    localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    // storage unavailable (private mode, quota) — non-fatal
  }
  return next;
}

export function removeRecentDomain(domain: string): string[] {
  const next = getRecentDomains().filter((d) => d.toLowerCase() !== domain.toLowerCase());
  try {
    localStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    // ignore
  }
  return next;
}
