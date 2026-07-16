import { Wifi, WifiOff, HelpCircle } from "lucide-react";
import { formatRelativeTime } from "@/lib/utils";

export type ApiStatus = "unknown" | "online" | "offline";

const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000").replace(/\/$/, "");

export function Topbar({
  activeDomain,
  lastScanDate,
  apiStatus,
}: {
  activeDomain: string | null;
  lastScanDate: string | null;
  apiStatus: ApiStatus;
}) {
  return (
    <header className="glass sticky top-0 z-10 flex items-center justify-between gap-4 border-b border-[var(--color-border)] px-6 py-4 lg:px-8">
      <div className="min-w-0">
        <div className="truncate font-[var(--font-display)] text-[15px] font-semibold text-[var(--color-text)]">
          {activeDomain ?? "No target selected"}
        </div>
        {lastScanDate && (
          <div className="text-[12px] text-[var(--color-text-faint)]">
            Last scan {formatRelativeTime(lastScanDate)}
          </div>
        )}
      </div>

      <div
        className="flex shrink-0 items-center gap-1.5 rounded-full border border-[var(--color-border-strong)] px-2.5 py-1 text-[11.5px] text-[var(--color-text-muted)]"
        title={API_BASE}
      >
        {apiStatus === "online" && <Wifi className="h-3.5 w-3.5 text-[var(--color-success)]" />}
        {apiStatus === "offline" && <WifiOff className="h-3.5 w-3.5 text-[var(--color-critical)]" />}
        {apiStatus === "unknown" && <HelpCircle className="h-3.5 w-3.5 text-[var(--color-text-faint)]" />}
        <span className="hidden font-[var(--font-mono)] sm:inline">{API_BASE.replace(/^https?:\/\//, "")}</span>
      </div>
    </header>
  );
}
