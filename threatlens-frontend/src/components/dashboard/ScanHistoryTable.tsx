import { History } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import type { ScanSummary } from "@/types";
import { cn, formatRelativeTime, statusTone } from "@/lib/utils";

const STATUS_TONE = { good: "success", bad: "critical", pending: "warning", neutral: "neutral" } as const;

export function ScanHistoryTable({
  history,
  activeScanId,
  onSelect,
}: {
  history: ScanSummary[];
  activeScanId: number | null;
  onSelect: (id: number) => void;
}) {
  const sorted = [...history].sort((a, b) => new Date(b.scan_date).getTime() - new Date(a.scan_date).getTime());

  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <div>
          <CardTitle>Scan history</CardTitle>
          <CardDescription>{history.length} scan{history.length === 1 ? "" : "s"} for this target</CardDescription>
        </div>
      </CardHeader>
      <div className="flex flex-1 flex-col gap-1 overflow-y-auto p-3">
        {sorted.length === 0 ? (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 py-8 text-center text-[12.5px] text-[var(--color-text-faint)]">
            <History className="h-5 w-5" />
            No scans yet for this target.
          </div>
        ) : (
          sorted.map((s) => (
            <button
              key={s.id}
              onClick={() => onSelect(s.id)}
              className={cn(
                "flex items-center gap-3 rounded-[10px] px-3 py-2.5 text-left transition-colors",
                s.id === activeScanId ? "bg-[var(--color-accent-soft)]" : "hover:bg-[var(--color-surface-hover)]"
              )}
            >
              <Badge tone={STATUS_TONE[statusTone(s.status)]}>{s.status}</Badge>
              <span className="flex-1 truncate text-[12.5px] text-[var(--color-text-muted)]">
                {formatRelativeTime(s.scan_date)}
              </span>
              <span className="font-[var(--font-display)] text-[13px] font-semibold tabular-nums text-[var(--color-text)]">
                {s.overall_score ?? "—"}
              </span>
            </button>
          ))
        )}
      </div>
    </Card>
  );
}
