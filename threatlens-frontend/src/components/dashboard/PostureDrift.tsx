import { ArrowDown, ArrowUp, Minus, MessageCircleQuestion } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import type { Drift, DriftFinding } from "@/types";

function FindingRow({ finding }: { finding: DriftFinding }) {
  return (
    <div className="flex items-start justify-between gap-3 rounded-[10px] border border-[var(--color-border)] bg-white/[0.02] px-3 py-2.5">
      <div className="min-w-0">
        <div className="truncate text-[13px] font-medium text-[var(--color-text)]">
          {finding.vulnerability_type}
          {finding.regression && (
            <span className="ml-2 text-[11px] font-normal text-[var(--color-warning)]">reopened</span>
          )}
        </div>
        {finding.days_open !== null && finding.status !== "resolved" && (
          <div className="text-[11.5px] text-[var(--color-text-faint)]">
            open {finding.days_open === 0 ? "since this scan" : `for ${finding.days_open}d`}
          </div>
        )}
      </div>
      <Badge tone="neutral">{finding.severity}</Badge>
    </div>
  );
}

export function PostureDrift({ drift, onAsk }: { drift: Drift; onAsk: () => void }) {
  if (!drift.has_baseline) {
    return (
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Posture Drift</CardTitle>
            <CardDescription>This is the first completed scan on record — nothing to compare yet.</CardDescription>
          </div>
          <Button variant="secondary" size="sm" onClick={onAsk}>
            <MessageCircleQuestion className="h-3.5 w-3.5" />
            Ask about this report
          </Button>
        </CardHeader>
        <div className="p-5 pt-4 text-[12.5px] text-[var(--color-text-faint)]">
          Run another scan later to start tracking what changes over time.
        </div>
      </Card>
    );
  }

  const delta = drift.score_delta ?? 0;
  const TrendIcon = delta > 0 ? ArrowUp : delta < 0 ? ArrowDown : Minus;
  const trendColor =
    delta > 0 ? "var(--color-success)" : delta < 0 ? "var(--color-critical)" : "var(--color-text-faint)";

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Posture Drift</CardTitle>
          <CardDescription>Compared to the previous scan</CardDescription>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1 text-[13px] font-semibold" style={{ color: trendColor }}>
            <TrendIcon className="h-3.5 w-3.5" />
            {delta > 0 ? "+" : ""}
            {delta}
          </div>
          <Button variant="secondary" size="sm" onClick={onAsk}>
            <MessageCircleQuestion className="h-3.5 w-3.5" />
            Ask about this report
          </Button>
        </div>
      </CardHeader>

      <div className="grid grid-cols-1 gap-4 p-5 pt-4 sm:grid-cols-3">
        <div className="flex flex-col gap-2">
          <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--color-critical)]">
            New ({drift.new.length})
          </div>
          <div className="flex flex-col gap-1.5">
            {drift.new.length === 0 ? (
              <span className="text-[12.5px] text-[var(--color-text-faint)]">None</span>
            ) : (
              drift.new.map((f) => <FindingRow key={f.vulnerability_type} finding={f} />)
            )}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <div
            className={cn(
              "text-[11px] font-medium uppercase tracking-wide",
              "text-[var(--color-success)]"
            )}
          >
            Resolved ({drift.resolved.length})
          </div>
          <div className="flex flex-col gap-1.5">
            {drift.resolved.length === 0 ? (
              <span className="text-[12.5px] text-[var(--color-text-faint)]">None</span>
            ) : (
              drift.resolved.map((f) => <FindingRow key={f.vulnerability_type} finding={f} />)
            )}
          </div>
        </div>

        <div className="flex flex-col gap-2">
          <div className="text-[11px] font-medium uppercase tracking-wide text-[var(--color-warning)]">
            Persistent ({drift.persistent.length})
          </div>
          <div className="flex flex-col gap-1.5">
            {drift.persistent.length === 0 ? (
              <span className="text-[12.5px] text-[var(--color-text-faint)]">None</span>
            ) : (
              drift.persistent.map((f) => <FindingRow key={f.vulnerability_type} finding={f} />)
            )}
          </div>
        </div>
      </div>
    </Card>
  );
}
