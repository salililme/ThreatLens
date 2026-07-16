import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, CartesianGrid } from "recharts";
import { Card, CardHeader, CardTitle, CardDescription } from "@/components/ui/Card";
import type { ScanSummary } from "@/types";
import { formatDate } from "@/lib/utils";

export function ScanHistoryChart({ history }: { history: ScanSummary[] }) {
  const data = [...history]
    .filter((s) => s.overall_score !== null)
    .sort((a, b) => new Date(a.scan_date).getTime() - new Date(b.scan_date).getTime())
    .map((s) => ({ date: s.scan_date, score: s.overall_score as number }));

  return (
    <Card className="flex h-full flex-col">
      <CardHeader>
        <div>
          <CardTitle>Risk score over time</CardTitle>
          <CardDescription>From this target's scan history</CardDescription>
        </div>
      </CardHeader>
      <div className="min-h-[220px] flex-1 p-5 pt-2">
        {data.length < 2 ? (
          <div className="flex h-full min-h-[180px] items-center justify-center text-center text-[12.5px] text-[var(--color-text-faint)]">
            Run a few more scans on this target to see the trend.
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%" minHeight={180}>
            <AreaChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
              <defs>
                <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--color-accent)" stopOpacity={0.35} />
                  <stop offset="100%" stopColor="var(--color-accent)" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="rgba(255,255,255,0.06)" vertical={false} />
              <XAxis
                dataKey="date"
                tickFormatter={(v) => new Date(v).toLocaleDateString(undefined, { month: "short", day: "numeric" })}
                stroke="var(--color-text-faint)"
                fontSize={11}
                tickLine={false}
                axisLine={false}
              />
              <YAxis domain={[0, 100]} stroke="var(--color-text-faint)" fontSize={11} tickLine={false} axisLine={false} width={32} />
              <Tooltip
                contentStyle={{
                  background: "var(--color-surface)",
                  border: "1px solid var(--color-border-strong)",
                  borderRadius: 10,
                  fontSize: 12.5,
                }}
                labelFormatter={(v) => formatDate(v as string)}
                formatter={(v) => [v as number, "Risk score"]}
              />
              <Area type="monotone" dataKey="score" stroke="var(--color-accent)" strokeWidth={2} fill="url(#riskFill)" />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </Card>
  );
}
