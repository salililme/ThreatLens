import { motion } from "framer-motion";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { riskBand } from "@/lib/utils";

const SIZE = 168;
const STROKE = 14;
const R = (SIZE - STROKE) / 2;
const CIRC = 2 * Math.PI * R;

export function RiskScoreGauge({ score }: { score: number | null }) {
  const pct = score === null ? 0 : Math.min(100, Math.max(0, score));
  const band = riskBand(score);
  const offset = CIRC - (pct / 100) * CIRC;

  return (
    <Card className="flex flex-col">
      <CardHeader>
        <CardTitle>Risk score</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col items-center justify-center gap-3">
        <div className="relative" style={{ width: SIZE, height: SIZE }}>
          <svg width={SIZE} height={SIZE} className="-rotate-90">
            <circle cx={SIZE / 2} cy={SIZE / 2} r={R} strokeWidth={STROKE} className="fill-none stroke-white/[0.06]" />
            <motion.circle
              cx={SIZE / 2}
              cy={SIZE / 2}
              r={R}
              strokeWidth={STROKE}
              strokeLinecap="round"
              className="fill-none"
              stroke={band.colorVar}
              strokeDasharray={CIRC}
              initial={{ strokeDashoffset: CIRC }}
              animate={{ strokeDashoffset: score === null ? CIRC : offset }}
              transition={{ duration: 0.9, ease: [0.16, 1, 0.3, 1] }}
            />
          </svg>
          <div className="absolute inset-0 flex flex-col items-center justify-center">
            <span className="font-[var(--font-display)] text-[34px] font-bold leading-none tabular-nums text-[var(--color-text)]">
              {score ?? "—"}
            </span>
            <span className="mt-1 text-[11px] text-[var(--color-text-faint)]">out of 100</span>
          </div>
        </div>
        <span
          className="rounded-full px-3 py-1 text-[12px] font-medium"
          style={{ color: band.colorVar, backgroundColor: "color-mix(in srgb, " + band.colorVar + " 15%, transparent)" }}
        >
          {band.label}
        </span>
      </CardContent>
    </Card>
  );
}
