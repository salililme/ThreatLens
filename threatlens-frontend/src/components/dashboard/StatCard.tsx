import { motion } from "framer-motion";
import type { LucideIcon } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { cn } from "@/lib/utils";

export function StatCard({
  label,
  value,
  icon: Icon,
  accent = "accent",
  index = 0,
}: {
  label: string;
  value: string;
  icon: LucideIcon;
  accent?: "accent" | "success" | "warning" | "critical";
  index?: number;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4, delay: index * 0.05, ease: [0.16, 1, 0.3, 1] }}
    >
      <Card className="flex items-center gap-3.5 p-4">
        <span
          className={cn(
            "flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px]",
            accent === "accent" && "bg-[var(--color-accent-soft)] text-[var(--color-accent)]",
            accent === "success" && "bg-[var(--color-success-soft)] text-[var(--color-success)]",
            accent === "warning" && "bg-[var(--color-warning-soft)] text-[var(--color-warning)]",
            accent === "critical" && "bg-[var(--color-critical-soft)] text-[var(--color-critical)]"
          )}
        >
          <Icon className="h-[18px] w-[18px]" />
        </span>
        <div className="min-w-0">
          <div className="truncate text-[12px] text-[var(--color-text-muted)]">{label}</div>
          <div className="font-[var(--font-display)] text-[19px] font-bold tabular-nums text-[var(--color-text)]">
            {value}
          </div>
        </div>
      </Card>
    </motion.div>
  );
}
