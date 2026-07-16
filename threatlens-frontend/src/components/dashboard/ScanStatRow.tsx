import { Gauge, ShieldAlert, Radio, Lock } from "lucide-react";
import { StatCard } from "@/components/dashboard/StatCard";
import type { Scan } from "@/types";
import { normalizeSeverity } from "@/lib/utils";

export function ScanStatRow({ scan }: { scan: Scan }) {
  const criticalCount = scan.vulnerabilities.filter((v) => {
    const sev = normalizeSeverity(v.severity);
    return sev === "critical" || sev === "high";
  }).length;

  const stats = [
    {
      label: "Risk score",
      value: scan.overall_score !== null ? `${scan.overall_score} / 100` : "—",
      icon: Gauge,
      accent: "accent" as const,
    },
    {
      label: "Critical + high findings",
      value: String(criticalCount),
      icon: ShieldAlert,
      accent: criticalCount > 0 ? ("critical" as const) : ("success" as const),
    },
    {
      label: "Open ports",
      value: String(scan.open_ports.length),
      icon: Radio,
      accent: "warning" as const,
    },
    {
      label: "HTTPS",
      value: scan.https_enforced === null ? "Unknown" : scan.https_enforced ? "Enforced" : "Not enforced",
      icon: Lock,
      accent: scan.https_enforced ? ("success" as const) : ("critical" as const),
    },
  ];

  return (
    <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
      {stats.map((s, i) => (
        <StatCard key={s.label} {...s} index={i} />
      ))}
    </div>
  );
}
