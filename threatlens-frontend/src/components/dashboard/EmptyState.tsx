import { RadarIcon } from "lucide-react";

export function EmptyState() {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-[var(--radius-xl)] border border-dashed border-[var(--color-border-strong)] px-6 py-16 text-center">
      <span className="flex h-12 w-12 items-center justify-center rounded-full bg-[var(--color-accent-soft)] text-[var(--color-accent)]">
        <RadarIcon className="h-6 w-6" />
      </span>
      <h3 className="font-[var(--font-display)] text-[16px] font-semibold text-[var(--color-text)]">
        No scan loaded yet
      </h3>
      <p className="max-w-sm text-[13px] text-[var(--color-text-muted)]">
        Enter a domain above and run a scan to see its risk score, open ports, DNS security, and vulnerability
        findings here.
      </p>
    </div>
  );
}
