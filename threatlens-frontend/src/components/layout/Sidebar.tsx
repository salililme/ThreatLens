import { ShieldHalf, Globe2, X } from "lucide-react";
import { cn } from "@/lib/utils";

export function Sidebar({
  recentDomains,
  activeDomain,
  onSelect,
  onRemove,
}: {
  recentDomains: string[];
  activeDomain: string | null;
  onSelect: (domain: string) => void;
  onRemove: (domain: string) => void;
}) {
  return (
    <aside className="hidden w-64 shrink-0 flex-col border-r border-[var(--color-border)] bg-[var(--color-bg-alt)]/60 lg:flex">
      <div className="flex items-center gap-2.5 px-5 py-5">
        <span className="flex h-8 w-8 items-center justify-center rounded-[9px] bg-[var(--color-accent)] text-white">
          <ShieldHalf className="h-[18px] w-[18px]" />
        </span>
        <span className="font-[var(--font-display)] text-[15px] font-bold tracking-tight text-[var(--color-text)]">
          ThreatLens
        </span>
      </div>

      <div className="flex-1 overflow-y-auto px-3 pb-4">
        <div className="px-2 pb-2 pt-2 text-[11px] font-medium uppercase tracking-wide text-[var(--color-text-faint)]">
          Recent targets
        </div>
        {recentDomains.length === 0 ? (
          <p className="px-2 py-2 text-[12.5px] text-[var(--color-text-faint)]">
            Domains you scan will show up here.
          </p>
        ) : (
          <div className="flex flex-col gap-0.5">
            {recentDomains.map((domain) => (
              <div
                key={domain}
                className={cn(
                  "group flex items-center gap-2 rounded-[9px] px-2.5 py-2 text-[13px] transition-colors",
                  domain === activeDomain
                    ? "bg-[var(--color-accent-soft)] text-[var(--color-accent)]"
                    : "text-[var(--color-text-muted)] hover:bg-[var(--color-surface-hover)] hover:text-[var(--color-text)]"
                )}
              >
                <button onClick={() => onSelect(domain)} className="flex min-w-0 flex-1 items-center gap-2 text-left">
                  <Globe2 className="h-3.5 w-3.5 shrink-0" />
                  <span className="truncate font-[var(--font-mono)] text-[12.5px]">{domain}</span>
                </button>
                <button
                  onClick={() => onRemove(domain)}
                  className="shrink-0 rounded-md p-0.5 text-[var(--color-text-faint)] opacity-0 transition-opacity hover:text-[var(--color-critical)] group-hover:opacity-100"
                  aria-label={`Remove ${domain}`}
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </aside>
  );
}
