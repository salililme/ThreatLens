import { Lock, LockOpen, HelpCircle } from "lucide-react";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Badge } from "@/components/ui/Badge";
import type { OpenPort } from "@/types";
import { dnsRecordTone } from "@/lib/utils";

function HttpsStatus({ enforced }: { enforced: boolean | null }) {
  if (enforced === null) {
    return (
      <Badge tone="neutral">
        <HelpCircle className="h-3 w-3" /> Unknown
      </Badge>
    );
  }
  return enforced ? (
    <Badge tone="success">
      <Lock className="h-3 w-3" /> Enforced
    </Badge>
  ) : (
    <Badge tone="critical">
      <LockOpen className="h-3 w-3" /> Not enforced
    </Badge>
  );
}

export function NetworkDetails({
  openPorts,
  dnsRecords,
  httpsEnforced,
}: {
  openPorts: OpenPort[];
  dnsRecords: Record<string, string>;
  httpsEnforced: boolean | null;
}) {
  const dnsEntries = Object.entries(dnsRecords);

  return (
    <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
      <Card>
        <CardHeader>
          <CardTitle>HTTPS</CardTitle>
        </CardHeader>
        <CardContent className="flex items-center">
          <HttpsStatus enforced={httpsEnforced} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Open ports</CardTitle>
        </CardHeader>
        <CardContent>
          {openPorts.length === 0 ? (
            <p className="text-[12.5px] text-[var(--color-text-faint)]">No open ports detected.</p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {openPorts.map((p, i) => (
                <span
                  key={i}
                  className="rounded-[8px] border border-[var(--color-border-strong)] bg-black/20 px-2 py-1 font-[var(--font-mono)] text-[12px] text-[var(--color-text)]"
                  title={p.service ? `${p.port} · ${p.service}` : undefined}
                >
                  {p.port ?? "?"}
                  {p.service ? <span className="text-[var(--color-text-faint)]">/{p.service}</span> : null}
                </span>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>DNS security</CardTitle>
        </CardHeader>
        <CardContent>
          {dnsEntries.length === 0 ? (
            <p className="text-[12.5px] text-[var(--color-text-faint)]">No DNS records reported.</p>
          ) : (
            <div className="flex flex-col gap-2">
              {dnsEntries.map(([key, val]) => {
                const tone = dnsRecordTone(val);
                return (
                  <div key={key} className="flex items-center justify-between gap-3 text-[12.5px]">
                    <span className="font-[var(--font-mono)] uppercase text-[var(--color-text-muted)]">{key}</span>
                    <span
                      className={
                        tone === "good"
                          ? "text-[var(--color-success)]"
                          : tone === "bad"
                          ? "text-[var(--color-critical)]"
                          : "text-[var(--color-text-faint)]"
                      }
                    >
                      {val}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
