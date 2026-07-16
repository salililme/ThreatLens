import { useEffect, useRef, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { ScanLine, X, AlertTriangle, ArrowRight } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { Button } from "@/components/ui/Button";
import { cleanDomainInput } from "@/lib/utils";

interface ScanConsoleProps {
  onScan: (domain: string) => void;
  onCancel: () => void;
  scanning: boolean;
  error: string | null;
}

// Optional trailing :port (1-5 digits; the backend does the authoritative
// 1-65535 range check and returns a 400 if it's out of range — this is
// just a client-side pre-check to catch obviously malformed input early).
const DOMAIN_RE = /^(?!:\/\/)([a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}(:\d{1,5})?$|^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/;

export function ScanConsole({ onScan, onCancel, scanning, error }: ScanConsoleProps) {
  const [value, setValue] = useState("");
  const [localError, setLocalError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!scanning) {
      setElapsed(0);
      return;
    }
    const start = Date.now();
    const id = setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => clearInterval(id);
  }, [scanning]);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const domain = cleanDomainInput(value);
    if (!domain) {
      setLocalError("Enter a domain or IP to scan.");
      return;
    }
    if (!DOMAIN_RE.test(domain)) {
      setLocalError("That doesn't look like a valid domain or IP — try e.g. example.com.");
      return;
    }
    setLocalError(null);
    onScan(domain);
  }

  const shownError = localError ?? error;

  return (
    <Card className="relative overflow-hidden p-6 lg:p-7">
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 opacity-60"
        style={{
          background:
            "radial-gradient(480px 220px at 12% 0%, rgba(79,140,255,0.14), transparent 65%)",
        }}
      />
      <div className="relative flex flex-col gap-4">
        <div className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-[10px] bg-[var(--color-accent-soft)] text-[var(--color-accent)]">
            <ScanLine className="h-[18px] w-[18px]" />
          </span>
          <div>
            <h2 className="font-[var(--font-display)] text-[16px] font-semibold text-[var(--color-text)]">
              Run a scan
            </h2>
            <p className="text-[12.5px] text-[var(--color-text-muted)]">
              Passive checks against open ports, DNS security records, and HTTPS enforcement.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex flex-col gap-3 sm:flex-row sm:items-start">
          <div className="flex-1">
            <Input
              ref={inputRef}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="example.com or 192.0.2.10"
              disabled={scanning}
              spellCheck={false}
              autoCapitalize="off"
              autoCorrect="off"
              className="font-[var(--font-mono)]"
            />
          </div>
          {scanning ? (
            <Button type="button" variant="destructive" size="lg" onClick={onCancel} className="sm:w-40">
              <X className="h-4 w-4" />
              Cancel ({elapsed}s)
            </Button>
          ) : (
            <Button type="submit" size="lg" className="sm:w-40">
              Run scan
              <ArrowRight className="h-4 w-4" />
            </Button>
          )}
        </form>

        <AnimatePresence mode="wait">
          {scanning && (
            <motion.div
              key="scanning"
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              className="flex items-center gap-3 rounded-[12px] border border-[var(--color-border)] bg-black/20 px-4 py-3 font-[var(--font-mono)] text-[12.5px] text-[var(--color-text-muted)]"
            >
              <span className="relative flex h-2.5 w-2.5">
                <span className="absolute inline-flex h-full w-full animate-[pulse-ring_2.4s_cubic-bezier(0.4,0,0.6,1)_infinite] rounded-full bg-[var(--color-accent)]" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-[var(--color-accent)]" />
              </span>
              Scanning target — checking ports, DNS records, and TLS configuration…
            </motion.div>
          )}
          {shownError && !scanning && (
            <motion.div
              key="error"
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              className="flex items-start gap-2 rounded-[12px] border border-[var(--color-critical)]/30 bg-[var(--color-critical-soft)] px-4 py-3 text-[12.5px] text-[var(--color-critical)]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{shownError}</span>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </Card>
  );
}
