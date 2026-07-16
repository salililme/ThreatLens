import { useCallback, useEffect, useRef, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { MessageCircle } from "lucide-react";
import { Sidebar } from "@/components/layout/Sidebar";
import { Topbar, type ApiStatus } from "@/components/layout/Topbar";
import { ScanConsole } from "@/components/dashboard/ScanConsole";
import { ScanStatRow } from "@/components/dashboard/ScanStatRow";
import { VulnerabilitySummary } from "@/components/dashboard/VulnerabilitySummary";
import { VulnerabilityTable } from "@/components/dashboard/VulnerabilityTable";
import { NetworkDetails } from "@/components/dashboard/NetworkDetails";
import { RiskScoreGauge } from "@/components/dashboard/RiskScoreGauge";
import { ScanHistoryChart } from "@/components/dashboard/ScanHistoryChart";
import { ScanHistoryTable } from "@/components/dashboard/ScanHistoryTable";
import { DashboardSkeleton } from "@/components/dashboard/DashboardSkeleton";
import { EmptyState } from "@/components/dashboard/EmptyState";
import { PostureDrift } from "@/components/dashboard/PostureDrift";
import { ChatPanel } from "@/components/chat/ChatPanel";
import { ApiError, askAboutReport, createScan, getDrift, getScan, listScansForTarget } from "@/lib/api";
import { getRecentDomains, pushRecentDomain, removeRecentDomain } from "@/lib/storage";
import type { ChatTurn, Drift, Scan, ScanSummary } from "@/types";

function describeError(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return "Something went wrong.";
}

function App() {
  const [recentDomains, setRecentDomains] = useState<string[]>([]);
  const [activeDomain, setActiveDomain] = useState<string | null>(null);
  const [currentScan, setCurrentScan] = useState<Scan | null>(null);
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [drift, setDrift] = useState<Drift | null>(null);
  const [reportChatOpen, setReportChatOpen] = useState(false);

  const [initializing, setInitializing] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [loadingScan, setLoadingScan] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [apiStatus, setApiStatus] = useState<ApiStatus>("unknown");

  const abortRef = useRef<AbortController | null>(null);

  const loadDrift = useCallback(async (domain: string) => {
    try {
      setDrift(await getDrift(domain));
    } catch {
      // Non-fatal: drift 404s until a target has at least one completed
      // scan, which is a perfectly normal state, not an error to surface.
      setDrift(null);
    }
  }, []);

  const loadTarget = useCallback(async (domain: string) => {
    setLoadingHistory(true);
    setError(null);
    try {
      const summaries = await listScansForTarget(domain);
      setApiStatus("online");
      setHistory(summaries);
      if (summaries.length > 0) {
        const latest = [...summaries].sort(
          (a, b) => new Date(b.scan_date).getTime() - new Date(a.scan_date).getTime()
        )[0];
        setLoadingScan(true);
        try {
          const scan = await getScan(latest.id);
          setCurrentScan(scan);
          void loadDrift(domain);
        } finally {
          setLoadingScan(false);
        }
      } else {
        setCurrentScan(null);
        setDrift(null);
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 0) setApiStatus("offline");
      setError(describeError(e));
      setCurrentScan(null);
      setHistory([]);
    } finally {
      setLoadingHistory(false);
      setInitializing(false);
    }
  }, []);

  // Restore the last-used target from this browser on first load.
  useEffect(() => {
    const stored = getRecentDomains();
    setRecentDomains(stored);
    if (stored.length > 0) {
      setActiveDomain(stored[0]);
      void loadTarget(stored[0]);
    } else {
      setInitializing(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleRunScan(domain: string) {
    setScanning(true);
    setError(null);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const scan = await createScan(domain, controller.signal);
      setApiStatus("online");
      setCurrentScan(scan);
      setActiveDomain(domain);
      setRecentDomains(pushRecentDomain(domain));
      void loadDrift(domain);
      try {
        setHistory(await listScansForTarget(domain));
      } catch {
        // non-fatal — the new scan result itself already rendered
      }
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") {
        // user cancelled — no error banner
      } else {
        if (e instanceof ApiError && e.status === 0) setApiStatus("offline");
        setError(describeError(e));
      }
    } finally {
      setScanning(false);
      abortRef.current = null;
    }
  }

  function handleCancelScan() {
    abortRef.current?.abort();
  }

  function handleSelectDomain(domain: string) {
    if (scanning) return;
    setActiveDomain(domain);
    setCurrentScan(null);
    void loadTarget(domain);
  }

  function handleRemoveDomain(domain: string) {
    const next = removeRecentDomain(domain);
    setRecentDomains(next);
    if (domain === activeDomain) {
      setHistory([]);
      setCurrentScan(null);
      setDrift(null);
      const fallback = next[0] ?? null;
      setActiveDomain(fallback);
      if (fallback) void loadTarget(fallback);
    }
  }

  async function handleSelectHistoryScan(id: number) {
    setLoadingScan(true);
    setError(null);
    try {
      const scan = await getScan(id);
      setApiStatus("online");
      setCurrentScan(scan);
    } catch (e) {
      if (e instanceof ApiError && e.status === 0) setApiStatus("offline");
      setError(describeError(e));
    } finally {
      setLoadingScan(false);
    }
  }

  const showSkeleton = initializing;

  return (
    <div className="flex min-h-screen w-full bg-[var(--color-bg)]">
      <Sidebar
        recentDomains={recentDomains}
        activeDomain={activeDomain}
        onSelect={handleSelectDomain}
        onRemove={handleRemoveDomain}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar activeDomain={activeDomain} lastScanDate={currentScan?.scan_date ?? null} apiStatus={apiStatus} />

        <main className="flex-1">
          {showSkeleton ? (
            <DashboardSkeleton />
          ) : (
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ duration: 0.4 }}
              className="flex flex-col gap-6 p-6 lg:p-8"
            >
              <ScanConsole onScan={handleRunScan} onCancel={handleCancelScan} scanning={scanning} error={error} />

              <AnimatePresence mode="wait">
                {currentScan ? (
                  <motion.div
                    key={currentScan.id}
                    initial={{ opacity: 0, y: 6 }}
                    animate={{ opacity: loadingScan ? 0.5 : 1, y: 0 }}
                    transition={{ duration: 0.3 }}
                    className="flex flex-col gap-6"
                  >
                    <ScanStatRow scan={currentScan} />

                    <VulnerabilitySummary vulnerabilities={currentScan.vulnerabilities} />

                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                      <div className="lg:col-span-2">
                        <ScanHistoryChart history={history} />
                      </div>
                      <RiskScoreGauge score={currentScan.overall_score} />
                    </div>

                    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                      <div className="lg:col-span-2">
                        <VulnerabilityTable vulnerabilities={currentScan.vulnerabilities} />
                      </div>
                      <ScanHistoryTable history={history} activeScanId={currentScan.id} onSelect={handleSelectHistoryScan} />
                    </div>

                    <NetworkDetails
                      openPorts={currentScan.open_ports}
                      dnsRecords={currentScan.dns_security_records}
                      httpsEnforced={currentScan.https_enforced}
                    />

                    {drift && <PostureDrift drift={drift} onAsk={() => setReportChatOpen(true)} />}
                  </motion.div>
                ) : (
                  !loadingHistory && (
                    <motion.div key="empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
                      <EmptyState />
                    </motion.div>
                  )
                )}
              </AnimatePresence>

              <footer className="flex flex-col items-center justify-between gap-2 py-6 text-[12px] text-[var(--color-text-faint)] sm:flex-row">
                <span>© 2026 ThreatLens.</span>
                <div className="flex items-center gap-4">
                  <span className="flex items-center gap-1.5">
                    <span
                      className="h-1.5 w-1.5 rounded-full"
                      style={{
                        backgroundColor:
                          apiStatus === "offline" ? "var(--color-critical)" : "var(--color-success)",
                      }}
                    />
                    {apiStatus === "offline" ? "API unreachable" : "API connected"}
                  </span>
                </div>
              </footer>
            </motion.div>
          )}
        </main>
      </div>

      {currentScan && !reportChatOpen && (
        <motion.button
          initial={{ opacity: 0, scale: 0.8 }}
          animate={{ opacity: 1, scale: 1 }}
          onClick={() => setReportChatOpen(true)}
          className="fixed bottom-6 right-6 z-30 flex items-center gap-2 rounded-full bg-[var(--color-accent)] px-5 py-3.5 text-[13.5px] font-semibold text-white shadow-lg shadow-black/30 transition-transform hover:scale-105 active:scale-95"
        >
          <MessageCircle className="h-4 w-4" />
          Ask about this report
        </motion.button>
      )}

      <ChatPanel
        open={reportChatOpen}
        onClose={() => setReportChatOpen(false)}
        title={activeDomain ?? "Report"}
        subtitle="Scoped to this target's latest scan + history"
        suggestion="Ask things like “why did my score drop?” or “what should I fix first?” — answers are grounded only in this target's own scan and drift data."
        onSend={async (question: string, history: ChatTurn[]) => {
          if (!activeDomain) throw new Error("No active domain");
          const res = await askAboutReport(activeDomain, question, history);
          return res.answer;
        }}
      />
    </div>
  );
}

export default App;
