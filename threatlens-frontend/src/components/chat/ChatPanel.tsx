import { useEffect, useRef, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import { Send, X, ShieldAlert, Sparkles } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import { ApiError } from "@/lib/api";
import type { ChatTurn } from "@/types";

interface ChatPanelProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  /** Shown once, above the input, before the first message is sent. */
  suggestion?: string;
  onSend: (question: string, history: ChatTurn[]) => Promise<string>;
}

/**
 * A chat panel scoped to whatever `onSend` is scoped to (a single finding,
 * or a single target's report) — this component has no idea which, it just
 * renders messages and forwards { question, history } to the caller. All
 * state is local/in-memory; nothing here is persisted, matching the
 * backend's stateless-history design (see explain_service.py).
 */
export function ChatPanel({ open, onClose, title, subtitle, suggestion, onSend }: ChatPanelProps) {
  const [messages, setMessages] = useState<ChatTurn[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) setTimeout(() => inputRef.current?.focus(), 150);
  }, [open]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, sending]);

  async function send(question: string) {
    const trimmed = question.trim();
    if (!trimmed || sending) return;
    setError(null);
    setInput("");
    const nextHistory: ChatTurn[] = [...messages, { role: "user", content: trimmed }];
    setMessages(nextHistory);
    setSending(true);
    try {
      const answer = await onSend(trimmed, messages);
      setMessages([...nextHistory, { role: "assistant", content: answer }]);
    } catch (e) {
      const message =
        e instanceof ApiError
          ? e.status === 502
            ? "This chat needs an ANTHROPIC_API_KEY set on the backend (.env file) — ask your backend admin to add one, then restart the server."
            : e.message
          : "Something went wrong answering that.";
      setError(message);
      setMessages(nextHistory); // keep the user's message, don't roll it back
    } finally {
      setSending(false);
    }
  }

  return (
    <AnimatePresence>
      {open && (
        <>
          {/* Invisible outside-click catcher -- this is a floating assistant,
              not a modal, so we deliberately don't dim/blur the page behind it. */}
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="fixed inset-0 z-40 bg-transparent"
            aria-hidden="true"
          />
          <motion.div
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={{ opacity: 0, scale: 0.95, y: 16 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.95, y: 16 }}
            transition={{ type: "spring", damping: 28, stiffness: 320 }}
            className={cn(
              "fixed z-50 flex flex-col overflow-hidden border border-[var(--color-border)] bg-[var(--color-surface)] shadow-2xl",
              // Mobile: nearly full-screen floating sheet.
              "inset-2 rounded-[20px]",
              // Desktop: compact floating window, bottom-right, ~400x650.
              "sm:inset-auto sm:bottom-6 sm:right-6 sm:h-[650px] sm:w-[400px] sm:rounded-[20px]"
            )}
          >
            <div className="flex items-start justify-between gap-3 border-b border-[var(--color-border)] px-5 py-4">
              <div className="flex items-start gap-2.5">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-[var(--color-accent)]/15">
                  <Sparkles className="h-3.5 w-3.5 text-[var(--color-accent)]" />
                </div>
                <div>
                  <div className="text-[13.5px] font-semibold text-[var(--color-text)]">{title}</div>
                  {subtitle && <div className="text-[12px] text-[var(--color-text-muted)]">{subtitle}</div>}
                </div>
              </div>
              <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close chat">
                <X className="h-4 w-4" />
              </Button>
            </div>

            <div ref={scrollRef} className="flex-1 overflow-y-auto px-5 py-4">
              {messages.length === 0 && (
                <div className="flex flex-col gap-3 rounded-[12px] border border-[var(--color-border)] bg-white/[0.02] px-4 py-3.5 text-[13px] text-[var(--color-text-muted)]">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-[var(--color-text-faint)]">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Scoped assistant
                  </div>
                  <p>{suggestion ?? "Ask a question to get started."}</p>
                </div>
              )}

              <div className="flex flex-col gap-3">
                {messages.map((m, i) => (
                  <div
                    key={i}
                    className={cn(
                      "max-w-[85%] rounded-[12px] px-3.5 py-2.5 text-[13px] leading-relaxed",
                      m.role === "user"
                        ? "ml-auto bg-[var(--color-accent)] text-white"
                        : "mr-auto border border-[var(--color-border)] bg-white/[0.03] text-[var(--color-text)]"
                    )}
                  >
                    {m.content}
                  </div>
                ))}
                {sending && (
                  <div className="mr-auto flex items-center gap-1.5 rounded-[12px] border border-[var(--color-border)] bg-white/[0.03] px-3.5 py-2.5">
                    {[0, 1, 2].map((i) => (
                      <span
                        key={i}
                        className="h-1.5 w-1.5 animate-bounce rounded-full bg-[var(--color-text-faint)]"
                        style={{ animationDelay: `${i * 0.12}s` }}
                      />
                    ))}
                  </div>
                )}
              </div>

              {error && (
                <div className="mt-3 rounded-[10px] border border-[var(--color-critical)]/30 bg-[var(--color-critical)]/10 px-3.5 py-2.5 text-[12.5px] text-[var(--color-critical)]">
                  {error}
                </div>
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void send(input);
              }}
              className="flex items-center gap-2 border-t border-[var(--color-border)] p-4"
            >
              <input
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                disabled={sending}
                placeholder="Ask a question…"
                className="h-11 w-full rounded-[12px] border border-[var(--color-border-strong)] bg-[var(--color-bg-alt)] px-3.5 text-[13.5px] text-[var(--color-text)] placeholder:text-[var(--color-text-faint)] outline-none transition-colors focus-visible:border-[var(--color-accent)] disabled:opacity-50"
              />
              <Button type="submit" size="icon" disabled={sending || !input.trim()} aria-label="Send">
                <Send className="h-4 w-4" />
              </Button>
            </form>
          </motion.div>
        </>
      )}
    </AnimatePresence>
  );
}
