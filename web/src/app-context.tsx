import * as React from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import type { Health } from "@/lib/api";

export type ViewId = "dashboard" | "logs" | "incidents" | "ip" | "resources" | "assistant" | "inspector";

interface AppContextValue {
  view: ViewId;
  go: (v: ViewId) => void;
  /** Abre Consulta IP con esa dirección ya consultada. */
  investigateIp: (ip: string) => void;
  pendingIp: string | null;
  consumePendingIp: () => string | null;
  toast: (msg: string, isError?: boolean) => void;
  health: Health | null;
  refreshHealth: () => Promise<void>;
  /** Contadores del menú lateral (incidentes abiertos y llamadas MCP). */
  counters: { openIncidents: number; traces: number };
  refreshCounters: () => Promise<void>;
}

const AppContext = React.createContext<AppContextValue | null>(null);

export function useApp() {
  const ctx = React.useContext(AppContext);
  if (!ctx) throw new Error("useApp debe usarse dentro de <AppProvider>");
  return ctx;
}

interface ToastItem {
  id: number;
  msg: string;
  isError: boolean;
}

export function AppProvider({ value, children }: { value: Omit<AppContextValue, "toast">; children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<ToastItem[]>([]);
  const toast = React.useCallback((msg: string, isError = false) => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, msg, isError }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 4200);
  }, []);

  return (
    <AppContext.Provider value={{ ...value, toast }}>
      {children}
      <div className="pointer-events-none fixed right-4 bottom-4 z-[60] grid w-[min(380px,calc(100vw-2rem))] gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`animate-fade-up flex items-start gap-2.5 rounded-[12px] px-4 py-3 text-[13px] shadow-xl ring-1 backdrop-blur-xl ${
              t.isError ? "bg-red-950/80 text-red-100 ring-red-500/40" : "bg-zinc-900/85 text-zinc-100 ring-violet-400/30"
            }`}
          >
            {t.isError ? (
              <XCircle className="mt-0.5 size-4 shrink-0 text-red-400" />
            ) : (
              <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-400" />
            )}
            <span>{t.msg}</span>
          </div>
        ))}
      </div>
    </AppContext.Provider>
  );
}
