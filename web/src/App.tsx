import * as React from "react";
import {
  Activity,
  BellRing,
  Bot,
  FileStack,
  Globe,
  LayoutDashboard,
  Menu,
  RefreshCw,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X
} from "lucide-react";
import ShaderBackground from "@/components/ui/shader-background";
import { Button } from "@/components/ui/button";
import { AiConfigDialog } from "@/components/ai-config-dialog";
import { AppProvider, type ViewId } from "@/app-context";
import { api, type Alert, type Health, type Incident, type Trace } from "@/lib/api";
import { cn } from "@/lib/utils";
import Dashboard from "@/views/dashboard";
import AlertsView from "@/views/alerts";
import Logs from "@/views/logs";
import Incidents from "@/views/incidents";
import IpIntel from "@/views/ip-intel";
import Resources from "@/views/resources";
import Assistant from "@/views/assistant";
import Inspector from "@/views/inspector";

const NAV: { group: string; items: { id: ViewId; label: string; icon: React.ElementType }[] }[] = [
  {
    group: "Monitoreo",
    items: [
      { id: "dashboard", label: "Resumen", icon: LayoutDashboard },
      { id: "alerts", label: "Alertas", icon: BellRing },
      { id: "logs", label: "Logs y eventos", icon: ScrollText },
      { id: "incidents", label: "Incidentes", icon: ShieldAlert },
      { id: "ip", label: "Consulta IP", icon: Globe }
    ]
  },
  {
    group: "Herramientas",
    items: [
      { id: "resources", label: "Reglas y Playbooks", icon: FileStack },
      { id: "assistant", label: "Asistente IA", icon: Bot }
    ]
  },
  { group: "Sistema", items: [{ id: "inspector", label: "Actividad MCP", icon: Activity }] }
];

const VIEW_META: Record<ViewId, [string, string]> = {
  dashboard: ["Resumen de seguridad", "Intentos fallidos por hora, alertas activas e IPs más activas"],
  alerts: ["Alertas activas", "Ejecuta reglas de detección y agrupa alertas en incidentes"],
  logs: ["Logs y búsqueda de eventos", "Importa archivos a SQLite, filtra por fecha/usuario y analiza patrones"],
  incidents: ["Historial de incidentes", "Seguimiento por estado (abierto, en análisis, cerrado) y notas"],
  ip: ["Consulta de IP", "Inteligencia local RFC 5737 + OSINT autorizado para IPs públicas"],
  resources: ["Reglas, Playbooks y Reportes", "Recursos de solo lectura (cyber://reglas, playbooks y reportes)"],
  assistant: ["Asistente IA", "Responde citando fuentes MCP y protege contra instrucciones escondidas"],
  inspector: ["Actividad MCP", "Herramientas, recursos y trazas JSON-RPC en vivo"]
};

export default function App() {
  const [view, setView] = React.useState<ViewId>("dashboard");
  const [health, setHealth] = React.useState<Health | null>(null);
  const [healthError, setHealthError] = React.useState(false);
  const [posture, setPosture] = React.useState<string | null>(null);
  const [pendingIp, setPendingIp] = React.useState<string | null>(null);
  const [counters, setCounters] = React.useState({ activeAlerts: 0, openIncidents: 0, traces: 0 });
  const [aiOpen, setAiOpen] = React.useState(false);
  const [navOpen, setNavOpen] = React.useState(false);
  const [refreshKey, setRefreshKey] = React.useState(0);

  const refreshHealth = React.useCallback(async () => {
    try {
      setHealth(await api<Health>("/api/health"));
      setHealthError(false);
    } catch {
      setHealthError(true);
    }
  }, []);

  const refreshCounters = React.useCallback(async () => {
    try {
      const [al, inc, tr, dash] = await Promise.all([
        api<{ alerts: Alert[] }>("/api/alerts"),
        api<{ incidents: Incident[] }>("/api/incidents"),
        api<{ traces: Trace[] }>("/api/mcp/traces?limit=100"),
        api<{ summary: { posture: string } }>("/api/dashboard")
      ]);
      const openCount = inc.incidents.filter((i) => !["CERRADO", "RESUELTO", "FALSO_POSITIVO"].includes(i.status)).length;
      setCounters({ activeAlerts: al.alerts.length, openIncidents: openCount, traces: tr.traces.length });
      setPosture(dash.summary.posture);
    } catch {
      /* el indicador de conexión ya muestra el error */
    }
  }, []);

  React.useEffect(() => {
    refreshHealth();
    refreshCounters();
  }, [refreshHealth, refreshCounters]);

  const go = React.useCallback((v: ViewId) => {
    setView(v);
    setNavOpen(false);
  }, []);

  const ctx = {
    view,
    go,
    investigateIp: (ip: string) => {
      setPendingIp(ip);
      go("ip");
    },
    pendingIp,
    consumePendingIp: () => {
      const ip = pendingIp;
      setPendingIp(null);
      return ip;
    },
    health,
    refreshHealth,
    counters,
    refreshCounters
  };

  const [title, subtitle] = VIEW_META[view];
  const alert = posture === "ALERTA_ELEVADA";

  return (
    <AppProvider value={ctx}>
      <ShaderBackground dim={0.55} />

      <div className="flex min-h-screen">
        <aside
          className={cn(
            "fixed inset-y-0 left-0 z-40 flex w-[248px] flex-col border-r border-border bg-sidebar backdrop-blur-2xl transition-transform lg:translate-x-0",
            navOpen ? "translate-x-0" : "-translate-x-full"
          )}
        >
          <div className="flex items-center gap-3 px-5 pt-6 pb-5">
            <span className="grid size-10 place-content-center rounded-[12px] bg-gradient-to-br from-violet-500 to-indigo-600 shadow-[0_8px_24px_-6px_rgba(139,92,246,0.7)]">
              <ShieldCheck className="size-5 text-white" />
            </span>
            <div className="flex-1">
              <p className="text-[15px] font-semibold tracking-tight">CyberGuard</p>
              <p className="text-[11.5px] text-muted-foreground">SOC con IA · MCP</p>
            </div>
            <button className="text-muted-foreground lg:hidden" onClick={() => setNavOpen(false)} aria-label="Cerrar menú">
              <X className="size-5" />
            </button>
          </div>

          <div className="mx-4 mb-4 rounded-[12px] bg-black/25 px-3.5 py-3 ring-1 ring-border">
            <div className="flex items-center gap-2 text-[12.5px] font-medium">
              <span className="relative flex size-2">
                {!healthError && health && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
                )}
                <span className={cn("relative inline-flex size-2 rounded-full", healthError ? "bg-red-500" : health ? "bg-emerald-400" : "bg-zinc-500")} />
              </span>
              {healthError ? "MCP desconectado" : health ? `MCP (${health.mcpTransport || "HTTP"})` : "Conectando…"}
            </div>
            {health && (
              <p className="mt-1 font-mono text-[11px] text-muted-foreground">
                {health.toolsCount} tools · {health.resourcesCount} resources
              </p>
            )}
          </div>

          <nav className="flex-1 overflow-y-auto px-3">
            {NAV.map((g) => (
              <div key={g.group} className="mb-4">
                <p className="mb-1.5 px-2 text-[10.5px] font-semibold tracking-[0.12em] text-muted-foreground/70 uppercase">{g.group}</p>
                {g.items.map((it) => {
                  const active = view === it.id;
                  const count =
                    it.id === "alerts"
                      ? counters.activeAlerts
                      : it.id === "incidents"
                        ? counters.openIncidents
                        : it.id === "inspector"
                          ? counters.traces
                          : 0;
                  return (
                    <button
                      key={it.id}
                      onClick={() => go(it.id)}
                      className={cn(
                        "group mb-0.5 flex w-full items-center gap-3 rounded-[10px] px-3 py-2 text-[13.5px] transition",
                        active
                          ? "bg-gradient-to-r from-violet-500/25 to-violet-500/5 text-white ring-1 ring-violet-400/30"
                          : "text-muted-foreground hover:bg-white/[0.05] hover:text-foreground"
                      )}
                    >
                      <it.icon className={cn("size-[17px]", active ? "text-violet-300" : "")} />
                      <span className="flex-1 text-left">{it.label}</span>
                      {count > 0 && (
                        <span
                          className={cn(
                            "rounded-full px-1.5 py-px font-mono text-[10.5px]",
                            it.id === "alerts" || it.id === "incidents" ? "bg-red-500/20 text-red-300" : "bg-white/10 text-muted-foreground"
                          )}
                        >
                          {count}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>

          <div className="border-t border-border px-5 py-4 text-[11px] text-muted-foreground">
            <p>Datos simulados RFC 5737</p>
            <p className="font-mono">v2.0 · modo defensivo</p>
          </div>
        </aside>
        {navOpen && <div className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={() => setNavOpen(false)} />}

        <div className="flex min-w-0 flex-1 flex-col lg:pl-[248px]">
          <header className="sticky top-0 z-20 flex flex-wrap items-center gap-3 border-b border-border bg-background/40 px-4 py-3.5 backdrop-blur-2xl sm:px-7">
            <button className="text-muted-foreground lg:hidden" onClick={() => setNavOpen(true)} aria-label="Abrir menú">
              <Menu className="size-5" />
            </button>
            <div className="min-w-0 flex-1">
              <h1 className="truncate text-[18px] font-semibold tracking-[-0.01em]">{title}</h1>
              <p className="truncate text-[12.5px] text-muted-foreground">{subtitle}</p>
            </div>
            {posture && (
              <span
                className={cn(
                  "hidden items-center gap-1.5 rounded-full px-3 py-1 font-mono text-[11px] ring-1 sm:inline-flex",
                  alert ? "bg-red-500/10 text-red-300 ring-red-500/40" : "bg-emerald-500/10 text-emerald-300 ring-emerald-500/40"
                )}
              >
                <span className={cn("size-1.5 rounded-full", alert ? "animate-pulse bg-red-400" : "bg-emerald-400")} />
                {alert ? "Alerta elevada" : "Estable"}
              </span>
            )}
            <Button variant="outline" size="sm" onClick={() => setAiOpen(true)} title="Configurar modelo de IA">
              <Sparkles className="text-violet-300" />
              <span className="max-w-[220px] truncate">{health ? `${health.ai.activeLabel} · ${health.ai.activeModel}` : "Modelo…"}</span>
            </Button>
            <Button
              variant="outline"
              size="icon"
              title="Actualizar datos"
              onClick={() => {
                refreshHealth();
                refreshCounters();
                setRefreshKey((k) => k + 1);
              }}
            >
              <RefreshCw />
            </Button>
          </header>

          <main key={`${view}-${refreshKey}`} className="animate-fade-up mx-auto w-full max-w-[1400px] flex-1 p-4 sm:p-7">
            {view === "dashboard" && <Dashboard />}
            {view === "alerts" && <AlertsView />}
            {view === "logs" && <Logs />}
            {view === "incidents" && <Incidents />}
            {view === "ip" && <IpIntel />}
            {view === "resources" && <Resources />}
            {view === "assistant" && <Assistant />}
            {view === "inspector" && <Inspector />}
          </main>
        </div>
      </div>

      <AiConfigDialog open={aiOpen} onClose={() => setAiOpen(false)} />
    </AppProvider>
  );
}
