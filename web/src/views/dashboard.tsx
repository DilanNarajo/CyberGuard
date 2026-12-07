import * as React from "react";
import { Crosshair, Flame, Radar, ShieldAlert, X } from "lucide-react";
import { AreaTrend, BarCompare, ChartCard, DonutBreakdown, KpiCard } from "@/components/ui/revenue-charts-kpi";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { SeverityBadge, SEVERITY_LABEL, SEVERITY_SLOT } from "@/components/ui/badge";
import { McpSource, Loading, EmptyState } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Incident, type PatternResult, type SecurityEvent, type SocSummary } from "@/lib/api";

const SEVERITIES = ["CRITICA", "ALTA", "MEDIA", "BAJA"] as const;

/** Agrupa eventos por hora (hora local del log) para la línea de tiempo. */
type TimelineRow = { hour: string; CRITICA: number; ALTA: number; MEDIA: number; BAJA: number } & Record<string, number | string>;
function buildTimeline(events: SecurityEvent[]): TimelineRow[] {
  const byHour = new Map<string, Record<string, number>>();
  for (const e of events) {
    const hour = `${e.timestamp.slice(11, 13)}:00`;
    const row = byHour.get(hour) ?? { CRITICA: 0, ALTA: 0, MEDIA: 0, BAJA: 0 };
    row[e.severity] = (row[e.severity] ?? 0) + 1;
    byHour.set(hour, row);
  }
  return [...byHour.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([hour, r]) => ({ hour, CRITICA: 0, ALTA: 0, MEDIA: 0, BAJA: 0, ...r }) as TimelineRow);
}

export default function Dashboard() {
  const { investigateIp, toast } = useApp();
  const [summary, setSummary] = React.useState<SocSummary | null>(null);
  const [allEvents, setAllEvents] = React.useState<SecurityEvent[]>([]);
  const [recent, setRecent] = React.useState<SecurityEvent[]>([]);
  const [sevFilter, setSevFilter] = React.useState("");
  const [patterns, setPatterns] = React.useState<PatternResult | null>(null);
  const [correlating, setCorrelating] = React.useState(false);

  React.useEffect(() => {
    (async () => {
      try {
        const [dash, ev] = await Promise.all([
          api<{ summary: SocSummary; incidents: Incident[]; recentEvents: SecurityEvent[] }>("/api/dashboard"),
          api<{ events: SecurityEvent[] }>("/api/events?limite=100")
        ]);
        setSummary(dash.summary);
        setRecent(dash.recentEvents);
        setAllEvents(ev.events);
      } catch (err) {
        toast(`No se pudo cargar el resumen: ${(err as Error).message}`, true);
      }
    })();
  }, [toast]);

  const changeFilter = async (sev: string) => {
    setSevFilter(sev);
    try {
      const q = sev ? `?severidad=${sev}&limite=12` : "?limite=12";
      setRecent((await api<{ events: SecurityEvent[] }>(`/api/events${q}`)).events);
    } catch (err) {
      toast((err as Error).message, true);
    }
  };

  const runCorrelation = async () => {
    setCorrelating(true);
    try {
      const res = await api<PatternResult>("/api/patterns?umbral=3");
      setPatterns(res);
      toast(`Correlación completada: ${res.logCorrelation.totalFindings} hallazgos en logs.`);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setCorrelating(false);
    }
  };

  if (!summary) return <Loading label="Consultando el servidor MCP…" />;

  const timeline = buildTimeline(allEvents);
  const totalsPerHour = timeline.map((r) => SEVERITIES.reduce((n, s) => n + Number(r[s] ?? 0), 0));
  const criticalPerHour = timeline.map((r) => r.CRITICA ?? 0);
  const sevCount = (s: string) => summary.eventsBySeverity.find((x) => x.severity === s)?.count ?? 0;
  const maxIpEvents = Math.max(1, ...summary.topSourceIps.map((x) => x.events));

  return (
    <div className="grid gap-4">
      {/* KPIs */}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard label="Eventos registrados" value={summary.kpis.totalEvents} trend={totalsPerHour} className="backdrop-blur-xl" />
        <KpiCard
          label="Alertas críticas"
          value={<span className="text-red-300">{summary.kpis.criticalAlerts}</span>}
          trend={criticalPerHour}
          className="backdrop-blur-xl"
        />
        <KpiCard
          label="Incidentes abiertos"
          value={<span className="text-amber-200">{summary.kpis.openIncidents}</span>}
          className="backdrop-blur-xl"
        />
        <KpiCard
          label="IPs sospechosas"
          value={<span className="text-violet-200">{summary.kpis.suspiciousIps}</span>}
          className="backdrop-blur-xl"
        />
      </div>

      {/* Gráficas */}
      <div className="grid gap-4 xl:grid-cols-5">
        <ChartCard
          title="Actividad por hora"
          subtitle="Eventos de seguridad por severidad (SQLite vía MCP)"
          actions={<McpSource label="consultar_eventos" />}
          className="backdrop-blur-xl xl:col-span-3"
        >
          <AreaTrend
            data={timeline}
            xKey="hour"
            stacked
            height={230}
            description="Eventos de seguridad por hora y severidad"
            series={SEVERITIES.map((s) => ({ key: s, label: SEVERITY_LABEL[s], slot: SEVERITY_SLOT[s] }))}
          />
        </ChartCard>
        <ChartCard
          title="Eventos por severidad"
          subtitle="Distribución total"
          actions={<McpSource label="cyberguard://soc/resumen" />}
          className="backdrop-blur-xl xl:col-span-2"
        >
          <DonutBreakdown
            centerLabel="Eventos"
            description="Eventos de seguridad por severidad"
            data={SEVERITIES.map((s) => ({ label: SEVERITY_LABEL[s], value: sevCount(s), slot: SEVERITY_SLOT[s] }))}
          />
        </ChartCard>
      </div>

      <ChartCard
        title="Tipos de eventos"
        subtitle="Cantidad de eventos por categoría detectada"
        actions={<McpSource label="cyberguard://soc/resumen" />}
        className="backdrop-blur-xl"
      >
        <BarCompare
          data={summary.eventsByType.map((t) => ({ type: t.event_type, count: t.count }))}
          xKey="type"
          height={210}
          xFormat={(v) => v.replace(/_/g, " ")}
          description="Eventos por tipo"
          series={[{ key: "count", label: "Eventos", slot: 5 }]}
        />
      </ChartCard>

      {/* Correlación */}
      {patterns && (
        <Card className="animate-fade-up ring-violet-400/40">
          <CardHeader
            icon={<Radar />}
            title="Correlación de patrones sospechosos"
            subtitle={`Tool detectar_patrones_sospechosos · ${patterns.logCorrelation.filesScanned.length} archivos · ${patterns.logCorrelation.totalFindings} hallazgos en logs`}
            actions={
              <Button variant="ghost" size="icon" onClick={() => setPatterns(null)} aria-label="Cerrar">
                <X />
              </Button>
            }
          />
          <CardContent className="grid gap-5 lg:grid-cols-2">
            <div>
              <p className="mb-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">IPs reincidentes</p>
              <div className="grid gap-2">
                {patterns.dbPatterns.repeatedOffenderIps.map((r) => (
                  <button
                    key={r.source_ip}
                    onClick={() => investigateIp(r.source_ip)}
                    className="flex items-center justify-between gap-3 rounded-[12px] bg-black/20 px-3.5 py-2.5 text-left ring-1 ring-border transition hover:ring-violet-400/50"
                  >
                    <div className="min-w-0">
                      <p className="font-mono text-[13px] text-violet-200">{r.source_ip}</p>
                      <p className="truncate text-[11.5px] text-muted-foreground">{r.event_types.replace(/,/g, " · ")}</p>
                    </div>
                    <span className="font-mono text-[12px] whitespace-nowrap text-muted-foreground">{r.total_events} eventos</span>
                  </button>
                ))}
              </div>
            </div>
            <div>
              <p className="mb-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">Recomendaciones defensivas</p>
              <ol className="grid gap-2">
                {patterns.defensiveRecommendations.map((r, i) => (
                  <li key={i} className="flex gap-3 rounded-[12px] bg-black/20 px-3.5 py-2.5 text-[12.5px] ring-1 ring-border">
                    <span className="grid size-5 shrink-0 place-content-center rounded-full bg-violet-500/25 font-mono text-[11px] text-violet-200">
                      {i + 1}
                    </span>
                    {r}
                  </li>
                ))}
              </ol>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Eventos recientes + IPs */}
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Flame />}
            title="Eventos recientes"
            subtitle="Últimos registros de la base de datos"
            actions={
              <>
                <Select value={sevFilter} onChange={(e) => changeFilter(e.target.value)} className="w-auto">
                  <option value="">Todas las severidades</option>
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {SEVERITY_LABEL[s]}
                    </option>
                  ))}
                </Select>
                <Button size="sm" onClick={runCorrelation} disabled={correlating}>
                  <Crosshair />
                  {correlating ? "Correlacionando…" : "Detectar patrones"}
                </Button>
              </>
            }
          />
          <CardContent className="overflow-x-auto pt-4">
            {recent.length === 0 ? (
              <EmptyState text="Sin eventos para el filtro seleccionado." />
            ) : (
              <table className="w-full min-w-[640px] text-[12.5px]">
                <thead>
                  <tr className="text-left text-[11px] tracking-wider text-muted-foreground uppercase">
                    <th className="pb-2 font-medium">Severidad</th>
                    <th className="pb-2 font-medium">Tipo</th>
                    <th className="pb-2 font-medium">IP origen</th>
                    <th className="pb-2 font-medium">Host</th>
                    <th className="pb-2 font-medium">Descripción</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((e) => (
                    <tr key={e.id} className="border-t border-border/60 transition hover:bg-white/[0.03]">
                      <td className="py-2.5 pr-3">
                        <SeverityBadge value={e.severity} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11.5px]">{e.event_type}</td>
                      <td className="py-2.5 pr-3">
                        <button onClick={() => investigateIp(e.source_ip)} className="font-mono text-violet-300 hover:text-violet-100 hover:underline">
                          {e.source_ip}
                        </button>
                      </td>
                      <td className="py-2.5 pr-3 text-muted-foreground">{e.target_host}</td>
                      <td className="py-2.5 text-muted-foreground">{e.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader icon={<ShieldAlert />} title="IPs con más actividad" subtitle="Clic para investigar" />
          <CardContent className="grid gap-2 pt-4">
            {summary.topSourceIps.map((ip) => {
              const risky = ip.high_risk_events > 0;
              const level = ip.high_risk_events >= 3 ? "Alto riesgo" : risky ? "Revisar" : "Normal";
              return (
                <button
                  key={ip.source_ip}
                  onClick={() => investigateIp(ip.source_ip)}
                  className="group rounded-[12px] bg-black/20 px-3.5 py-2.5 text-left ring-1 ring-border transition hover:ring-violet-400/50"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[13px] text-violet-200">{ip.source_ip}</span>
                    <span
                      className={
                        ip.high_risk_events >= 3
                          ? "text-[11px] font-medium text-red-300"
                          : risky
                            ? "text-[11px] font-medium text-amber-200"
                            : "text-[11px] text-muted-foreground"
                      }
                    >
                      {level}
                    </span>
                  </div>
                  <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-white/5">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-violet-500 to-red-400"
                      style={{ width: `${(ip.events / maxIpEvents) * 100}%` }}
                    />
                  </div>
                  <p className="mt-1.5 text-[11.5px] text-muted-foreground">
                    {ip.events} eventos · {ip.high_risk_events} de riesgo alto
                  </p>
                </button>
              );
            })}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
