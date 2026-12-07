import * as React from "react";
import { BellRing, Crosshair, Flame, ShieldAlert } from "lucide-react";
import { AreaTrend, BarCompare, ChartCard, DonutBreakdown, KpiCard } from "@/components/ui/revenue-charts-kpi";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/input";
import { SeverityBadge, StatusBadge, SEVERITY_LABEL, SEVERITY_SLOT } from "@/components/ui/badge";
import { McpSource, Loading, EmptyState } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Alert, type Incident, type RulesRunResult, type SecurityEvent, type SocSummary } from "@/lib/api";

const SEVERITIES = ["CRITICA", "ALTA", "MEDIA", "BAJA"] as const;

export default function Dashboard() {
  const { investigateIp, toast, go, refreshCounters } = useApp();
  const [summary, setSummary] = React.useState<SocSummary | null>(null);
  const [activeAlerts, setActiveAlerts] = React.useState<Alert[]>([]);
  const [recent, setRecent] = React.useState<SecurityEvent[]>([]);
  const [sevFilter, setSevFilter] = React.useState("");
  const [runningRules, setRunningRules] = React.useState(false);

  const loadDashboard = React.useCallback(async () => {
    try {
      const dash = await api<{
        summary: SocSummary;
        activeAlerts: Alert[];
        incidents: Incident[];
        recentEvents: SecurityEvent[];
      }>("/api/dashboard");
      setSummary(dash.summary);
      setActiveAlerts(dash.activeAlerts || []);
      setRecent(dash.recentEvents || []);
    } catch (err) {
      toast(`No se pudo cargar el resumen: ${(err as Error).message}`, true);
    }
  }, [toast]);

  React.useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  const changeFilter = async (sev: string) => {
    setSevFilter(sev);
    try {
      const q = sev ? `?severidad=${sev}&limite=12` : "?limite=12";
      setRecent((await api<{ events: SecurityEvent[] }>(`/api/events${q}`)).events);
    } catch (err) {
      toast((err as Error).message, true);
    }
  };

  const runRules = async () => {
    setRunningRules(true);
    try {
      const res = await api<RulesRunResult>("/api/rules/run", { method: "POST", body: JSON.stringify({}) });
      toast(
        res.newAlertsCount > 0
          ? `Reglas ejecutadas: ${res.newAlertsCount} alerta(s) nueva(s).`
          : `Reglas evaluadas sobre ${res.eventsAnalyzed} eventos: sin novedades.`
      );
      await loadDashboard();
      refreshCounters();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setRunningRules(false);
    }
  };

  if (!summary) return <Loading label="Consultando el servidor MCP…" />;

  const failedByHour = summary.failedByHour || [];
  const failedTrend = failedByHour.map((r) => r.fallidos ?? 0);
  const sevCount = (s: string) => summary.eventsBySeverity.find((x) => x.severity === s)?.count ?? 0;
  const maxIpEvents = Math.max(1, ...summary.topSourceIps.map((x) => x.events));

  return (
    <div className="grid gap-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard label="Eventos registrados" value={summary.kpis.totalEvents} trend={failedTrend} className="backdrop-blur-xl" />
        <KpiCard
          label="Alertas activas"
          value={<span className="text-red-300">{summary.kpis.activeAlerts}</span>}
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

      <div className="grid gap-4 xl:grid-cols-5">
        <ChartCard
          title="Intentos fallidos por hora"
          subtitle="Comparativa horaria de eventos fallidos y exitosos (SQLite vía MCP)"
          actions={<McpSource label="cyberguard://soc/resumen" />}
          className="backdrop-blur-xl xl:col-span-3"
        >
          <AreaTrend
            data={failedByHour.map((r) => ({ hour: `${r.hour_key.slice(8, 10)}/${r.hour}`, fallidos: r.fallidos, exitosos: r.exitosos }))}
            xKey="hour"
            height={230}
            description="Intentos fallidos por hora"
            series={[
              { key: "fallidos", label: "Fallidos", slot: 1 },
              { key: "exitosos", label: "Exitosos", slot: 4 }
            ]}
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
        subtitle="Cantidad de eventos por categoría normalizada"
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

      {activeAlerts.length > 0 && (
        <Card>
          <CardHeader
            icon={<BellRing />}
            title="Alertas activas recientes"
            subtitle="Generadas por las reglas deterministas del servidor MCP"
            actions={
              <Button variant="outline" size="sm" onClick={() => go("alerts")}>
                Ver y agrupar ({activeAlerts.length})
              </Button>
            }
          />
          <CardContent className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {activeAlerts.slice(0, 6).map((a) => (
              <div key={a.id} className="rounded-[12px] bg-black/25 p-3 ring-1 ring-border">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-muted-foreground">{a.code}</span>
                  <SeverityBadge value={a.severity} />
                  <span className="ml-auto font-mono text-[10.5px] text-violet-200">{a.rule_name}</span>
                </div>
                <p className="mt-1.5 text-[12.5px] leading-snug text-foreground">{a.summary}</p>
                <div className="mt-2 flex items-center justify-between text-[11px] text-muted-foreground">
                  <button onClick={() => investigateIp(a.source_ip)} className="font-mono text-violet-300 hover:underline">
                    {a.source_ip}
                  </button>
                  <span>{a.event_count} eventos</span>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader
            icon={<Flame />}
            title="Línea de tiempo de eventos recientes"
            subtitle="Últimos registros normalizados en SQLite"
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
                <Button size="sm" onClick={runRules} disabled={runningRules}>
                  <Crosshair />
                  {runningRules ? "Evaluando…" : "Ejecutar reglas"}
                </Button>
              </>
            }
          />
          <CardContent className="overflow-x-auto pt-4">
            {recent.length === 0 ? (
              <EmptyState text="Sin eventos para el filtro seleccionado." />
            ) : (
              <table className="w-full min-w-[680px] text-[12.5px]">
                <thead>
                  <tr className="text-left text-[11px] tracking-wider text-muted-foreground uppercase">
                    <th className="pb-2 font-medium">Hora</th>
                    <th className="pb-2 font-medium">Severidad</th>
                    <th className="pb-2 font-medium">Resultado</th>
                    <th className="pb-2 font-medium">IP origen</th>
                    <th className="pb-2 font-medium">Usuario</th>
                    <th className="pb-2 font-medium">Detalle</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((e) => (
                    <tr key={e.id} className="border-t border-border/60 transition hover:bg-white/[0.03]">
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-muted-foreground">{e.timestamp.slice(5, 19).replace("T", " ")}</td>
                      <td className="py-2.5 pr-3">
                        <SeverityBadge value={e.severity} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <StatusBadge value={e.result} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <button onClick={() => investigateIp(e.source_ip)} className="font-mono text-violet-300 hover:text-violet-100 hover:underline">
                          {e.source_ip}
                        </button>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-muted-foreground">{e.username || "—"}</td>
                      <td className="py-2.5 text-muted-foreground">{e.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader icon={<ShieldAlert />} title="IPs más activas" subtitle="Clic para investigar" />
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
                    {ip.events} eventos · {ip.high_risk_events} fallidos/alto riesgo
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
