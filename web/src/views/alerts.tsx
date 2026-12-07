import * as React from "react";
import { BellRing, Layers, Play, ShieldPlus } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import { SeverityBadge, StatusBadge, SEVERITY_LABEL } from "@/components/ui/badge";
import { Dialog } from "@/components/ui/dialog";
import { EmptyState, Loading, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Alert, type RulesRunResult } from "@/lib/api";

const SEVERITIES = ["CRITICA", "ALTA", "MEDIA", "BAJA"];

export default function AlertsView() {
  const { toast, investigateIp, refreshCounters, go } = useApp();
  const [alerts, setAlerts] = React.useState<Alert[] | null>(null);
  const [severidad, setSeveridad] = React.useState("");
  const [selected, setSelected] = React.useState<string[]>([]);
  const [running, setRunning] = React.useState(false);
  const [groupOpen, setGroupOpen] = React.useState(false);
  const [resumen, setResumen] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const q = severidad ? `?severidad=${severidad}` : "";
      const res = await api<{ alerts: Alert[] }>(`/api/alerts${q}`);
      setAlerts(res.alerts);
      setSelected((prev) => prev.filter((c) => res.alerts.some((a) => a.code === c)));
    } catch (err) {
      toast((err as Error).message, true);
    }
  }, [severidad, toast]);

  React.useEffect(() => {
    load();
  }, [load]);

  const runRules = async () => {
    setRunning(true);
    try {
      const res = await api<RulesRunResult>("/api/rules/run", { method: "POST", body: JSON.stringify({}) });
      toast(
        res.newAlertsCount > 0
          ? `Reglas ejecutadas: ${res.newAlertsCount} alerta(s) nueva(s) en ${res.eventsAnalyzed} eventos.`
          : `Reglas ejecutadas sobre ${res.eventsAnalyzed} eventos: sin alertas nuevas.`
      );
      await load();
      refreshCounters();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setRunning(false);
    }
  };

  const toggle = (code: string) => {
    setSelected((prev) => (prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]));
  };

  const createFromSelected = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selected.length === 0) return;
    setCreating(true);
    try {
      const res = await api<{ message: string }>("/api/incidents", {
        method: "POST",
        body: JSON.stringify({
          ids_alertas: selected,
          resumen: resumen.trim() || `Incidente agrupado desde ${selected.join(", ")}`
        })
      });
      toast(res.message);
      setSelected([]);
      setResumen("");
      setGroupOpen(false);
      await load();
      refreshCounters();
      go("incidents");
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader
          icon={<BellRing />}
          title="Alertas activas sin atender"
          subtitle={alerts ? `${alerts.length} alerta(s) · reglas evaluadas en código del servidor MCP` : "Cargando…"}
          actions={
            <>
              <Select value={severidad} onChange={(e) => setSeveridad(e.target.value)} className="w-auto">
                <option value="">Todas las severidades</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {SEVERITY_LABEL[s]}
                  </option>
                ))}
              </Select>
              <Button variant="outline" size="sm" onClick={runRules} disabled={running}>
                <Play />
                {running ? "Evaluando…" : "Ejecutar reglas"}
              </Button>
              <Button size="sm" disabled={selected.length === 0} onClick={() => setGroupOpen(true)}>
                <Layers />
                Agrupar en incidente ({selected.length})
              </Button>
            </>
          }
        />
        <CardContent className="flex flex-wrap gap-2 pt-3">
          <McpSource label="tools/call alertas_activas" />
          <McpSource label="tools/call ejecutar_reglas" />
          <McpSource label="tools/call crear_incidente" />
        </CardContent>
      </Card>

      {!alerts ? (
        <Loading />
      ) : alerts.length === 0 ? (
        <Card>
          <EmptyState icon={<BellRing />} text="No hay alertas activas sin atender para este filtro." />
        </Card>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {alerts.map((a) => {
            const isChecked = selected.includes(a.code);
            return (
              <Card key={a.id} className={isChecked ? "ring-violet-400/60" : ""}>
                <CardContent className="grid gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="checkbox"
                      checked={isChecked}
                      onChange={() => toggle(a.code)}
                      aria-label={`Seleccionar alerta ${a.code}`}
                      className="size-4 accent-violet-500"
                    />
                    <span className="rounded-md bg-white/5 px-2 py-0.5 font-mono text-[11px] ring-1 ring-border">{a.code}</span>
                    <SeverityBadge value={a.severity} />
                    <StatusBadge value={a.status} />
                    <span className="rounded-md bg-violet-500/10 px-2 py-0.5 font-mono text-[11px] text-violet-200 ring-1 ring-violet-400/30">
                      {a.rule_id} · {a.rule_name}
                    </span>
                  </div>

                  <p className="text-[13.5px] font-medium text-foreground">{a.summary}</p>

                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted-foreground">
                    <span>
                      IP origen:{" "}
                      <button onClick={() => investigateIp(a.source_ip)} className="font-mono text-violet-300 hover:underline">
                        {a.source_ip}
                      </button>
                    </span>
                    <span>Eventos respaldo: {a.event_count}</span>
                    <span className="font-mono text-[11px]">
                      {a.window_start.slice(0, 19).replace("T", " ")} → {a.window_end.slice(11, 19)}
                    </span>
                  </div>

                  {a.sampleEvents && a.sampleEvents.length > 0 && (
                    <div className="grid gap-1 rounded-[10px] bg-black/30 p-2.5 font-mono text-[11px] text-zinc-300 ring-1 ring-border">
                      {a.sampleEvents.slice(0, 3).map((ev) => (
                        <p key={ev.id} className="truncate">
                          #{ev.id} [{ev.timestamp.slice(11, 19)}] {ev.username ? `usr=${ev.username} ` : ""}
                          {ev.details}
                        </p>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}

      <Dialog
        open={groupOpen}
        onClose={() => setGroupOpen(false)}
        title="Agrupar alertas en incidente"
        description={`Se agruparán ${selected.length} alerta(s) (${selected.join(", ")}) mediante la tool crear_incidente.`}
      >
        <form onSubmit={createFromSelected} className="grid gap-3">
          <div>
            <Label>Resumen del incidente</Label>
            <Textarea
              required
              minLength={5}
              maxLength={1500}
              rows={3}
              value={resumen}
              onChange={(e) => setResumen(e.target.value)}
              placeholder="Ej. Ataque coordinado nocturno de fuerza bruta y rutas sensibles..."
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setGroupOpen(false)}>
              Cancelar
            </Button>
            <Button type="submit" disabled={creating}>
              <ShieldPlus />
              {creating ? "Creando…" : "Crear incidente"}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
