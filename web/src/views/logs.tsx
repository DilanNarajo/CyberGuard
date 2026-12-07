import * as React from "react";
import { Database, FileSearch, FileText, ScanSearch, Search, TerminalSquare } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input, Select, Textarea } from "@/components/ui/input";
import { SeverityBadge, StatusBadge, SEVERITY_LABEL } from "@/components/ui/badge";
import { EmptyState, FindingCard, Loading, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Capabilities, type ImportLogsResult, type LogAnalysis, type ResourceContent, type SecurityEvent } from "@/lib/api";

const SAMPLE = `Dec 07 10:02:11 srv-lab sshd[901]: Failed password for root from 203.0.113.200 port 51000 ssh2
Dec 07 10:02:13 srv-lab sshd[903]: Failed password for root from 203.0.113.200 port 51002 ssh2
Dec 07 10:02:15 srv-lab sshd[905]: Failed password for admin from 203.0.113.200 port 51004 ssh2
Dec 07 10:02:17 srv-lab sshd[907]: Failed password for root from 203.0.113.200 port 51006 ssh2
Dec 07 10:02:19 srv-lab sshd[909]: Failed password for root from 203.0.113.200 port 51008 ssh2`;

const SEV_COLORS: Record<string, string> = {
  CRITICA: "text-red-300",
  ALTA: "text-amber-200",
  MEDIA: "text-sky-200",
  BAJA: "text-emerald-200"
};

export default function Logs() {
  const { toast, investigateIp } = useApp();
  const [files, setFiles] = React.useState<string[]>([]);
  const [file, setFile] = React.useState("eventos-simulados.csv");
  const [raw, setRaw] = React.useState<ResourceContent | null>(null);
  const [analysis, setAnalysis] = React.useState<LogAnalysis | null>(null);
  const [custom, setCustom] = React.useState("");
  const [busy, setBusy] = React.useState<string | null>(null);

  // Buscador de eventos en SQLite (tool buscar_eventos)
  const [filters, setFilters] = React.useState({
    ip: "",
    usuario: "",
    resultado: "",
    desde: "",
    hasta: "",
    busqueda: ""
  });
  const [events, setEvents] = React.useState<SecurityEvent[] | null>(null);
  const [searching, setSearching] = React.useState(false);

  React.useEffect(() => {
    api<Capabilities>("/api/mcp/capabilities")
      .then((c) => {
        const logs = c.resources.filter((r) => r.uri.startsWith("cyberguard://logs/")).map((r) => r.name);
        setFiles(logs);
        if (logs.length && !logs.includes("eventos-simulados.csv")) setFile(logs[0]);
      })
      .catch((err) => toast(err.message, true));
  }, [toast]);

  const searchEvents = React.useCallback(async (f = filters) => {
    setSearching(true);
    try {
      const q = new URLSearchParams();
      if (f.ip.trim()) q.set("ip", f.ip.trim());
      if (f.usuario.trim()) q.set("usuario", f.usuario.trim());
      if (f.resultado) q.set("resultado", f.resultado);
      if (f.desde) q.set("desde", f.desde);
      if (f.hasta) q.set("hasta", f.hasta);
      if (f.busqueda.trim()) q.set("busqueda", f.busqueda.trim());
      q.set("limite", "40");
      const res = await api<{ events: SecurityEvent[] }>(`/api/events?${q}`);
      setEvents(res.events);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setSearching(false);
    }
  }, [filters, toast]);

  React.useEffect(() => {
    searchEvents({ ip: "", usuario: "", resultado: "", desde: "", hasta: "", busqueda: "" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const run = async (kind: string, fn: () => Promise<void>) => {
    setBusy(kind);
    try {
      await fn();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setBusy(null);
    }
  };

  const loadRaw = () =>
    run("raw", async () => {
      setRaw(await api<ResourceContent>(`/api/logs/${encodeURIComponent(file)}`));
    });

  const importToSqlite = () =>
    run("import", async () => {
      const res = await api<ImportLogsResult>("/api/logs/import", {
        method: "POST",
        body: JSON.stringify({ ruta: file, tipo: "auto" })
      });
      toast(`${file}: ${res.insertedCount} eventos importados (${res.duplicatesSkipped} duplicados omitidos).`);
      searchEvents();
    });

  const analyzeFile = () =>
    run("file", async () => {
      const res = await api<LogAnalysis>("/api/logs/analyze", { method: "POST", body: JSON.stringify({ archivo: file }) });
      setAnalysis(res);
      toast(`${file} analizado: ${res.findingsCount} hallazgos.`);
    });

  const analyzeCustom = () => {
    if (!custom.trim()) return toast("Pega al menos una línea de log.", true);
    run("custom", async () => {
      const res = await api<LogAnalysis>("/api/logs/analyze", {
        method: "POST",
        body: JSON.stringify({ contenido_personalizado: custom })
      });
      setAnalysis(res);
      toast(`Texto analizado: ${res.findingsCount} hallazgos.`);
    });
  };

  return (
    <div className="grid gap-4">
      <div className="grid gap-4 xl:grid-cols-5">
        <div className="grid content-start gap-4 xl:col-span-2">
          <Card>
            <CardHeader
              icon={<FileText />}
              title="Archivos de log"
              subtitle="Leer (Resource) · Importar o analizar (Tools MCP)"
            />
            <CardContent className="grid gap-3">
              <Select value={file} onChange={(e) => setFile(e.target.value)}>
                {files.map((f) => (
                  <option key={f} value={f}>
                    {f}
                  </option>
                ))}
              </Select>
              <div className="grid grid-cols-3 gap-2">
                <Button variant="outline" onClick={loadRaw} disabled={!!busy}>
                  <FileSearch />
                  {busy === "raw" ? "…" : "Ver"}
                </Button>
                <Button variant="secondary" onClick={importToSqlite} disabled={!!busy}>
                  <Database />
                  {busy === "import" ? "…" : "Importar"}
                </Button>
                <Button onClick={analyzeFile} disabled={!!busy}>
                  <ScanSearch />
                  {busy === "file" ? "…" : "Analizar"}
                </Button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <McpSource label="tools/call importar_logs" />
                <McpSource label="tools/call analizar_logs" />
              </div>
            </CardContent>
          </Card>

          <Card>
            <CardHeader icon={<TerminalSquare />} title="Analizar texto propio" subtitle="Pega líneas de SSH, Nginx/Apache o UFW" />
            <CardContent className="grid gap-3">
              <Textarea
                rows={6}
                value={custom}
                onChange={(e) => setCustom(e.target.value)}
                placeholder="Pega aquí líneas de log…"
                className="font-mono text-[11.5px]"
              />
              <div className="flex gap-2">
                <Button variant="ghost" size="sm" onClick={() => setCustom(SAMPLE)}>
                  Cargar ejemplo
                </Button>
                <Button size="sm" className="ml-auto" onClick={analyzeCustom} disabled={!!busy}>
                  <ScanSearch />
                  {busy === "custom" ? "Analizando…" : "Analizar texto"}
                </Button>
              </div>
            </CardContent>
          </Card>

          {raw && (
            <Card className="animate-fade-up">
              <CardHeader title={raw.uri} subtitle={`${raw.mimeType} · ${raw.text.split("\n").length} líneas`} />
              <CardContent>
                <pre className="max-h-[300px] overflow-auto rounded-[12px] bg-black/45 p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-border">
                  {raw.text}
                </pre>
              </CardContent>
            </Card>
          )}
        </div>

        <Card className="xl:col-span-3">
          <CardHeader
            icon={<ScanSearch />}
            title="Hallazgos en archivo o texto"
            subtitle={analysis ? `Fuente: ${analysis.source}` : "Ejecuta un análisis o importa eventos a SQLite"}
          />
          <CardContent>
            {busy === "file" || busy === "custom" ? (
              <Loading label="El servidor MCP está analizando el log…" />
            ) : !analysis ? (
              <EmptyState icon={<ScanSearch />} text="Elige un archivo y pulsa “Analizar” o “Importar” para normalizarlo en SQLite." />
            ) : (
              <div className="grid gap-4">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-6">
                  <Stat label="Líneas" value={analysis.totalLines} />
                  <Stat label="Hallazgos" value={analysis.findingsCount} />
                  {Object.entries(analysis.severityCounts).map(([s, n]) => (
                    <Stat key={s} label={SEVERITY_LABEL[s] ?? s} value={n} className={SEV_COLORS[s]} />
                  ))}
                </div>
                {analysis.topIps.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2 text-[12px]">
                    <span className="text-muted-foreground">IPs más activas:</span>
                    {analysis.topIps.map((t) => (
                      <button
                        key={t.ip}
                        onClick={() => investigateIp(t.ip)}
                        className="rounded-md bg-black/30 px-2 py-1 font-mono text-[11.5px] text-violet-200 ring-1 ring-border hover:ring-violet-400/50"
                      >
                        {t.ip} · {t.hits}
                      </button>
                    ))}
                  </div>
                )}
                {analysis.findings.length === 0 ? (
                  <EmptyState text="No se detectaron patrones sospechosos." />
                ) : (
                  analysis.findings.map((f, i) => <FindingCard key={i} f={f} onIp={investigateIp} />)
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Buscador de eventos normalizados en SQLite */}
      <Card>
        <CardHeader
          icon={<Search />}
          title="Búsqueda en eventos normalizados (SQLite)"
          subtitle="Filtra por IP, usuario, resultado o rango de fechas mediante buscar_eventos"
          actions={<McpSource label="tools/call buscar_eventos" />}
        />
        <CardContent className="grid gap-4">
          <form
            className="grid gap-2 sm:grid-cols-3 lg:grid-cols-7"
            onSubmit={(e) => {
              e.preventDefault();
              searchEvents();
            }}
          >
            <Input
              placeholder="IP (ej: 203.0.113.45)"
              value={filters.ip}
              onChange={(e) => setFilters((f) => ({ ...f, ip: e.target.value }))}
              className="font-mono text-[12px]"
            />
            <Input
              placeholder="Usuario (ej: admin)"
              value={filters.usuario}
              onChange={(e) => setFilters((f) => ({ ...f, usuario: e.target.value }))}
            />
            <Select value={filters.resultado} onChange={(e) => setFilters((f) => ({ ...f, resultado: e.target.value }))}>
              <option value="">Todos los resultados</option>
              <option value="fallido">Fallido</option>
              <option value="exitoso">Exitoso</option>
            </Select>
            <Input
              type="date"
              title="Desde"
              value={filters.desde}
              onChange={(e) => setFilters((f) => ({ ...f, desde: e.target.value }))}
            />
            <Input
              type="date"
              title="Hasta"
              value={filters.hasta}
              onChange={(e) => setFilters((f) => ({ ...f, hasta: e.target.value }))}
            />
            <Input
              placeholder="Palabra clave…"
              value={filters.busqueda}
              onChange={(e) => setFilters((f) => ({ ...f, busqueda: e.target.value }))}
            />
            <Button type="submit" disabled={searching}>
              <Search />
              {searching ? "Buscando…" : "Filtrar"}
            </Button>
          </form>

          {!events ? (
            <Loading />
          ) : events.length === 0 ? (
            <EmptyState text="No hay eventos que coincidan con esos filtros." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-[12px]">
                <thead>
                  <tr className="text-left text-[11px] tracking-wider text-muted-foreground uppercase">
                    <th className="pb-2 font-medium">ID</th>
                    <th className="pb-2 font-medium">Fecha/Hora</th>
                    <th className="pb-2 font-medium">IP</th>
                    <th className="pb-2 font-medium">Usuario</th>
                    <th className="pb-2 font-medium">Servicio</th>
                    <th className="pb-2 font-medium">Resultado</th>
                    <th className="pb-2 font-medium">Severidad</th>
                    <th className="pb-2 font-medium">Detalle</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => (
                    <tr key={ev.id} className="border-t border-border/60 hover:bg-white/[0.03]">
                      <td className="py-2 pr-3 font-mono text-muted-foreground">#{ev.id}</td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-muted-foreground">{ev.timestamp.slice(0, 19).replace("T", " ")}</td>
                      <td className="py-2 pr-3">
                        <button onClick={() => investigateIp(ev.source_ip)} className="font-mono text-violet-300 hover:underline">
                          {ev.source_ip}
                        </button>
                      </td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-zinc-200">{ev.username || "—"}</td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-muted-foreground">{ev.service}</td>
                      <td className="py-2 pr-3">
                        <StatusBadge value={ev.result} />
                      </td>
                      <td className="py-2 pr-3">
                        <SeverityBadge value={ev.severity} />
                      </td>
                      <td className="py-2 text-muted-foreground">{ev.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Stat({ label, value, className }: { label: string; value: number; className?: string }) {
  return (
    <div className="rounded-[12px] bg-black/20 px-3 py-2.5 ring-1 ring-border">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p className={`text-[20px] font-semibold tabular-nums ${className ?? ""}`}>{value}</p>
    </div>
  );
}
