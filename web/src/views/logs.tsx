import * as React from "react";
import { FileSearch, FileText, ScanSearch, TerminalSquare } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Select, Textarea } from "@/components/ui/input";
import { SEVERITY_LABEL } from "@/components/ui/badge";
import { EmptyState, FindingCard, Loading, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Capabilities, type LogAnalysis, type ResourceContent } from "@/lib/api";

const SAMPLE = `Dec 01 10:02:11 srv-lab sshd[901]: Failed password for root from 203.0.113.200 port 51000 ssh2
Dec 01 10:02:13 srv-lab sshd[903]: Failed password for root from 203.0.113.200 port 51002 ssh2
Dec 01 10:02:15 srv-lab sshd[905]: Failed password for admin from 203.0.113.200 port 51004 ssh2
Dec 01 10:02:17 srv-lab sshd[907]: Failed password for root from 203.0.113.200 port 51006 ssh2
Dec 01 10:02:19 srv-lab sshd[909]: Failed password for root from 203.0.113.200 port 51008 ssh2`;

const SEV_COLORS: Record<string, string> = {
  CRITICA: "text-red-300",
  ALTA: "text-amber-200",
  MEDIA: "text-sky-200",
  BAJA: "text-emerald-200"
};

export default function Logs() {
  const { toast, investigateIp } = useApp();
  const [files, setFiles] = React.useState<string[]>([]);
  const [file, setFile] = React.useState("auth.log");
  const [raw, setRaw] = React.useState<ResourceContent | null>(null);
  const [analysis, setAnalysis] = React.useState<LogAnalysis | null>(null);
  const [custom, setCustom] = React.useState("");
  const [busy, setBusy] = React.useState<string | null>(null);

  React.useEffect(() => {
    api<Capabilities>("/api/mcp/capabilities")
      .then((c) => {
        const logs = c.resources.filter((r) => r.uri.startsWith("cyberguard://logs/")).map((r) => r.name);
        setFiles(logs);
        if (logs.length && !logs.includes("auth.log")) setFile(logs[0]);
      })
      .catch((err) => toast(err.message, true));
  }, [toast]);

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
    <div className="grid gap-4 xl:grid-cols-5">
      <div className="grid content-start gap-4 xl:col-span-2">
        <Card>
          <CardHeader
            icon={<FileText />}
            title="Archivos de log"
            subtitle="Leer = Resource MCP · Analizar = Tool MCP"
          />
          <CardContent className="grid gap-3">
            <Select value={file} onChange={(e) => setFile(e.target.value)}>
              {files.map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </Select>
            <div className="grid grid-cols-2 gap-2">
              <Button variant="outline" onClick={loadRaw} disabled={!!busy}>
                <FileSearch />
                {busy === "raw" ? "Leyendo…" : "Ver archivo"}
              </Button>
              <Button onClick={analyzeFile} disabled={!!busy}>
                <ScanSearch />
                {busy === "file" ? "Analizando…" : "Analizar log"}
              </Button>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <McpSource label={`resources/read cyberguard://logs/${file}`} />
              <McpSource label="tools/call analizar_logs" />
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader icon={<TerminalSquare />} title="Analizar texto propio" subtitle="Pega líneas de SSH, Nginx/Apache o UFW" />
          <CardContent className="grid gap-3">
            <Textarea
              rows={8}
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
              <pre className="max-h-[360px] overflow-auto rounded-[12px] bg-black/45 p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-border">
                {raw.text}
              </pre>
            </CardContent>
          </Card>
        )}
      </div>

      <Card className="xl:col-span-3">
        <CardHeader
          icon={<ScanSearch />}
          title="Hallazgos detectados"
          subtitle={analysis ? `Fuente: ${analysis.source}` : "Ejecuta un análisis para ver los resultados"}
        />
        <CardContent>
          {busy === "file" || busy === "custom" ? (
            <Loading label="El servidor MCP está analizando el log…" />
          ) : !analysis ? (
            <EmptyState icon={<ScanSearch />} text="Elige un archivo y pulsa “Analizar log”, o pega tu propio texto." />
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
