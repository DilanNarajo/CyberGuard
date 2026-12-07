import * as React from "react";
import { Globe, MapPin, Radar, Search, ShieldQuestion } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SeverityBadge, StatusBadge } from "@/components/ui/badge";
import { EmptyState, Loading, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type IpIntel } from "@/lib/api";
import { cn } from "@/lib/utils";

const CHIPS = ["203.0.113.45", "192.0.2.88", "192.0.2.77", "198.51.100.23", "198.51.100.55", "8.8.8.8"];

function riskColor(score: number) {
  if (score >= 80) return { bar: "bg-red-500", text: "text-red-300" };
  if (score >= 60) return { bar: "bg-amber-400", text: "text-amber-200" };
  if (score >= 30) return { bar: "bg-sky-400", text: "text-sky-200" };
  return { bar: "bg-emerald-400", text: "text-emerald-200" };
}

export default function IpIntelView() {
  const { toast, consumePendingIp } = useApp();
  const [ip, setIp] = React.useState("");
  const [data, setData] = React.useState<IpIntel | null>(null);
  const [busy, setBusy] = React.useState(false);

  const lookup = React.useCallback(
    async (value: string) => {
      const target = value.trim();
      if (!target) return;
      setIp(target);
      setBusy(true);
      try {
        setData(await api<IpIntel>(`/api/ip/${encodeURIComponent(target)}`));
      } catch (err) {
        toast((err as Error).message, true);
      } finally {
        setBusy(false);
      }
    },
    [toast]
  );

  React.useEffect(() => {
    const pending = consumePendingIp();
    if (pending) lookup(pending);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const risk = data ? riskColor(data.riskAssessment.score) : null;
  const osint = data?.externalOsint;

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader icon={<Search />} title="Investigar una dirección IP" subtitle="Inteligencia local (SQLite) + OSINT autorizado para IPs públicas" />
        <CardContent className="grid gap-3">
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              lookup(ip);
            }}
          >
            <Input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="Ej. 203.0.113.45" className="font-mono" />
            <Button type="submit" disabled={busy}>
              <Radar />
              {busy ? "Consultando…" : "Consultar"}
            </Button>
          </form>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[12px] text-muted-foreground">Ejemplos:</span>
            {CHIPS.map((c) => (
              <button
                key={c}
                onClick={() => lookup(c)}
                className="rounded-md bg-black/30 px-2 py-1 font-mono text-[11.5px] text-violet-200 ring-1 ring-border transition hover:ring-violet-400/50"
              >
                {c}
              </button>
            ))}
            <span className="ml-auto">
              <McpSource label="tools/call consultar_ip" />
            </span>
          </div>
        </CardContent>
      </Card>

      {busy ? (
        <Card>
          <Loading label="Consultando inteligencia de amenazas…" />
        </Card>
      ) : !data ? (
        <Card>
          <EmptyState icon={<Globe />} text="Escribe una IP o pulsa uno de los ejemplos para ver su reputación y actividad." />
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-1">
            <CardHeader icon={<ShieldQuestion />} title={data.ip} subtitle={data.networkScope.label} />
            <CardContent className="grid gap-4">
              <div>
                <div className="flex items-end justify-between">
                  <span className="text-[12px] text-muted-foreground">Puntaje de riesgo</span>
                  <span className={cn("text-[34px] leading-none font-semibold tabular-nums", risk!.text)}>{data.riskAssessment.score}</span>
                </div>
                <div className="mt-2 h-2 overflow-hidden rounded-full bg-white/10">
                  <div className={cn("h-full rounded-full transition-all duration-700", risk!.bar)} style={{ width: `${data.riskAssessment.score}%` }} />
                </div>
                <p className={cn("mt-2 font-mono text-[12px]", risk!.text)}>Nivel: {data.riskAssessment.level}</p>
              </div>
              <dl className="grid grid-cols-2 gap-2 text-[12px]">
                <Info label="Alcance" value={data.networkScope.scope} />
                <Info label="Enrutable" value={data.networkScope.routable ? "Sí" : "No"} />
                <Info label="Eventos locales" value={String(data.localActivity.eventsCount)} />
                <Info label="Incidentes" value={String(data.localActivity.incidentsCount)} />
              </dl>
              <p className="rounded-[10px] bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-100/90 ring-1 ring-emerald-500/20">
                <span className="font-semibold">Recomendación: </span>
                {data.defensiveRecommendation}
              </p>
            </CardContent>
          </Card>

          <div className="grid content-start gap-4 lg:col-span-2">
            <div className="grid gap-4 md:grid-cols-2">
              <Card>
                <CardHeader title="Inteligencia local" subtitle="Base de reputación del laboratorio" />
                <CardContent>
                  {data.localIntelligence ? (
                    <dl className="grid gap-2 text-[12.5px]">
                      <Row label="Clasificación" value={data.localIntelligence.classification} />
                      <Row label="País" value={data.localIntelligence.country} />
                      <Row label="ISP" value={data.localIntelligence.isp} />
                      <Row label="Última vez" value={data.localIntelligence.last_seen} />
                      <p className="mt-1 text-[12px] text-muted-foreground">{data.localIntelligence.notes}</p>
                    </dl>
                  ) : (
                    <EmptyState text="Sin registros en la base local." />
                  )}
                </CardContent>
              </Card>
              <Card>
                <CardHeader icon={<MapPin />} title="OSINT externo" subtitle={osint?.provider ?? "No aplica"} />
                <CardContent>
                  {osint && !osint.unavailable ? (
                    <dl className="grid gap-2 text-[12.5px]">
                      <Row label="Ubicación" value={[osint.city, osint.region, osint.country].filter(Boolean).join(", ")} />
                      <Row label="ISP" value={osint.isp} />
                      <Row label="Organización" value={osint.org} />
                      <Row label="ASN" value={osint.asn} />
                      <div className="mt-1 flex gap-2">
                        {osint.isProxyOrVpn && <span className="rounded-md bg-amber-500/15 px-2 py-0.5 text-[11px] text-amber-200">Proxy/VPN</span>}
                        {osint.isHostingProvider && <span className="rounded-md bg-sky-500/15 px-2 py-0.5 text-[11px] text-sky-200">Hosting</span>}
                      </div>
                    </dl>
                  ) : (
                    <EmptyState text={osint?.note ?? "Las IPs privadas o de documentación no se consultan externamente."} />
                  )}
                </CardContent>
              </Card>
            </div>

            <Card>
              <CardHeader title="Actividad registrada" subtitle="Eventos e incidentes asociados a esta IP" />
              <CardContent className="grid gap-2">
                {data.localActivity.incidents.map((i) => (
                  <div key={i.id} className="flex flex-wrap items-center gap-2 rounded-[10px] bg-black/20 px-3 py-2 text-[12.5px] ring-1 ring-border">
                    <span className="font-mono text-[11px]">{i.code}</span>
                    <SeverityBadge value={i.severity} />
                    <StatusBadge value={i.status} />
                    <span className="min-w-0 flex-1 truncate">{i.title}</span>
                  </div>
                ))}
                {data.localActivity.events.slice(0, 8).map((e) => (
                  <div key={e.id} className="flex flex-wrap items-center gap-2 rounded-[10px] bg-black/10 px-3 py-2 text-[12.5px] ring-1 ring-border">
                    <span className="font-mono text-[10.5px] text-muted-foreground">{e.timestamp.slice(0, 16).replace("T", " ")}</span>
                    <SeverityBadge value={e.severity} />
                    <span className="font-mono text-[11.5px] text-violet-200">{e.event_type}</span>
                    <span className="min-w-0 flex-1 truncate text-muted-foreground">{e.details}</span>
                  </div>
                ))}
                {data.localActivity.eventsCount === 0 && data.localActivity.incidentsCount === 0 && (
                  <EmptyState text="No hay actividad de esta IP en la base de eventos." />
                )}
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-[10px] bg-black/20 px-3 py-2 ring-1 ring-border">
      <dt className="text-[11px] text-muted-foreground">{label}</dt>
      <dd className="font-medium">{value}</dd>
    </div>
  );
}

function Row({ label, value }: { label: string; value?: string }) {
  return (
    <div className="flex justify-between gap-3 border-b border-border/60 pb-1.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="text-right">{value || "—"}</dd>
    </div>
  );
}
