import * as React from "react";
import { Activity, BookMarked, Database, Eraser, RefreshCw, Wrench } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { EmptyState, Loading } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Capabilities, type Trace } from "@/lib/api";
import { cn } from "@/lib/utils";

export default function Inspector() {
  const { toast, refreshCounters } = useApp();
  const [caps, setCaps] = React.useState<Capabilities | null>(null);
  const [traces, setTraces] = React.useState<Trace[] | null>(null);
  const [openTool, setOpenTool] = React.useState<string | null>(null);
  const [openTrace, setOpenTrace] = React.useState<number | null>(null);

  const loadTraces = React.useCallback(async () => {
    try {
      setTraces((await api<{ traces: Trace[] }>("/api/mcp/traces?limit=100")).traces);
    } catch (err) {
      toast((err as Error).message, true);
    }
  }, [toast]);

  React.useEffect(() => {
    api<Capabilities>("/api/mcp/capabilities")
      .then(setCaps)
      .catch((err) => toast(err.message, true));
    loadTraces();
  }, [loadTraces, toast]);

  const clear = async () => {
    try {
      await api("/api/mcp/traces", { method: "DELETE" });
      toast("Registro de actividad limpiado.");
      setTraces([]);
      refreshCounters();
    } catch (err) {
      toast((err as Error).message, true);
    }
  };

  return (
    <div className="grid gap-4 xl:grid-cols-[minmax(0,420px)_1fr]">
      <div className="grid content-start gap-4">
        <Card>
          <CardHeader icon={<Wrench />} title="Tools registradas" subtitle={caps ? `${caps.tools.length} herramientas · tools/list` : "…"} />
          <CardContent className="grid gap-1.5">
            {!caps ? (
              <Loading />
            ) : (
              caps.tools.map((t) => {
                const props = Object.entries(t.inputSchema?.properties ?? {});
                const open = openTool === t.name;
                return (
                  <div key={t.name} className="rounded-[10px] bg-black/20 ring-1 ring-border">
                    <button onClick={() => setOpenTool(open ? null : t.name)} className="w-full px-3 py-2 text-left">
                      <p className="font-mono text-[12.5px] text-violet-200">{t.name}</p>
                      <p className={cn("text-[11.5px] text-muted-foreground", !open && "line-clamp-1")}>{t.description}</p>
                    </button>
                    {open && props.length > 0 && (
                      <div className="grid gap-1 border-t border-border px-3 py-2">
                        {props.map(([k, v]) => (
                          <div key={k} className="text-[11.5px]">
                            <span className="font-mono text-foreground">{k}</span>
                            {t.inputSchema?.required?.includes(k) && <span className="text-red-300">*</span>}
                            <span className="ml-1.5 font-mono text-muted-foreground">{v.enum ? v.enum.join(" | ") : v.type}</span>
                            {v.description && <p className="text-muted-foreground">{v.description}</p>}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </CardContent>
        </Card>

        {caps && (
          <Card>
            <CardHeader icon={<Database />} title="Resources y Prompts" subtitle={`${caps.resources.length} resources · ${caps.resourceTemplates.length} plantillas · ${caps.prompts.length} prompts`} />
            <CardContent className="grid gap-3 text-[12px]">
              <div className="grid gap-1">
                {caps.resourceTemplates.map((r) => (
                  <p key={r.uriTemplate} className="truncate font-mono text-sky-200">
                    {r.uriTemplate}
                  </p>
                ))}
                {caps.resources.map((r) => (
                  <p key={r.uri} className="truncate font-mono text-muted-foreground">
                    {r.uri}
                  </p>
                ))}
              </div>
              {caps.prompts.length > 0 && (
                <div className="grid gap-1 border-t border-border pt-3">
                  {caps.prompts.map((p) => (
                    <p key={p.name} className="flex gap-1.5">
                      <BookMarked className="mt-0.5 size-3.5 shrink-0 text-emerald-300" />
                      <span>
                        <span className="font-mono text-emerald-200">{p.name}</span>
                        {p.description && <span className="text-muted-foreground"> — {p.description}</span>}
                      </span>
                    </p>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </div>

      <Card className="min-w-0">
        <CardHeader
          icon={<Activity />}
          title="Llamadas JSON-RPC"
          subtitle={traces ? `${traces.length} llamadas registradas (más recientes primero)` : "…"}
          actions={
            <>
              <Button variant="outline" size="sm" onClick={loadTraces}>
                <RefreshCw />
                Actualizar
              </Button>
              <Button variant="ghost" size="sm" onClick={clear}>
                <Eraser />
                Limpiar
              </Button>
            </>
          }
        />
        <CardContent>
          {!traces ? (
            <Loading />
          ) : traces.length === 0 ? (
            <EmptyState icon={<Activity />} text="Aún no hay llamadas. Usa cualquier módulo y vuelve aquí." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[12px]">
                <thead>
                  <tr className="border-b border-border text-left text-[11px] text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">Hora</th>
                    <th className="py-2 pr-3 font-medium">Origen</th>
                    <th className="py-2 pr-3 font-medium">Método</th>
                    <th className="py-2 pr-3 font-medium">Destino</th>
                    <th className="py-2 pr-3 text-right font-medium">ms</th>
                    <th className="py-2 font-medium">Estado</th>
                  </tr>
                </thead>
                <tbody>
                  {traces.map((t) => (
                    <React.Fragment key={t.id}>
                      <tr
                        onClick={() => setOpenTrace(openTrace === t.id ? null : t.id)}
                        className="cursor-pointer border-b border-border/50 transition hover:bg-white/[0.03]"
                      >
                        <td className="py-2 pr-3 font-mono text-muted-foreground">{t.timestamp.slice(11, 19)}</td>
                        <td className="py-2 pr-3">
                          <span className={cn("rounded px-1.5 py-0.5 text-[10.5px]", t.caller.includes("ai") || t.caller.includes("IA") ? "bg-violet-500/15 text-violet-200" : "bg-white/10")}>
                            {t.caller}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono text-sky-200">{t.operation}</td>
                        <td className="max-w-[260px] truncate py-2 pr-3 font-mono">{t.target}</td>
                        <td className="py-2 pr-3 text-right font-mono tabular-nums">{t.durationMs}</td>
                        <td className="py-2">
                          <span className={cn("font-mono text-[11px]", t.status === "ok" ? "text-emerald-300" : "text-red-300")}>{t.status}</span>
                        </td>
                      </tr>
                      {openTrace === t.id && (
                        <tr className="border-b border-border/50 bg-black/25">
                          <td colSpan={6} className="p-3">
                            <p className="mb-1 text-[11px] text-muted-foreground">Argumentos</p>
                            <pre className="overflow-x-auto font-mono text-[11px] text-zinc-300">{JSON.stringify(t.args, null, 2)}</pre>
                            <p className="mt-2 mb-1 text-[11px] text-muted-foreground">{t.error ? "Error" : "Respuesta (vista previa)"}</p>
                            <pre className="max-h-48 overflow-auto font-mono text-[11px] whitespace-pre-wrap text-zinc-400">{t.error ?? t.preview}</pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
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
