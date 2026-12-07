import * as React from "react";
import { BookOpen, Download, FilePlus2, FileText, FolderOpen, ShieldCheck } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Dialog } from "@/components/ui/dialog";
import { EmptyState, Loading, Markdown, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Capabilities, type ResourceContent } from "@/lib/api";
import { cn } from "@/lib/utils";

type Res = Capabilities["resources"][number];

export default function Resources() {
  const { toast } = useApp();
  const [resources, setResources] = React.useState<Res[] | null>(null);
  const [selected, setSelected] = React.useState<string | null>(null);
  const [doc, setDoc] = React.useState<ResourceContent | null>(null);
  const [loadingDoc, setLoadingDoc] = React.useState(false);
  const [genOpen, setGenOpen] = React.useState(false);

  const loadList = React.useCallback(async () => {
    try {
      const c = await api<Capabilities>("/api/mcp/capabilities");
      setResources(c.resources.filter((r) => !r.uri.startsWith("cyberguard://logs/")));
    } catch (err) {
      toast((err as Error).message, true);
    }
  }, [toast]);

  React.useEffect(() => {
    loadList();
  }, [loadList]);

  const open = async (uri: string) => {
    setSelected(uri);
    setLoadingDoc(true);
    try {
      setDoc(await api<ResourceContent>(`/api/resources/read?uri=${encodeURIComponent(uri)}`));
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setLoadingDoc(false);
    }
  };

  const download = () => {
    if (!doc) return;
    const blob = new Blob([doc.text], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = doc.uri.split("/").pop() || "documento.md";
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const groups = React.useMemo(() => {
    const list = resources ?? [];
    return [
      { title: "Reglas de detección", icon: <ShieldCheck />, items: list.filter((r) => r.uri === "cyber://reglas") },
      { title: "Playbooks defensivos", icon: <BookOpen />, items: list.filter((r) => r.uri.includes("/playbooks/")) },
      { title: "Reportes generados", icon: <FileText />, items: list.filter((r) => r.uri.includes("/reportes/")) },
      {
        title: "Otros recursos",
        icon: <FolderOpen />,
        items: list.filter((r) => r.uri !== "cyber://reglas" && !r.uri.includes("/playbooks/") && !r.uri.includes("/reportes/"))
      }
    ].filter((g) => g.items.length > 0);
  }, [resources]);

  return (
    <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
      <Card className="content-start">
        <CardHeader
          icon={<FolderOpen />}
          title="Biblioteca (solo lectura)"
          subtitle="resources/list"
          actions={
            <Button size="sm" onClick={() => setGenOpen(true)}>
              <FilePlus2 />
              Reporte
            </Button>
          }
        />
        <CardContent className="grid gap-4">
          {!resources ? (
            <Loading />
          ) : groups.length === 0 ? (
            <EmptyState text="No hay documentos publicados." />
          ) : (
            groups.map((g) => (
              <div key={g.title}>
                <p className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold tracking-[0.1em] text-muted-foreground uppercase [&_svg]:size-3.5">
                  {g.icon}
                  {g.title}
                </p>
                <div className="grid gap-1">
                  {g.items.map((r) => (
                    <button
                      key={r.uri}
                      onClick={() => open(r.uri)}
                      className={cn(
                        "rounded-[10px] px-3 py-2 text-left transition",
                        selected === r.uri ? "bg-violet-500/20 ring-1 ring-violet-400/40" : "hover:bg-white/[0.05]"
                      )}
                    >
                      <p className="truncate text-[13px] font-medium">{r.name}</p>
                      <p className="truncate font-mono text-[10.5px] text-muted-foreground">{r.uri}</p>
                    </button>
                  ))}
                </div>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader
          icon={<FileText />}
          title={doc ? doc.uri.split("/").pop() || doc.uri : "Visor de documentos"}
          subtitle={doc ? doc.uri : "Selecciona cyber://reglas, un playbook o un reporte"}
          actions={
            doc && (
              <Button variant="outline" size="sm" onClick={download}>
                <Download />
                Descargar .md
              </Button>
            )
          }
        />
        <CardContent>
          {loadingDoc ? (
            <Loading />
          ) : doc ? (
            <div className="grid gap-3">
              <McpSource label={`resources/read ${doc.uri}`} />
              <Markdown text={doc.text} className="max-h-[70vh] overflow-auto pr-2" />
            </div>
          ) : (
            <EmptyState icon={<BookOpen />} text="Las reglas, playbooks y reportes son Resources MCP de solo lectura." />
          )}
        </CardContent>
      </Card>

      <GenerateDialog
        open={genOpen}
        onClose={() => setGenOpen(false)}
        onDone={(uri) => {
          setGenOpen(false);
          loadList().then(() => open(uri));
        }}
      />
    </div>
  );
}

function GenerateDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (uri: string) => void }) {
  const { toast } = useApp();
  const [title, setTitle] = React.useState("Reporte ejecutivo de seguridad");
  const [desde, setDesde] = React.useState("");
  const [hasta, setHasta] = React.useState("");
  const [logs, setLogs] = React.useState(true);
  const [busy, setBusy] = React.useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const payload: Record<string, unknown> = { titulo: title, incluir_logs: logs };
      if (desde) payload.desde = desde;
      if (hasta) payload.hasta = hasta;
      const res = await api<{ message: string; resourceUri: string }>("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      toast(res.message);
      onDone(res.resourceUri);
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} title="Generar reporte" description="La tool reporte_seguridad crea un Markdown con recomendaciones por tipo de incidente.">
      <form onSubmit={submit} className="grid gap-3">
        <div>
          <Label>Título</Label>
          <Input required minLength={5} maxLength={120} value={title} onChange={(e) => setTitle(e.target.value)} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <Label>Desde (opcional)</Label>
            <Input type="date" value={desde} onChange={(e) => setDesde(e.target.value)} />
          </div>
          <div>
            <Label>Hasta (opcional)</Label>
            <Input type="date" value={hasta} onChange={(e) => setHasta(e.target.value)} />
          </div>
        </div>
        <label className="flex items-center gap-2 text-[13px]">
          <input type="checkbox" checked={logs} onChange={(e) => setLogs(e.target.checked)} className="size-4 accent-violet-500" />
          Incluir análisis de logs
        </label>
        <div className="mt-1 flex justify-end gap-2">
          <Button variant="outline" onClick={onClose}>
            Cancelar
          </Button>
          <Button type="submit" disabled={busy}>
            <FilePlus2 />
            {busy ? "Generando…" : "Generar"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
