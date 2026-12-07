import * as React from "react";
import { ClipboardList, Plus, Save, ShieldAlert } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input, Label, Select, Textarea } from "@/components/ui/input";
import { SeverityBadge, StatusBadge, SEVERITY_LABEL } from "@/components/ui/badge";
import { Dialog } from "@/components/ui/dialog";
import { EmptyState, Loading, McpSource } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type Incident } from "@/lib/api";

const STATES = ["ABIERTO", "EN_ANALISIS", "CERRADO", "EN_INVESTIGACION", "CONTENIDO", "RESUELTO", "FALSO_POSITIVO"];
const SEVERITIES = ["CRITICA", "ALTA", "MEDIA", "BAJA"];

const SEV_BORDER: Record<string, string> = {
  CRITICA: "before:bg-red-500",
  ALTA: "before:bg-amber-400",
  MEDIA: "before:bg-sky-400",
  BAJA: "before:bg-emerald-400"
};

export default function Incidents() {
  const { toast, investigateIp, refreshCounters } = useApp();
  const [items, setItems] = React.useState<Incident[] | null>(null);
  const [estado, setEstado] = React.useState("");
  const [severidad, setSeveridad] = React.useState("");
  const [creating, setCreating] = React.useState(false);

  const load = React.useCallback(async () => {
    const q = new URLSearchParams();
    if (estado) q.set("estado", estado);
    if (severidad) q.set("severidad", severidad);
    try {
      setItems((await api<{ incidents: Incident[] }>(`/api/incidents?${q}`)).incidents);
    } catch (err) {
      toast((err as Error).message, true);
    }
  }, [estado, severidad, toast]);

  React.useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="grid gap-4">
      <Card>
        <CardHeader
          icon={<ClipboardList />}
          title="Historial de incidentes"
          subtitle={items ? `${items.length} incidente(s) · actualizar = tool actualizar_incidente` : "Cargando…"}
          actions={
            <>
              <Select value={estado} onChange={(e) => setEstado(e.target.value)} className="w-auto">
                <option value="">Todos los estados</option>
                {STATES.map((s) => (
                  <option key={s} value={s}>
                    {s.replace(/_/g, " ")}
                  </option>
                ))}
              </Select>
              <Select value={severidad} onChange={(e) => setSeveridad(e.target.value)} className="w-auto">
                <option value="">Todas las severidades</option>
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {SEVERITY_LABEL[s]}
                  </option>
                ))}
              </Select>
              <Button size="sm" onClick={() => setCreating(true)}>
                <Plus />
                Nuevo incidente
              </Button>
            </>
          }
        />
        <CardContent className="pt-3">
          <McpSource label="tools/call listar_incidentes" />
        </CardContent>
      </Card>

      {!items ? (
        <Loading />
      ) : items.length === 0 ? (
        <Card>
          <EmptyState icon={<ShieldAlert />} text="No hay incidentes para los filtros aplicados." />
        </Card>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {items.map((i) => (
            <IncidentCard
              key={i.id}
              inc={i}
              onIp={investigateIp}
              onUpdated={() => {
                load();
                refreshCounters();
              }}
            />
          ))}
        </div>
      )}

      <NewIncidentDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={() => {
          setCreating(false);
          load();
          refreshCounters();
        }}
      />
    </div>
  );
}

function IncidentCard({ inc, onIp, onUpdated }: { inc: Incident; onIp: (ip: string) => void; onUpdated: () => void }) {
  const { toast } = useApp();
  const [status, setStatus] = React.useState(inc.status);
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const save = async () => {
    setSaving(true);
    try {
      const res = await api<{ message: string }>(`/api/incidents/${encodeURIComponent(inc.code)}`, {
        method: "PATCH",
        body: JSON.stringify({ estado: status, nota: note.trim() || undefined })
      });
      toast(res.message);
      setNote("");
      onUpdated();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card
      className={`relative overflow-hidden before:absolute before:inset-y-0 before:left-0 before:w-1 ${SEV_BORDER[inc.severity] ?? "before:bg-violet-400"}`}
    >
      <CardContent className="grid gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-md bg-white/5 px-2 py-0.5 font-mono text-[11px] ring-1 ring-border">{inc.code}</span>
          <SeverityBadge value={inc.severity} />
          <StatusBadge value={inc.status} />
          {inc.alert_ids && inc.alert_ids.length > 0 && (
            <span className="rounded-md bg-violet-500/15 px-2 py-0.5 font-mono text-[10.5px] text-violet-200 ring-1 ring-violet-400/30">
              {inc.alert_ids.join(", ")}
            </span>
          )}
          <span className="ml-auto font-mono text-[10.5px] text-muted-foreground">{inc.created_at.slice(0, 16).replace("T", " ")}</span>
        </div>
        <h3 className="text-[14.5px] font-semibold leading-snug">{inc.title}</h3>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-muted-foreground">
          <span>
            Categoría: <span className="text-foreground">{inc.category}</span>
          </span>
          {inc.source_ip && (
            <span>
              IP:{" "}
              <button onClick={() => onIp(inc.source_ip!)} className="font-mono text-violet-300 hover:underline">
                {inc.source_ip}
              </button>
            </span>
          )}
          <span className="font-mono text-violet-200/80">{inc.mitre_tactic || "Sin clasificar"}</span>
        </div>
        <p className="text-[12.5px] text-zinc-300">{inc.description}</p>
        <p className="rounded-[10px] bg-emerald-500/[0.07] px-3 py-2 text-[12.5px] text-emerald-100/90 ring-1 ring-emerald-500/20">
          <span className="font-semibold">Recomendación: </span>
          {inc.recommendation}
        </p>
        {inc.analyst_notes && (
          <pre className="max-h-24 overflow-auto rounded-[10px] bg-black/30 px-3 py-2 font-sans text-[11.5px] whitespace-pre-wrap text-muted-foreground ring-1 ring-border">
            {inc.analyst_notes}
          </pre>
        )}
        <div className="flex flex-wrap gap-2 border-t border-border pt-3">
          <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-auto">
            {STATES.map((s) => (
              <option key={s} value={s}>
                {s.replace(/_/g, " ")}
              </option>
            ))}
          </Select>
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Nota del analista (opcional)" className="min-w-[160px] flex-1" maxLength={800} />
          <Button size="sm" variant="secondary" onClick={save} disabled={saving} className="h-9">
            <Save />
            {saving ? "Guardando…" : "Actualizar"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function NewIncidentDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const { toast } = useApp();
  const [form, setForm] = React.useState({
    titulo: "",
    categoria: "",
    severidad: "ALTA",
    ip_origen: "",
    tactica_mitre: "",
    descripcion: "",
    recomendacion: ""
  });
  const [saving, setSaving] = React.useState(false);
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const body: Record<string, string> = { ...form };
      if (!body.ip_origen) delete body.ip_origen;
      if (!body.tactica_mitre) delete body.tactica_mitre;
      const res = await api<{ message: string }>("/api/incidents", { method: "POST", body: JSON.stringify(body) });
      toast(res.message);
      setForm({ titulo: "", categoria: "", severidad: "ALTA", ip_origen: "", tactica_mitre: "", descripcion: "", recomendacion: "" });
      onCreated();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} title="Registrar incidente" description="Se guarda en SQLite mediante la tool MCP crear_incidente y queda en auditoría.">
      <form onSubmit={submit} className="grid gap-3">
        <div>
          <Label>Título</Label>
          <Input required minLength={5} maxLength={160} value={form.titulo} onChange={set("titulo")} placeholder="Ej. Intentos fallidos repetidos en login API" />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <Label>Categoría</Label>
            <Input required minLength={3} maxLength={80} value={form.categoria} onChange={set("categoria")} placeholder="Ej. Fuerza bruta" />
          </div>
          <div>
            <Label>Severidad</Label>
            <Select value={form.severidad} onChange={set("severidad")}>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>
                  {SEVERITY_LABEL[s]}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <Label>IP origen (opcional)</Label>
            <Input value={form.ip_origen} onChange={set("ip_origen")} placeholder="Ej. 203.0.113.99" />
          </div>
          <div>
            <Label>Técnica MITRE (opcional)</Label>
            <Input maxLength={80} value={form.tactica_mitre} onChange={set("tactica_mitre")} placeholder="Ej. T1110 - Brute Force" />
          </div>
        </div>
        <div>
          <Label>Descripción</Label>
          <Textarea required minLength={10} maxLength={1500} rows={3} value={form.descripcion} onChange={set("descripcion")} placeholder="Detalle del evento observado…" />
        </div>
        <div>
          <Label>Recomendación</Label>
          <Textarea required minLength={10} maxLength={1500} rows={2} value={form.recomendacion} onChange={set("recomendacion")} placeholder="Medidas de contención o prevención…" />
        </div>
        <div className="mt-1 flex justify-end gap-2">
          <Button variant="outline" onClick={onClose}>
            Cancelar
          </Button>
          <Button type="submit" disabled={saving}>
            <Save />
            {saving ? "Guardando…" : "Guardar incidente"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
