import * as React from "react";
import { Save } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input, Label, Select } from "@/components/ui/input";
import { useApp } from "@/app-context";
import { api } from "@/lib/api";

export function AiConfigDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { health, refreshHealth, toast } = useApp();
  const providers = health?.ai.providers ?? [];
  const [provider, setProvider] = React.useState("");
  const [model, setModel] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    if (open && health) {
      setProvider(health.ai.activeProvider);
      setModel(health.ai.activeModel);
    }
  }, [open, health]);

  const current = providers.find((p) => p.id === provider);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await api("/api/ai/config", { method: "POST", body: JSON.stringify({ provider, model: model.trim() || undefined }) });
      await refreshHealth();
      toast(`Modelo cambiado a ${current?.label ?? provider}.`);
      onClose();
    } catch (err) {
      toast((err as Error).message, true);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      title="Modelo de IA"
      description="Las llaves se configuran solo en el archivo .env del servidor; aquí únicamente se elige proveedor y modelo."
    >
      <form onSubmit={submit} className="grid gap-3">
        <div>
          <Label>Proveedor</Label>
          <Select
            value={provider}
            onChange={(e) => {
              setProvider(e.target.value);
              setModel(providers.find((p) => p.id === e.target.value)?.model ?? "");
            }}
          >
            {providers.map((p) => (
              <option key={p.id} value={p.id} disabled={!p.configured}>
                {p.label}
                {p.configured ? "" : ` (falta ${p.keyEnv ?? "configuración"})`}
              </option>
            ))}
          </Select>
        </div>
        <div>
          <Label>Modelo</Label>
          <Input value={model} onChange={(e) => setModel(e.target.value)} placeholder={current?.model} className="font-mono" disabled={provider === "local"} />
          <p className="mt-1 text-[11.5px] text-muted-foreground">
            {provider === "local" ? "Modo local: orquestador por reglas, sin modelo de lenguaje." : "Debe soportar llamadas a herramientas (tool calling)."}
          </p>
        </div>
        <div className="mt-1 flex justify-end gap-2">
          <Button variant="outline" onClick={onClose}>
            Cancelar
          </Button>
          <Button type="submit" disabled={saving || !provider}>
            <Save />
            {saving ? "Guardando…" : "Aplicar"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
