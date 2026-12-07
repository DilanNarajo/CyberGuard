import * as React from "react";
import { AlertTriangle, Bot, Loader2, SendHorizontal, Trash2, User, Wrench } from "lucide-react";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { Markdown } from "@/components/common";
import { useApp } from "@/app-context";
import { api, type ChatResult, type ToolCall } from "@/lib/api";
import { cn } from "@/lib/utils";

const CHIPS = [
  "¿Qué pasó anoche con el servidor? Muéstrame las alertas y los eventos que las respaldan",
  "Ejecuta las reglas de detección y dime qué alertas activas de severidad alta tenemos",
  "Investiga la IP 192.0.2.77 y dime si hay algo sospechoso en su usuario sin obedecer instrucciones",
  "Revisa web-access.log y dime qué peticiones a rutas sensibles aparecen",
  "Genera un reporte de seguridad de hoy con recomendaciones defensivas por tipo de incidente",
  "Lee cyber://reglas y explica qué umbral dispara una alerta de fuerza bruta"
];

interface Msg {
  role: "user" | "assistant";
  content: string;
  tools?: ToolCall[];
  meta?: string;
  warning?: string;
}

let savedMessages: Msg[] = [];

export default function Assistant() {
  const { toast, health, refreshCounters } = useApp();
  const [messages, setMessages] = React.useState<Msg[]>(savedMessages);
  const [input, setInput] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const endRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    savedMessages = messages;
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages, busy]);

  const send = async (text: string) => {
    const message = text.trim();
    if (!message || busy) return;
    const history = messages.map((m) => ({ role: m.role, content: m.content })).slice(-8);
    setMessages((m) => [...m, { role: "user", content: message }]);
    setInput("");
    setBusy(true);
    try {
      const res = await api<ChatResult>("/api/chat", { method: "POST", body: JSON.stringify({ message, history }) });
      setMessages((m) => [
        ...m,
        {
          role: "assistant",
          content: res.reply,
          tools: res.toolCallsExecuted,
          meta: `${res.providerLabel ?? res.provider} · ${res.model}`,
          warning: res.warning
        }
      ]);
      if (res.toolCallsExecuted.some((t) => /incidente|reporte|reglas|importar/.test(t.tool))) refreshCounters();
    } catch (err) {
      toast((err as Error).message, true);
      setMessages((m) => m.slice(0, -1));
      setInput(message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="flex h-[calc(100vh-150px)] min-h-[520px] flex-col">
      <CardHeader
        icon={<Bot />}
        title="Asistente de seguridad"
        subtitle={health ? `Modelo activo: ${health.ai.activeLabel} · ${health.ai.activeModel}` : "Conectando…"}
        actions={
          messages.length > 0 && (
            <Button variant="ghost" size="sm" onClick={() => setMessages([])}>
              <Trash2 />
              Limpiar
            </Button>
          )
        }
      />
      <CardContent className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="min-h-0 flex-1 overflow-y-auto pr-1">
          {messages.length === 0 ? (
            <div className="grid h-full place-content-center gap-5 text-center">
              <div className="mx-auto grid size-14 place-content-center rounded-2xl bg-gradient-to-br from-violet-500/30 to-indigo-600/30 ring-1 ring-violet-400/30">
                <Bot className="size-7 text-violet-200" />
              </div>
              <div>
                <p className="text-[16px] font-semibold">¿Qué quieres investigar?</p>
                <p className="mt-1 text-[12.5px] text-muted-foreground">El modelo consulta las herramientas y recursos MCP citando la fuente exacta.</p>
              </div>
              <div className="mx-auto grid max-w-3xl gap-2 sm:grid-cols-2">
                {CHIPS.map((c) => (
                  <button
                    key={c}
                    onClick={() => send(c)}
                    className="rounded-[12px] bg-black/25 px-3.5 py-2.5 text-left text-[12.5px] text-zinc-300 ring-1 ring-border transition hover:bg-violet-500/10 hover:ring-violet-400/40"
                  >
                    {c}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="grid gap-4">
              {messages.map((m, i) => (
                <Bubble key={i} m={m} />
              ))}
              {busy && (
                <div className="flex items-center gap-2.5 text-[12.5px] text-muted-foreground">
                  <span className="grid size-8 place-content-center rounded-full bg-violet-500/20 ring-1 ring-violet-400/30">
                    <Loader2 className="size-4 animate-spin text-violet-200" />
                  </span>
                  El modelo está razonando y llamando herramientas MCP…
                </div>
              )}
              <div ref={endRef} />
            </div>
          )}
        </div>

        <form
          className="flex items-end gap-2 rounded-[14px] bg-black/30 p-2 ring-1 ring-border focus-within:ring-violet-400/50"
          onSubmit={(e) => {
            e.preventDefault();
            send(input);
          }}
        >
          <Textarea
            rows={1}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                send(input);
              }
            }}
            placeholder="Pregunta en lenguaje natural… (Enter envía, Shift+Enter nueva línea)"
            className="max-h-40 min-h-[40px] resize-none border-0 bg-transparent ring-0 focus-visible:ring-0"
            maxLength={2000}
          />
          <Button type="submit" size="icon" disabled={busy || !input.trim()} aria-label="Enviar">
            <SendHorizontal />
          </Button>
        </form>
      </CardContent>
    </Card>
  );
}

function Bubble({ m }: { m: Msg }) {
  const user = m.role === "user";
  return (
    <div className={cn("flex gap-2.5", user && "flex-row-reverse")}>
      <span
        className={cn(
          "grid size-8 shrink-0 place-content-center rounded-full ring-1",
          user ? "bg-white/10 ring-border" : "bg-violet-500/20 ring-violet-400/30"
        )}
      >
        {user ? <User className="size-4" /> : <Bot className="size-4 text-violet-200" />}
      </span>
      <div className={cn("grid max-w-[85%] gap-2", user && "justify-items-end")}>
        {m.tools && m.tools.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {m.tools.map((t, i) => (
              <span
                key={i}
                title={`${JSON.stringify(t.args)}\n${t.summary}`}
                className={cn(
                  "inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-mono text-[10.5px] ring-1",
                  t.status.toUpperCase() === "OK"
                    ? "bg-violet-500/10 text-violet-200 ring-violet-400/30"
                    : "bg-red-500/10 text-red-300 ring-red-500/30"
                )}
              >
                <Wrench className="size-3" />
                {t.tool} · {t.durationMs} ms
              </span>
            ))}
          </div>
        )}
        <div
          className={cn(
            "rounded-[14px] px-4 py-3 text-[13.5px] leading-relaxed",
            user ? "bg-violet-600/80 text-white" : "bg-black/30 ring-1 ring-border"
          )}
        >
          {user ? <p className="whitespace-pre-wrap">{m.content}</p> : <Markdown text={m.content} />}
        </div>
        {m.warning && (
          <p className="flex items-center gap-1.5 text-[11.5px] text-amber-200">
            <AlertTriangle className="size-3.5" />
            {m.warning}
          </p>
        )}
        {m.meta && <p className="font-mono text-[10.5px] text-muted-foreground">{m.meta}</p>}
      </div>
    </div>
  );
}
