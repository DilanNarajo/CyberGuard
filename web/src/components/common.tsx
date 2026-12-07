import * as React from "react";
import { Loader2, Plug } from "lucide-react";
import { SeverityBadge } from "@/components/ui/badge";
import { renderMarkdown } from "@/lib/markdown";
import type { Finding } from "@/lib/api";
import { cn } from "@/lib/utils";

/** Etiqueta que indica de qué tool o resource MCP vienen los datos de un panel. */
export function McpSource({ label }: { label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md bg-black/30 px-2 py-1 font-mono text-[10.5px] text-violet-200/90 ring-1 ring-violet-400/25">
      <Plug className="size-3" />
      {label}
    </span>
  );
}

export function Loading({ label = "Cargando…", className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center justify-center gap-2.5 py-16 text-[13px] text-muted-foreground", className)}>
      <Loader2 className="size-4 animate-spin text-violet-300" />
      {label}
    </div>
  );
}

export function EmptyState({ text, icon }: { text: string; icon?: React.ReactNode }) {
  return (
    <div className="grid place-items-center gap-2 py-10 text-center text-[13px] text-muted-foreground">
      {icon && <span className="text-violet-300/70 [&_svg]:size-8">{icon}</span>}
      {text}
    </div>
  );
}

export function Markdown({ text, className }: { text: string; className?: string }) {
  return <div className={cn("md", className)} dangerouslySetInnerHTML={{ __html: renderMarkdown(text) }} />;
}

/** Tarjeta de un hallazgo del analizador de logs. */
export function FindingCard({ f, onIp }: { f: Finding; onIp?: (ip: string) => void }) {
  const ip = f.sourceIp?.match(/^\d{1,3}(\.\d{1,3}){3}/)?.[0];
  return (
    <div className="rounded-[14px] bg-black/20 p-4 ring-1 ring-border">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge value={f.severity} />
        <span className="font-mono text-[12.5px] font-semibold">{f.type}</span>
        <span className="text-muted-foreground">·</span>
        {ip && onIp ? (
          <button onClick={() => onIp(ip)} className="font-mono text-[12px] text-violet-300 hover:underline">
            {f.sourceIp}
          </button>
        ) : (
          <span className="font-mono text-[12px] text-violet-300">{f.sourceIp}</span>
        )}
        <span className="ml-auto rounded-md bg-violet-500/10 px-2 py-0.5 font-mono text-[10.5px] text-violet-200 ring-1 ring-violet-400/25">
          {f.mitre}
        </span>
      </div>
      <p className="mt-2.5 text-[13px]">{f.summary}</p>
      <p className="mt-1.5 text-[12.5px] text-emerald-200/90">
        <span className="font-semibold">Mitigación: </span>
        {f.recommendation}
      </p>
      {f.sampleLines?.length > 0 && (
        <pre className="mt-3 overflow-x-auto rounded-[10px] bg-black/40 p-3 font-mono text-[11px] leading-relaxed text-zinc-300 ring-1 ring-border">
          {f.sampleLines.join("\n")}
        </pre>
      )}
    </div>
  );
}
