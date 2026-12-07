import * as React from "react";
import { cn } from "@/lib/utils";

export type Severity = "CRITICA" | "ALTA" | "MEDIA" | "BAJA";

const sevStyles: Record<string, string> = {
  CRITICA: "bg-red-500/15 text-red-300 ring-red-500/40",
  CRITICO: "bg-red-500/15 text-red-300 ring-red-500/40",
  ALTA: "bg-amber-500/15 text-amber-200 ring-amber-500/40",
  ALTO: "bg-amber-500/15 text-amber-200 ring-amber-500/40",
  MEDIA: "bg-sky-500/15 text-sky-200 ring-sky-500/40",
  MEDIO: "bg-sky-500/15 text-sky-200 ring-sky-500/40",
  BAJA: "bg-emerald-500/15 text-emerald-200 ring-emerald-500/40",
  BAJO: "bg-emerald-500/15 text-emerald-200 ring-emerald-500/40"
};

const statusStyles: Record<string, string> = {
  ABIERTO: "bg-red-500/10 text-red-200 ring-red-500/30",
  ABIERTA: "bg-red-500/15 text-red-200 ring-red-500/40",
  EN_ANALISIS: "bg-amber-500/10 text-amber-200 ring-amber-500/30",
  EN_INVESTIGACION: "bg-amber-500/10 text-amber-200 ring-amber-500/30",
  AGRUPADA: "bg-violet-500/15 text-violet-200 ring-violet-500/35",
  CONTENIDO: "bg-violet-500/15 text-violet-200 ring-violet-500/35",
  ATENDIDA: "bg-emerald-500/10 text-emerald-200 ring-emerald-500/30",
  CERRADO: "bg-emerald-500/10 text-emerald-200 ring-emerald-500/30",
  RESUELTO: "bg-emerald-500/10 text-emerald-200 ring-emerald-500/30",
  FALSO_POSITIVO: "bg-zinc-500/15 text-zinc-300 ring-zinc-500/30",
  exitoso: "bg-emerald-500/10 text-emerald-200 ring-emerald-500/30",
  fallido: "bg-red-500/10 text-red-200 ring-red-500/30",
  OK: "bg-emerald-500/10 text-emerald-200 ring-emerald-500/30",
  ERROR: "bg-red-500/10 text-red-200 ring-red-500/30"
};

export function Badge({ className, ...props }: React.HTMLAttributes<HTMLSpanElement>) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-mono text-[10.5px] font-medium tracking-wide whitespace-nowrap ring-1 ring-border",
        className
      )}
      {...props}
    />
  );
}

export function SeverityBadge({ value, className }: { value: string; className?: string }) {
  return <Badge className={cn(sevStyles[value] ?? "bg-white/5 text-foreground", className)}>{value}</Badge>;
}

export function StatusBadge({ value, className }: { value: string; className?: string }) {
  return (
    <Badge className={cn(statusStyles[value] ?? "bg-white/5 text-foreground", className)}>{value.replace(/_/g, " ")}</Badge>
  );
}

export const SEVERITY_SLOT: Record<string, 1 | 2 | 3 | 4 | 5> = { CRITICA: 1, ALTA: 2, MEDIA: 3, BAJA: 4 };
export const SEVERITY_LABEL: Record<string, string> = { CRITICA: "Crítica", ALTA: "Alta", MEDIA: "Media", BAJA: "Baja" };
