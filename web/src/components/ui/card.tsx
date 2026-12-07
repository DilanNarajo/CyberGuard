import * as React from "react";
import { cn } from "@/lib/utils";

/** Tarjeta translúcida ("glass") que deja ver el fondo animado. */
export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn(
        "rounded-[18px] bg-card text-card-foreground ring-1 ring-border backdrop-blur-xl [corner-shape:squircle]",
        className
      )}
      {...props}
    />
  );
}

export function CardHeader({
  title,
  subtitle,
  icon,
  actions,
  className
}: {
  title: React.ReactNode;
  subtitle?: React.ReactNode;
  icon?: React.ReactNode;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 px-5 pt-5", className)}>
      <div className="flex items-start gap-3">
        {icon && (
          <span className="grid size-9 place-content-center rounded-[10px] bg-primary/15 text-violet-300 ring-1 ring-primary/30 [&_svg]:size-[18px]">
            {icon}
          </span>
        )}
        <div className="grid gap-0.5">
          <h2 className="text-[14.5px] font-semibold tracking-[-0.01em]">{title}</h2>
          {subtitle && <p className="text-[12px] text-muted-foreground">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-5", className)} {...props} />;
}
