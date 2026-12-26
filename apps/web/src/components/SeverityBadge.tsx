import type { Severity } from "@/lib/types";

const STYLES: Record<Severity, string> = {
  critical: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  high: "border-orange-500/50 bg-orange-500/15 text-orange-300",
  medium: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  low: "border-sky-500/50 bg-sky-500/15 text-sky-300",
  info: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${
        STYLES[severity] || STYLES.info
      }`}
    >
      {severity}
    </span>
  );
}
