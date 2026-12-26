const STATUS_STYLES: Record<string, string> = {
  queued: "border-slate-500/40 bg-slate-500/15 text-slate-300",
  running: "border-teal-500/50 bg-teal-500/15 text-teal-300",
  completed: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  failed: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  cancelled: "border-amber-500/50 bg-amber-500/15 text-amber-300",
};

export function StatusPill({ status }: { status: string }) {
  const cls = STATUS_STYLES[status] || "border-slate-600/50 bg-slate-700/30 text-slate-300";
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cls}`}>
      {status === "running" && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-teal-300" />}
      {status.replaceAll("_", " ")}
    </span>
  );
}
