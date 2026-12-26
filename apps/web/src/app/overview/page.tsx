"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { RefreshCw } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { StatusPill } from "@/components/StatusPill";
import { apiFetch, formatTime } from "@/lib/api";
import type { DashboardMetrics, Severity } from "@/lib/types";

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
const SEV_BAR: Record<Severity, string> = {
  critical: "bg-rose-500",
  high: "bg-orange-500",
  medium: "bg-amber-400",
  low: "bg-sky-400",
  info: "bg-slate-500",
};

export default function OverviewPage() {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    try {
      setMetrics(await apiFetch<DashboardMetrics>("/api/v1/dashboard"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load metrics");
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const totalSev = metrics
    ? Math.max(1, SEV_ORDER.reduce((sum, s) => sum + (metrics.by_severity[s] || 0), 0))
    : 1;

  return (
    <AppShell title="Overview" subtitle="Security activity, discovered surface, and active scans">
      <div className="mb-5 flex justify-end">
        <button onClick={() => void load()} className="btn text-xs">
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: "Programs", value: metrics?.program_count ?? 0, foot: "Configured scope policies" },
          { label: "Discovered hosts", value: metrics?.hosts ?? 0, foot: `${metrics?.live_services ?? 0} live services` },
          { label: "Finding groups", value: metrics?.finding_groups ?? 0, foot: `${metrics?.open_findings ?? 0} open leads` },
          { label: "Active scans", value: metrics?.active_scans ?? 0, foot: `${metrics?.requests_sent ?? 0} requests audited` },
        ].map((card) => (
          <div key={card.label} className="card p-5">
            <div className="text-xs font-medium text-slate-400">{card.label}</div>
            <div className="mt-2 text-3xl font-bold tracking-tight text-white">
              {card.value.toLocaleString()}
            </div>
            <div className="mt-1 text-xs text-slate-500">{card.foot}</div>
          </div>
        ))}
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        <section className="card p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-white">Open leads by severity</h2>
          <p className="mt-0.5 text-xs text-slate-400">Automated leads require manual verification.</p>
          <div className="mt-5 space-y-3">
            {SEV_ORDER.map((sev) => {
              const count = metrics?.by_severity[sev] ?? 0;
              const pct = Math.round((count / totalSev) * 100);
              return (
                <div key={sev}>
                  <div className="mb-1 flex justify-between text-xs">
                    <span className="capitalize text-slate-300">{sev}</span>
                    <span className="font-mono text-slate-400">{count}</span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                    <div className={`h-full rounded-full ${SEV_BAR[sev]}`} style={{ width: `${count ? Math.max(4, pct) : 0}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        <section className="card overflow-hidden lg:col-span-3">
          <div className="flex items-center justify-between border-b border-line px-5 py-4">
            <h2 className="text-sm font-semibold text-white">Recent scans</h2>
            <Link href="/scans" className="text-xs text-sky-400 hover:underline">
              Manage scans
            </Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="border-b border-line bg-canvas/40">
                <tr>
                  <th className="th">Program</th>
                  <th className="th">Status</th>
                  <th className="th">Stages</th>
                  <th className="th">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {metrics?.recent_scans.length ? (
                  metrics.recent_scans.map((scan) => (
                    <tr key={scan.scan_id} className="hover:bg-slate-800/30">
                      <td className="td font-medium text-white">{scan.program}</td>
                      <td className="td">
                        <StatusPill status={scan.status} />
                      </td>
                      <td className="td font-mono text-xs text-slate-400">{scan.stages.join(", ")}</td>
                      <td className="td text-xs text-slate-400">{formatTime(scan.created_at)}</td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-sm text-slate-500">
                      No scans run yet. Create a program and launch your first scan.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </AppShell>
  );
}
