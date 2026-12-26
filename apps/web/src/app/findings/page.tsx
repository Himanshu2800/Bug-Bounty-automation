"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Search } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch } from "@/lib/api";
import type { FindingGroup } from "@/lib/types";

export default function FindingsPage() {
  const [findings, setFindings] = useState<FindingGroup[]>([]);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    const params = new URLSearchParams();
    if (severity) params.set("severity", severity);
    if (status) params.set("status", status);
    if (q.trim()) params.set("q", q.trim());
    try {
      const res = await apiFetch<{ findings: FindingGroup[] }>(`/api/v1/findings?${params.toString()}`);
      setFindings(res.findings);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    }
  }

  useEffect(() => {
    void load();
  }, [severity, status]);

  return (
    <AppShell title="Findings" subtitle="Grouped automated leads — always verify manually before submitting">
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="card mb-5 flex flex-wrap items-center gap-3 p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            className="input pl-9"
            placeholder="Filter title, category, or host…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void load()}
          />
        </div>
        <select className="input w-40" value={severity} onChange={(e) => setSeverity(e.target.value)}>
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High+</option>
          <option value="medium">Medium+</option>
          <option value="low">Low+</option>
          <option value="info">Info+</option>
        </select>
        <select className="input w-44" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          <option value="new">New</option>
          <option value="triaged">Triaged</option>
          <option value="submitted">Submitted</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False positive</option>
          <option value="duplicate">Duplicate</option>
          <option value="accepted_risk">Accepted risk</option>
        </select>
        <button onClick={() => void load()} className="btn">
          Apply
        </button>
      </div>

      <section className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-line bg-canvas/40">
              <tr>
                <th className="th">Severity</th>
                <th className="th">Score</th>
                <th className="th">Lead</th>
                <th className="th">Program</th>
                <th className="th">Status</th>
                <th className="th">Affected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {findings.length ? (
                findings.map((f) => (
                  <tr key={`${f.program}-${f.group_id}`} className="hover:bg-slate-800/30">
                    <td className="td">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="td font-mono text-xs text-slate-200">{Number(f.score).toFixed(1)}</td>
                    <td className="td">
                      <Link
                        href={`/findings/${f.group_id}?program=${encodeURIComponent(f.program)}`}
                        className="font-medium text-white hover:text-sky-300"
                      >
                        {f.title}
                      </Link>
                      <div className="font-mono text-xs text-slate-500">{f.category}</div>
                    </td>
                    <td className="td text-xs text-slate-300">{f.program}</td>
                    <td className="td text-xs capitalize text-slate-400">{f.status.replaceAll("_", " ")}</td>
                    <td className="td text-xs text-slate-400">{f.affected.length}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                    No findings match your filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </AppShell>
  );
}
