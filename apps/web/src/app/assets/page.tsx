"use client";

import { useEffect, useState } from "react";
import { Search } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { apiFetch, formatTime } from "@/lib/api";
import type { AssetRecord } from "@/lib/types";

export default function AssetsPage() {
  const [items, setItems] = useState<AssetRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [q, setQ] = useState("");
  const [kind, setKind] = useState("");
  const [liveOnly, setLiveOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    const params = new URLSearchParams();
    if (q.trim()) params.set("q", q.trim());
    if (kind) params.set("kind", kind);
    if (liveOnly) params.set("live", "true");
    try {
      const res = await apiFetch<{ total: number; items: AssetRecord[] }>(`/api/v1/assets?${params.toString()}`);
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    }
  }

  useEffect(() => {
    void load();
  }, [kind, liveOnly]);

  return (
    <AppShell title="Assets" subtitle="Discovered hosts, live services, endpoints, and historical URLs">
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
            placeholder="Search host, URL, or tag…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && void load()}
          />
        </div>
        <select className="input w-40" value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="">All types</option>
          <option value="host">Hosts</option>
          <option value="service">Services</option>
          <option value="endpoint">Endpoints</option>
          <option value="url">URLs</option>
        </select>
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={liveOnly} onChange={(e) => setLiveOnly(e.target.checked)} className="accent-sky-500" />
          Live only
        </label>
        <button onClick={() => void load()} className="btn">
          Apply
        </button>
        <span className="ml-auto text-xs text-slate-400">{total.toLocaleString()} total</span>
      </div>

      <section className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-line bg-canvas/40">
              <tr>
                <th className="th">Asset</th>
                <th className="th">Type</th>
                <th className="th">Program</th>
                <th className="th">State</th>
                <th className="th">Risk</th>
                <th className="th">Tags</th>
                <th className="th">Last seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {items.length ? (
                items.map((a) => (
                  <tr key={`${a.program}-${a.id}`} className="hover:bg-slate-800/30">
                    <td className="td font-mono text-xs text-white">{a.value}</td>
                    <td className="td text-xs text-slate-400">{a.kind}</td>
                    <td className="td text-xs text-slate-300">{a.program}</td>
                    <td className="td text-xs">
                      {a.live ? <span className="text-emerald-400">live</span> : <span className="text-slate-500">—</span>}
                    </td>
                    <td className="td font-mono text-xs text-slate-300">{Number(a.risk_score || 0).toFixed(1)}</td>
                    <td className="td text-xs text-slate-400">{a.tags.join(", ") || "—"}</td>
                    <td className="td text-xs text-slate-500">{formatTime(a.last_seen)}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-sm text-slate-500">
                    No matching assets.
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
