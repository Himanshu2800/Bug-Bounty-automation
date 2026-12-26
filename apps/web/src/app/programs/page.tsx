"use client";

import { useEffect, useState } from "react";
import { Plus, ShieldCheck, Trash2 } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";
import type { ProgramRecord, ScopeCheckResult } from "@/lib/types";

export default function ProgramsPage() {
  const [programs, setPrograms] = useState<ProgramRecord[]>([]);
  const [name, setName] = useState("");
  const [inScope, setInScope] = useState("example.com\n*.example.com");
  const [outOfScope, setOutOfScope] = useState("admin.example.com");
  const [rps, setRps] = useState("2");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [checkSlug, setCheckSlug] = useState("");
  const [checkTargets, setCheckTargets] = useState("https://example.com\nadmin.example.com");
  const [checkResults, setCheckResults] = useState<ScopeCheckResult[] | null>(null);

  async function load() {
    try {
      const res = await apiFetch<{ programs: ProgramRecord[] }>("/api/v1/programs");
      setPrograms(res.programs);
      if (!checkSlug && res.programs.length) setCheckSlug(res.programs[0].slug);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load programs");
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function createProgram(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const policy = {
        program: name.trim(),
        in_scope: inScope.split("\n").map((s) => s.trim()).filter(Boolean),
        out_of_scope: outOfScope.split("\n").map((s) => s.trim()).filter(Boolean),
        rate_limit: { requests_per_second: Number(rps) || 2, per_host_requests_per_second: 1, max_concurrency: 4 },
      };
      await apiFetch("/api/v1/programs", { method: "POST", body: JSON.stringify({ policy }) });
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create program");
    } finally {
      setBusy(false);
    }
  }

  async function removeProgram(slug: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/programs/${slug}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete program");
    }
  }

  async function runScopeCheck(e: React.FormEvent) {
    e.preventDefault();
    if (!checkSlug) return;
    setError(null);
    try {
      const targets = checkTargets.split("\n").map((s) => s.trim()).filter(Boolean);
      const res = await apiFetch<{ results: ScopeCheckResult[] }>(
        `/api/v1/programs/${checkSlug}/scope-check`,
        { method: "POST", body: JSON.stringify({ targets }) }
      );
      setCheckResults(res.results);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scope check failed");
    }
  }

  return (
    <AppShell title="Programs" subtitle="Authorized bug bounty programs and fail-closed scope policies">
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <form onSubmit={createProgram} className="card space-y-4 p-5">
          <h2 className="text-sm font-semibold text-white">Add program policy</h2>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Program name</label>
            <input className="input" placeholder="Example Corp" value={name} onChange={(e) => setName(e.target.value)} required />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">In-scope rules (one per line)</label>
              <textarea className="input h-28 font-mono text-xs" value={inScope} onChange={(e) => setInScope(e.target.value)} required />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Out-of-scope rules (one per line)</label>
              <textarea className="input h-28 font-mono text-xs" value={outOfScope} onChange={(e) => setOutOfScope(e.target.value)} />
            </div>
          </div>
          <div className="w-40">
            <label className="mb-1 block text-xs text-slate-400">Global rate limit (rps)</label>
            <input className="input" type="number" step="0.5" min="0.5" value={rps} onChange={(e) => setRps(e.target.value)} />
          </div>
          <button type="submit" disabled={busy} className="btn-primary">
            <Plus className="h-4 w-4" />
            Save program
          </button>
        </form>

        <form onSubmit={runScopeCheck} className="card space-y-4 p-5">
          <h2 className="text-sm font-semibold text-white">Scope gate tester</h2>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Program</label>
            <select className="input" value={checkSlug} onChange={(e) => setCheckSlug(e.target.value)}>
              {programs.map((p) => (
                <option key={p.slug} value={p.slug}>
                  {p.name} ({p.slug})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Targets (hosts, URLs, or IPs)</label>
            <textarea className="input h-28 font-mono text-xs" value={checkTargets} onChange={(e) => setCheckTargets(e.target.value)} />
          </div>
          <button type="submit" disabled={!checkSlug} className="btn">
            <ShieldCheck className="h-4 w-4 text-teal-400" />
            Evaluate scope
          </button>
          {checkResults && (
            <ul className="space-y-1.5 rounded-lg border border-line bg-canvas p-3 text-xs">
              {checkResults.map((r) => (
                <li key={r.target} className="flex items-start justify-between gap-3">
                  <span className="font-mono text-slate-200">{r.target}</span>
                  <span className={r.allowed ? "text-emerald-400" : "text-rose-400"}>
                    {r.allowed ? "ALLOW" : "DENY"} · {r.reason}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </form>
      </div>

      <section className="card overflow-hidden">
        <div className="border-b border-line px-5 py-4">
          <h2 className="text-sm font-semibold text-white">Configured programs ({programs.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-line bg-canvas/40">
              <tr>
                <th className="th">Program</th>
                <th className="th">In scope</th>
                <th className="th">Excluded</th>
                <th className="th">Digest</th>
                <th className="th text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {programs.length ? (
                programs.map((p) => (
                  <tr key={p.slug} className="hover:bg-slate-800/30">
                    <td className="td">
                      <div className="font-medium text-white">{p.name}</div>
                      <div className="font-mono text-xs text-slate-500">{p.slug}</div>
                    </td>
                    <td className="td font-mono text-xs text-slate-300">{p.in_scope.join(", ")}</td>
                    <td className="td font-mono text-xs text-slate-400">{p.out_of_scope.join(", ") || "—"}</td>
                    <td className="td font-mono text-xs text-slate-500">{p.policy_digest}</td>
                    <td className="td text-right">
                      <button onClick={() => void removeProgram(p.slug)} className="btn-danger" disabled={Boolean(p.active_scan_id)}>
                        <Trash2 className="h-3.5 w-3.5" />
                        Delete
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-sm text-slate-500">
                    No programs configured yet.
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
