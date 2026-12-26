"use client";

import { useEffect, useRef, useState } from "react";
import { Play, Square } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { StatusPill } from "@/components/StatusPill";
import { apiFetch, apiUrl, formatTime } from "@/lib/api";
import type { ApiMeta, ProgramRecord, ScanEvent, ScanRecord } from "@/lib/types";

export default function ScansPage() {
  const [programs, setPrograms] = useState<ProgramRecord[]>([]);
  const [meta, setMeta] = useState<ApiMeta | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedProgram, setSelectedProgram] = useState("");
  const [stages, setStages] = useState<string[]>(["discover", "takeover", "fingerprint", "checks", "report"]);
  const [passive, setPassive] = useState<string[]>(["crtsh", "wayback"]);
  const [force, setForce] = useState(false);
  const [format, setFormat] = useState<"md" | "json" | "pdf">("md");
  const [activeLogScan, setActiveLogScan] = useState<string | null>(null);
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const sourceRef = useRef<EventSource | null>(null);

  async function load() {
    try {
      const [p, m, s] = await Promise.all([
        apiFetch<{ programs: ProgramRecord[] }>("/api/v1/programs"),
        apiFetch<ApiMeta>("/api/v1/meta"),
        apiFetch<{ scans: ScanRecord[] }>("/api/v1/scans"),
      ]);
      setPrograms(p.programs);
      setMeta(m);
      setScans(s.scans);
      if (!selectedProgram && p.programs.length) setSelectedProgram(p.programs[0].slug);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans");
    }
  }

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 5000);
    return () => {
      clearInterval(timer);
      sourceRef.current?.close();
    };
  }, []);

  function openLogStream(scanId: string) {
    sourceRef.current?.close();
    setActiveLogScan(scanId);
    setEvents([]);
    const es = new EventSource(apiUrl(`/api/v1/events?scan_id=${encodeURIComponent(scanId)}&follow=true`), {
      withCredentials: true,
    });
    const push = (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(ev.data) as ScanEvent;
        setEvents((prev) => (prev.some((p) => p.id === parsed.id) ? prev : [...prev, parsed]));
      } catch {
        // ignore malformed frames
      }
    };
    ["queued", "started", "stage_started", "stage_finished", "log", "cancel_requested", "cancelled", "failed", "finished"].forEach(
      (evt) => es.addEventListener(evt, push)
    );
    es.onerror = () => es.close();
    sourceRef.current = es;
  }

  function toggleItem(list: string[], setList: (v: string[]) => void, value: string) {
    setList(list.includes(value) ? list.filter((i) => i !== value) : [...list, value]);
  }

  async function launchScan(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProgram || !stages.length) return;
    setError(null);
    try {
      const created = await apiFetch<ScanRecord>("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({
          program: selectedProgram,
          stages,
          passive: passive.length ? passive : ["none"],
          force,
          format,
        }),
      });
      await load();
      openLogStream(created.scan_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to launch scan");
    }
  }

  async function cancelScan(scanId: string) {
    setError(null);
    try {
      await apiFetch(`/api/v1/scans/${scanId}/cancel`, { method: "POST" });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to cancel scan");
    }
  }

  return (
    <AppShell title="Scans" subtitle="Scope-enforced pipeline runs with live SSE progress streaming">
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="mb-6 grid gap-6 lg:grid-cols-2">
        <form onSubmit={launchScan} className="card space-y-4 p-5">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Launch scan</h2>
            {meta && <span className="text-[11px] text-slate-500">Queue: {meta.queue_backend}</span>}
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Program</label>
              <select className="input" value={selectedProgram} onChange={(e) => setSelectedProgram(e.target.value)}>
                {programs.map((p) => (
                  <option key={p.slug} value={p.slug}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Report format</label>
              <select className="input" value={format} onChange={(e) => setFormat(e.target.value as "md" | "json" | "pdf")}>
                <option value="md">Markdown</option>
                <option value="json">JSON</option>
                <option value="pdf" disabled={!meta?.pdf_available}>
                  PDF {meta?.pdf_available ? "" : "(unavailable)"}
                </option>
              </select>
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-xs text-slate-400">Stages</div>
            <div className="flex flex-wrap gap-2">
              {(meta?.stages || ["discover", "takeover", "fingerprint", "checks", "crawl", "report"]).map((s) => (
                <label key={s} className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs">
                  <input
                    type="checkbox"
                    checked={stages.includes(s)}
                    onChange={() => toggleItem(stages, setStages, s)}
                    className="accent-sky-500"
                  />
                  {s}
                </label>
              ))}
            </div>
          </div>

          <div>
            <div className="mb-1.5 text-xs text-slate-400">Passive sources</div>
            <div className="flex flex-wrap gap-2">
              {(meta?.passive_sources || ["crtsh", "wayback"]).map((src) => (
                <label key={src} className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-line bg-canvas px-2.5 py-1.5 text-xs">
                  <input
                    type="checkbox"
                    checked={passive.includes(src)}
                    onChange={() => toggleItem(passive, setPassive, src)}
                    className="accent-teal-400"
                  />
                  {src}
                </label>
              ))}
            </div>
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} className="accent-sky-500" />
            Force re-inspection of unchanged services
          </label>

          <button type="submit" disabled={!selectedProgram || !stages.length} className="btn-primary">
            <Play className="h-4 w-4" />
            Start scan
          </button>
        </form>

        <section className="card flex flex-col p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Live event stream</h2>
            <span className="font-mono text-xs text-slate-500">{activeLogScan ? activeLogScan : "Select a scan"}</span>
          </div>
          <div className="h-64 flex-1 overflow-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs text-slate-300">
            {events.length ? (
              events.map((ev) => (
                <div key={ev.id} className="mb-1 leading-relaxed">
                  <span className="text-slate-500">[{ev.event}]</span> {ev.message}
                </div>
              ))
            ) : (
              <div className="text-slate-500">Click &ldquo;Logs&rdquo; on any scan to attach to its event stream.</div>
            )}
          </div>
        </section>
      </div>

      <section className="card overflow-hidden">
        <div className="border-b border-line px-5 py-4">
          <h2 className="text-sm font-semibold text-white">Scan history</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-line bg-canvas/40">
              <tr>
                <th className="th">Scan ID</th>
                <th className="th">Program</th>
                <th className="th">Status</th>
                <th className="th">Stage</th>
                <th className="th">Created</th>
                <th className="th text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {scans.length ? (
                scans.map((scan) => (
                  <tr key={scan.scan_id} className="hover:bg-slate-800/30">
                    <td className="td font-mono text-xs text-slate-300">{scan.scan_id}</td>
                    <td className="td font-medium text-white">{scan.program}</td>
                    <td className="td">
                      <StatusPill status={scan.status} />
                    </td>
                    <td className="td font-mono text-xs text-slate-400">{scan.current_stage || "—"}</td>
                    <td className="td text-xs text-slate-400">{formatTime(scan.created_at)}</td>
                    <td className="td space-x-2 text-right">
                      <button onClick={() => openLogStream(scan.scan_id)} className="btn px-2.5 py-1.5 text-xs">
                        Logs
                      </button>
                      {(scan.status === "queued" || scan.status === "running") && (
                        <button onClick={() => void cancelScan(scan.scan_id)} className="btn-danger">
                          <Square className="h-3 w-3" />
                          Cancel
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                    No scans yet.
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
