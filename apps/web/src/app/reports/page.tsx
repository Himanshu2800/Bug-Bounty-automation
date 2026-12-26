"use client";

import { useEffect, useState } from "react";
import { Download, FilePlus2 } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { apiFetch, apiUrl, formatTime } from "@/lib/api";
import type { ApiMeta, ProgramRecord, ReportRecord, Severity } from "@/lib/types";

export default function ReportsPage() {
  const [programs, setPrograms] = useState<ProgramRecord[]>([]);
  const [meta, setMeta] = useState<ApiMeta | null>(null);
  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [program, setProgram] = useState("");
  const [format, setFormat] = useState<"md" | "json" | "pdf">("md");
  const [minSeverity, setMinSeverity] = useState<Severity>("info");
  const [includeSuppressed, setIncludeSuppressed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function load() {
    try {
      const [p, m, r] = await Promise.all([
        apiFetch<{ programs: ProgramRecord[] }>("/api/v1/programs"),
        apiFetch<ApiMeta>("/api/v1/meta"),
        apiFetch<{ reports: ReportRecord[] }>("/api/v1/reports"),
      ]);
      setPrograms(p.programs);
      setMeta(m);
      setReports(r.reports);
      if (!program && p.programs.length) setProgram(p.programs[0].slug);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load reports");
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function generate(e: React.FormEvent) {
    e.preventDefault();
    if (!program) return;
    setError(null);
    setBusy(true);
    try {
      await apiFetch("/api/v1/reports", {
        method: "POST",
        body: JSON.stringify({ program, format, min_severity: minSeverity, include_suppressed: includeSuppressed }),
      });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to generate report");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AppShell title="Reports" subtitle="Export Markdown, JSON, and PDF submission-ready lead reports">
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <form onSubmit={generate} className="card mb-6 flex flex-wrap items-end gap-4 p-5">
        <div className="min-w-[180px]">
          <label className="mb-1 block text-xs text-slate-400">Program</label>
          <select className="input" value={program} onChange={(e) => setProgram(e.target.value)}>
            {programs.map((p) => (
              <option key={p.slug} value={p.slug}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div className="w-36">
          <label className="mb-1 block text-xs text-slate-400">Format</label>
          <select className="input" value={format} onChange={(e) => setFormat(e.target.value as "md" | "json" | "pdf")}>
            <option value="md">Markdown</option>
            <option value="json">JSON</option>
            <option value="pdf" disabled={!meta?.pdf_available}>
              PDF {meta?.pdf_available ? "" : "(unavailable)"}
            </option>
          </select>
        </div>
        <div className="w-36">
          <label className="mb-1 block text-xs text-slate-400">Min severity</label>
          <select className="input" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as Severity)}>
            <option value="info">Info</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <label className="mb-2 flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={includeSuppressed}
            onChange={(e) => setIncludeSuppressed(e.target.checked)}
            className="accent-sky-500"
          />
          Include suppressed
        </label>
        <button type="submit" disabled={!program || busy} className="btn-primary ml-auto">
          <FilePlus2 className="h-4 w-4" />
          Generate report
        </button>
      </form>

      <section className="card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-line bg-canvas/40">
              <tr>
                <th className="th">File</th>
                <th className="th">Program</th>
                <th className="th">Format</th>
                <th className="th">Min severity</th>
                <th className="th">Created</th>
                <th className="th text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {reports.length ? (
                reports.map((r) => (
                  <tr key={r.report_id} className="hover:bg-slate-800/30">
                    <td className="td font-mono text-xs text-white">{r.filename}</td>
                    <td className="td text-xs text-slate-300">{r.program}</td>
                    <td className="td text-xs uppercase text-slate-400">{r.format}</td>
                    <td className="td text-xs capitalize text-slate-400">{r.min_severity}</td>
                    <td className="td text-xs text-slate-500">{formatTime(r.created_at)}</td>
                    <td className="td text-right">
                      <a
                        href={apiUrl(`/api/v1/reports/${r.report_id}/download`)}
                        className="btn px-2.5 py-1.5 text-xs"
                        download={r.filename}
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download
                      </a>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-sm text-slate-500">
                    No reports generated yet.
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
