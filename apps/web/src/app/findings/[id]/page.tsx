"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { ArrowLeft, Save } from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { SeverityBadge } from "@/components/SeverityBadge";
import { apiFetch } from "@/lib/api";
import type { FindingDetail } from "@/lib/types";

const STATUSES = ["new", "triaged", "false_positive", "duplicate", "accepted_risk", "submitted", "resolved"];

function FindingDetailInner() {
  const params = useParams<{ id: string }>();
  const search = useSearchParams();
  const program = search.get("program") || "";

  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [status, setStatus] = useState("new");
  const [note, setNote] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    const qs = program ? `?program=${encodeURIComponent(program)}` : "";
    try {
      const data = await apiFetch<FindingDetail>(`/api/v1/findings/${params.id}${qs}`);
      setDetail(data);
      setStatus(data.status);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load finding detail");
    }
  }

  useEffect(() => {
    void load();
  }, [params.id, program]);

  async function saveTriage(e: React.FormEvent) {
    e.preventDefault();
    if (!detail) return;
    setError(null);
    setMessage(null);
    try {
      await apiFetch(`/api/v1/findings/${detail.group_id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, note, program: detail.program }),
      });
      setMessage("Triage status updated.");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update status");
    }
  }

  return (
    <AppShell title={detail ? detail.title : "Finding detail"} subtitle={detail ? `${detail.category} · ${detail.program}` : undefined}>
      <div className="mb-4">
        <Link href="/findings" className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:underline">
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to findings
        </Link>
      </div>

      {error && (
        <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {message && (
        <div className="mb-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-300">
          {message}
        </div>
      )}

      {detail && (
        <div className="space-y-6">
          <section className="card space-y-4 p-6">
            <div className="flex flex-wrap items-center gap-3">
              <SeverityBadge severity={detail.severity} />
              <span className="font-mono text-xs text-slate-300">Score {Number(detail.score).toFixed(1)}/10</span>
              <span className="text-xs text-slate-400">Confidence: {detail.confidence}</span>
              <span className="font-mono text-xs text-slate-500">Group: {detail.group_id}</span>
            </div>
            <p className="text-sm leading-relaxed text-slate-200">{detail.detail}</p>
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
              <strong className="font-semibold">Manual verification:</strong> {detail.verify}
            </div>
            <div>
              <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Affected assets ({detail.affected.length})
              </h3>
              <ul className="space-y-1 font-mono text-xs text-slate-300">
                {detail.affected.map((asset) => (
                  <li key={asset}>{asset}</li>
                ))}
              </ul>
            </div>
          </section>

          <form onSubmit={saveTriage} className="card flex flex-wrap items-end gap-3 p-5">
            <div className="w-48">
              <label className="mb-1 block text-xs text-slate-400">Triage status</label>
              <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s.replaceAll("_", " ")}
                  </option>
                ))}
              </select>
            </div>
            <div className="min-w-[220px] flex-1">
              <label className="mb-1 block text-xs text-slate-400">Note</label>
              <input className="input" placeholder="Verification note (optional)" value={note} onChange={(e) => setNote(e.target.value)} />
            </div>
            <button type="submit" className="btn-primary">
              <Save className="h-4 w-4" />
              Save triage
            </button>
          </form>

          {detail.reproduction.length > 0 && (
            <section className="card p-5">
              <h3 className="mb-2 text-sm font-semibold text-white">Reproduction notes</h3>
              <pre className="overflow-x-auto rounded-lg border border-line bg-canvas p-3 font-mono text-xs text-slate-300">
                {detail.reproduction.join("\n")}
              </pre>
            </section>
          )}

          {detail.evidence.length > 0 && (
            <section className="card space-y-4 p-5">
              <h3 className="text-sm font-semibold text-white">Evidence ({detail.evidence.length})</h3>
              {detail.evidence.map((ev) => (
                <div key={ev.id} className="space-y-2 rounded-lg border border-line bg-canvas p-4">
                  <div className="text-xs text-slate-400">
                    Evidence #{ev.id} · {ev.check_name} · HTTP {ev.status ?? "—"} ·{" "}
                    <span className="font-mono text-slate-300">{ev.url}</span>
                  </div>
                  <pre className="overflow-x-auto font-mono text-xs text-slate-300">{ev.request_text}</pre>
                  <pre className="overflow-x-auto border-t border-line pt-2 font-mono text-xs text-slate-400">
                    {ev.response_head}
                    {ev.body_snippet ? `\n\n${ev.body_snippet}` : ""}
                  </pre>
                </div>
              ))}
            </section>
          )}

          <section className="card p-5">
            <h3 className="mb-2 text-sm font-semibold text-white">Submission draft</h3>
            <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-line bg-canvas p-4 font-mono text-xs text-slate-300">
              {detail.submission_draft}
            </pre>
          </section>
        </div>
      )}
    </AppShell>
  );
}

export default function FindingDetailPage() {
  return (
    <Suspense fallback={<div className="p-8 text-sm text-slate-400">Loading finding…</div>}>
      <FindingDetailInner />
    </Suspense>
  );
}
