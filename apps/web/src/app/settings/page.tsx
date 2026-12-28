"use client";

import { useEffect, useState } from "react";

import { AppShell } from "@/components/AppShell";
import { apiFetch } from "@/lib/api";
import type { ApiMeta, AuthMe } from "@/lib/types";

export default function SettingsPage() {
  const [me, setMe] = useState<AuthMe | null>(null);
  const [meta, setMeta] = useState<ApiMeta | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([apiFetch<AuthMe>("/api/v1/auth/me"), apiFetch<ApiMeta>("/api/v1/meta")])
      .then(([u, m]) => {
        setMe(u);
        setMeta(m);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load settings"));
  }, []);

  return (
    <AppShell title="Settings" subtitle="Account session and backend engine capabilities">
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid gap-6 md:grid-cols-2">
        <section className="card space-y-3 p-5">
          <h2 className="text-sm font-semibold text-white">Active session</h2>
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-400">User</dt>
              <dd className="font-mono text-white">
                {me?.user ?? "—"}{me?.role === "guest" ? " · guest (read-only)" : ""}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-400">Auth method</dt>
              <dd className="font-mono text-slate-300">{me?.method ?? "—"}</dd>
            </div>
          </dl>
        </section>

        <section className="card space-y-3 p-5">
          <h2 className="text-sm font-semibold text-white">Backend capabilities</h2>
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between">
              <dt className="text-slate-400">Queue backend</dt>
              <dd className="font-mono text-teal-300">{meta?.queue_backend ?? "—"}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-400">PDF export</dt>
              <dd className="font-mono text-slate-300">{meta ? (meta.pdf_available ? "enabled" : "not installed") : "—"}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-400">Checks</dt>
              <dd className="text-right font-mono text-xs text-slate-300">{meta?.checks.join(", ") ?? "—"}</dd>
            </div>
            <div className="flex justify-between gap-4">
              <dt className="text-slate-400">Passive sources</dt>
              <dd className="text-right font-mono text-xs text-slate-300">{meta?.passive_sources.join(", ") ?? "—"}</dd>
            </div>
          </dl>
        </section>
      </div>
    </AppShell>
  );
}
