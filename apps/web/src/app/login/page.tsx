"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Lock } from "lucide-react";

import { apiFetch } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await apiFetch("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      router.replace("/overview");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign in failed");
    } finally {
      setLoading(false);
    }
  }

  async function onGuestLogin() {
    setError(null);
    setLoading(true);
    try {
      await apiFetch("/api/v1/auth/guest", { method: "POST" });
      router.replace("/overview");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Guest session failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <div className="card w-full max-w-md p-8">
        <div className="mb-6 flex items-center gap-3">
          <div className="grid h-10 w-10 place-items-center rounded-xl bg-gradient-to-br from-sky-400 to-teal-300 font-black text-slate-950">
            BB
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">Bug Bounty Platform</h1>
            <p className="text-xs text-slate-400">Authorized reconnaissance &amp; triage console</p>
            <p className="mt-1 text-xs text-teal-300">Guest accounts can view data but cannot change it.</p>
          </div>
        </div>

        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Username</label>
            <input
              className="input"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Password</label>
            <input
              className="input"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}
          <button type="submit" disabled={loading} className="btn-primary w-full">
            <Lock className="h-4 w-4" />
            {loading ? "Signing in…" : "Sign in"}
          </button>
        </form>
        <div className="mt-5 border-t border-line pt-4">
          <p className="mb-3 text-xs text-slate-400">
            Open the isolated demo workspace. Its sample data is separate from the admin workspace.
          </p>
          <button type="button" onClick={onGuestLogin} disabled={loading} className="btn w-full justify-center">
            {loading ? "Opening demo…" : "Continue as guest"}
          </button>
        </div>
      </div>
    </div>
  );
}
