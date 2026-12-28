"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  FileText,
  Globe,
  LayoutDashboard,
  LogOut,
  Radar,
  Settings,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

import { ApiClientError, apiFetch } from "@/lib/api";
import type { AuthMe } from "@/lib/types";

const NAV_ITEMS = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard },
  { href: "/programs", label: "Programs", icon: ShieldCheck },
  { href: "/assets", label: "Assets", icon: Globe },
  { href: "/scans", label: "Scans", icon: Radar },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [me, setMe] = useState<AuthMe | null>(null);

  useEffect(() => {
    let active = true;
    apiFetch<AuthMe>("/api/v1/auth/me")
      .then((data) => {
        if (active) setMe(data);
      })
      .catch((err) => {
        if (active && err instanceof ApiClientError && (err.status === 401 || err.status === 503)) {
          router.replace("/login");
        }
      });
    return () => {
      active = false;
    };
  }, [router]);

  async function handleLogout() {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } finally {
      router.replace("/login");
    }
  }

  return (
    <div className="flex min-h-screen">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-line bg-surface/90 md:flex">
        <div className="flex items-center gap-3 border-b border-line px-5 py-4">
          <div className="grid h-9 w-9 place-items-center rounded-lg bg-gradient-to-br from-sky-400 to-teal-300 font-black text-slate-950">
            BB
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold tracking-tight">Bug Bounty</div>
            <div className="truncate text-[11px] text-slate-400">Recon &amp; Triage Platform</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition ${
                  active
                    ? "bg-sky-500/15 text-sky-300 ring-1 ring-inset ring-sky-500/30"
                    : "text-slate-300 hover:bg-slate-800/70 hover:text-white"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-line p-4">
          <div className="mb-3 flex items-center gap-2 text-xs text-slate-400">
            <Activity className="h-3.5 w-3.5 text-teal-400" />
            <span className="truncate">{me ? `Signed in as ${me.user}` : "Verifying session…"}</span>
          </div>
          <button onClick={handleLogout} className="btn w-full justify-start text-xs">
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-line bg-canvas/70 px-6 py-4 backdrop-blur">
          <div>
            <h1 className="text-xl font-semibold tracking-tight text-white">{title}</h1>
            {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
          </div>
          <div className="flex items-center gap-2 md:hidden">
            <button onClick={handleLogout} className="btn px-2.5 py-1.5 text-xs">
              Sign out
            </button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 p-6">
          {me?.role === "guest" && (
            <div className="mb-5 rounded-lg border border-teal-500/30 bg-teal-500/10 px-4 py-3 text-sm text-teal-100">
              Demo workspace · read-only · synthetic data isolated from the admin workspace.
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
}
