"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

interface NavItem {
  href: string;
  label: string;
  matchPrefix?: string;
}

const NAV_ITEMS: NavItem[] = [
  { href: "/", label: "Overview" },
  { href: "/dashboard", label: "Command Center", matchPrefix: "/dashboard" },
  { href: "/verify", label: "Verify & Scan", matchPrefix: "/verify" },
];

function isRouteActive(pathname: string, item: NavItem): boolean {
  if (item.href === "/") {
    return pathname === "/";
  }
  const prefix = item.matchPrefix ?? item.href;
  return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

export function Navbar() {
  const pathname = usePathname() ?? "/";
  const isScanDetail = pathname.startsWith("/scans/");

  return (
    <header className="sticky top-0 z-30 border-b border-zinc-800/80 bg-zinc-950/90 backdrop-blur-md print:hidden">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-3">
        <Link
          href="/"
          className="flex items-center gap-2.5 text-sm font-semibold tracking-tight text-white transition hover:opacity-90"
        >
          <span className="flex h-7 w-7 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 font-mono text-xs font-bold text-emerald-400">
            K
          </span>
          <span>Koshik</span>
          <span className="hidden rounded-full border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-zinc-400 sm:inline-block">
            Defensive Auditor
          </span>
        </Link>

        <nav
          aria-label="Primary navigation"
          className="flex items-center gap-1.5"
        >
          {NAV_ITEMS.map((item) => {
            const active = isRouteActive(pathname, item);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border border-transparent text-zinc-400 hover:border-zinc-800 hover:bg-zinc-900 hover:text-zinc-100"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
          {isScanDetail && (
            <span className="ml-1 rounded-lg border border-zinc-800 bg-zinc-900/90 px-2.5 py-1.5 font-mono text-[11px] text-zinc-300">
              Scan Report
            </span>
          )}
        </nav>
      </div>
    </header>
  );
}
