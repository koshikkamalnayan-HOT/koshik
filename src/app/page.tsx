import Link from "next/link";

const MODULES = [
  {
    path: "src/lib/verify",
    phase: "Phase 2 · Active",
    purpose:
      "SSRF-guarded DNS TXT, HTML meta tag, and .well-known ownership verification",
  },
  {
    path: "src/lib/github & src/lib/db",
    phase: "Phase 2 · Active",
    purpose:
      "HttpOnly GitHub OAuth, local workspace verification, and Supabase/JSON dual store",
  },
  {
    path: "src/lib/scanners/url",
    phase: "Phase 3 · Active",
    purpose: "Strictly passive HTTP header, TLS, cookie flag, CORS, and HTML posture checks",
  },
  {
    path: "src/lib/scanners/code",
    phase: "Phase 4 · Active",
    purpose: "Built-in auditor + Semgrep CE, Gitleaks, OSV-Scanner, Trivy SARIF deduplicator",
  },
  {
    path: "src/lib/reports & /dashboard",
    phase: "Phase 5 · Active",
    purpose: "Command Center KPIs, finding triage workflow, and Markdown / SARIF 2.1.0 / JSON exports",
  },
  {
    path: "src/lib/autofix",
    phase: "Phase 6",
    purpose: "Approval-gated GitHub PR patch generator (requires human sign-off)",
  },
  {
    path: "src/lib/ai",
    phase: "Phase 7",
    purpose: "Provider-agnostic LLM adapter (defaults to AI_MODE=rule-based)",
  },
] as const;

export default function Home() {
  return (
    <main className="mx-auto flex w-full max-w-4xl flex-1 flex-col justify-center gap-10 px-6 py-16 font-sans">
      <header className="space-y-4">
        <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300">
          Phase 5 Active · Command Center, Triage &amp; Executive Reports
        </span>
        <h1 className="text-4xl font-semibold tracking-tight text-white">
          Koshik Security Platform
        </h1>
        <p className="max-w-2xl text-base leading-relaxed text-zinc-400">
          100% legal, permission-verified defensive security auditor and
          approval-gated remediation platform. Runs deterministically with{" "}
          <code className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-zinc-200">
            AI_MODE=rule-based
          </code>{" "}
          and zero external AI API keys required.
        </p>
        <div className="flex flex-wrap items-center gap-3 pt-1">
          <Link
            href="/dashboard"
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition-colors hover:bg-emerald-400"
          >
            Open Command Center →
          </Link>
          <Link
            href="/verify"
            className="inline-flex items-center gap-2 rounded-lg border border-zinc-700 bg-zinc-900 px-4 py-2.5 text-sm font-semibold text-zinc-200 transition-colors hover:border-zinc-500 hover:text-white"
          >
            Open Verification &amp; Repo Console →
          </Link>
        </div>
      </header>

      <section className="grid gap-3 sm:grid-cols-2">
        {MODULES.map((mod) => (
          <div
            key={mod.path}
            className="rounded-xl border border-zinc-800 bg-zinc-900/60 p-4"
          >
            <div className="flex items-center justify-between gap-2">
              <code className="font-mono text-sm font-medium text-emerald-300">
                {mod.path}
              </code>
              <span className="rounded bg-zinc-800 px-2 py-0.5 font-mono text-xs text-zinc-300">
                {mod.phase}
              </span>
            </div>
            <p className="mt-2 text-sm text-zinc-400">{mod.purpose}</p>
          </div>
        ))}
      </section>

      <footer className="border-t border-zinc-800 pt-6 text-xs text-zinc-500">
        Guardrails: Verified domains &amp; authorized repositories only · Strictly
        passive URL checks · Approval-gated PRs only. See{" "}
        <code className="text-zinc-300">KOSHIK_ARCHITECTURE.md</code>.
      </footer>
    </main>
  );
}
