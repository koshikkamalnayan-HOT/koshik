"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import {
  isFindingActiveForScore,
  normalizeFindingTriageStatus,
  type FindingTriageStatus,
  type ScanFindingRecord,
  type ScanRunRecord,
} from "@/lib/db/types";
import {
  computeScoreFromFindingRecords,
  scoreToGrade,
  type SecurityScoreSummary,
} from "@/lib/scanners/score";
import type { SeverityLevel } from "@/lib/types/security";

interface ScanDetailPayload {
  scanRun: ScanRunRecord;
  findings: ScanFindingRecord[];
  target: { domain?: string; repo_full_name_or_path?: string } | null;
}

interface TriagePatchPayload {
  finding: ScanFindingRecord;
  scanRun: ScanRunRecord;
  scoreSummary: SecurityScoreSummary;
  error?: string;
}

interface CodeToolExecutionSummary {
  tool: string;
  status: "completed" | "skipped" | "error";
  version?: string;
  findingsCount: number;
  durationMs: number;
  installHint?: string;
  note?: string;
}

interface PassiveSummaryShape {
  domain?: string;
  repo?: string;
  defaultBranch?: string;
  filesScanned?: number;
  rawFindingsCount?: number;
  tools?: CodeToolExecutionSummary[];
  targetUrl?: string;
  finalUrl?: string;
  httpStatus?: number;
  mode?: string;
  scoreSummary?: SecurityScoreSummary;
  headersPresent?: Record<string, string | null>;
  cookies?: Array<{
    name: string;
    hasSecure: boolean;
    hasHttpOnly: boolean;
    sameSite: string;
  }>;
  cors?: {
    allowOrigin: string | null;
    allowCredentials: boolean;
    reflectsArbitraryOrigin: boolean;
  };
  tls?: {
    protocolVersion: string | null;
    certificateValid: boolean;
    daysUntilExpiry: number | null;
    validToIso?: string | null;
    issuerCn?: string | null;
  };
  serverFingerprint?: {
    xPoweredBy: string | null;
    server: string | null;
  };
}

const SEVERITY_FILTERS: Array<"all" | SeverityLevel> = [
  "all",
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

type TriageFilter = "all" | FindingTriageStatus;

const TRIAGE_FILTERS: Array<{ id: TriageFilter; label: string }> = [
  { id: "all", label: "All States" },
  { id: "open", label: "Open" },
  { id: "in_progress", label: "In Progress" },
  { id: "resolved", label: "Resolved" },
  { id: "false_positive", label: "False Positive" },
];

const TRIAGE_OPTIONS: Array<{
  id: FindingTriageStatus;
  label: string;
  activeClass: string;
}> = [
  {
    id: "open",
    label: "Open",
    activeClass: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  },
  {
    id: "in_progress",
    label: "In Progress",
    activeClass: "border-amber-500/50 bg-amber-500/20 text-amber-200",
  },
  {
    id: "resolved",
    label: "Resolved",
    activeClass: "border-emerald-500/50 bg-emerald-500/20 text-emerald-200",
  },
  {
    id: "false_positive",
    label: "False Positive",
    activeClass: "border-zinc-500/50 bg-zinc-700/40 text-zinc-200",
  },
];

const TRIAGE_BADGE: Record<FindingTriageStatus, string> = {
  open: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  in_progress: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  resolved: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  false_positive: "border-zinc-600 bg-zinc-800/80 text-zinc-300",
};

const SEVERITY_BADGE: Record<SeverityLevel, string> = {
  critical: "border-rose-500/50 bg-rose-500/20 text-rose-200",
  high: "border-orange-500/50 bg-orange-500/20 text-orange-200",
  medium: "border-amber-500/50 bg-amber-500/20 text-amber-200",
  low: "border-sky-500/50 bg-sky-500/20 text-sky-200",
  info: "border-zinc-700 bg-zinc-800 text-zinc-300",
};

const GRADE_STYLE: Record<string, string> = {
  A: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  B: "border-teal-500/40 bg-teal-500/15 text-teal-300",
  C: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  D: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  F: "border-rose-500/40 bg-rose-500/15 text-rose-300",
};

const NEXT_CONFIG_HEADERS_SNIPPET = `// next.config.ts — Recommended defensive security headers
import type { NextConfig } from "next";

const securityHeaders = [
  { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  {
    key: "Content-Security-Policy",
    value: "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
  },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};

export default nextConfig;`;

async function fetchScanDetail(
  scanId: string
): Promise<{ data?: ScanDetailPayload; error?: string }> {
  try {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
      cache: "no-store",
    });
    const json = (await res.json()) as ScanDetailPayload & { error?: string };
    if (!res.ok) {
      return { error: json.error || "Unable to load scan report." };
    }
    return { data: json };
  } catch {
    return { error: "Network error loading scan report." };
  }
}

const AUTOFIXABLE_RULE_IDS = new Set<string>([
  "koshik.secret.committed-env-file",
  "koshik.sast.tls-reject-unauthorized-false",
  "koshik.rls.missing-enable-rls",
  "koshik.rls.missing-force-rls",
  "koshik.config.nextjs-ignore-build-errors",
  "koshik.config.nextjs-allow-svg",
  "koshik.deps.unpinned-wildcard",
]);

interface FixPreviewState {
  loading: boolean;
  supported?: boolean;
  reason?: string;
  summary?: string;
  unifiedDiff?: string;
  cliCommand?: string;
  error?: string;
  copiedDiff?: boolean;
}

export function ScanReportView({ scanId }: { scanId: string }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [payload, setPayload] = useState<ScanDetailPayload | null>(null);
  const [severityFilter, setSeverityFilter] = useState<"all" | SeverityLevel>(
    "all"
  );
  const [triageFilter, setTriageFilter] = useState<TriageFilter>("all");
  const [updatingFindingId, setUpdatingFindingId] = useState<string | null>(
    null
  );
  const [triageError, setTriageError] = useState<string | null>(null);
  const [fixPreviews, setFixPreviews] = useState<
    Record<string, FixPreviewState>
  >({});
  const [copiedSnippet, setCopiedSnippet] = useState(false);

  useEffect(() => {
    let active = true;
    void fetchScanDetail(scanId).then((res) => {
      if (!active) return;
      setLoading(false);
      if (res.error) {
        setError(res.error);
      } else if (res.data) {
        setPayload(res.data);
      }
    });
    return () => {
      active = false;
    };
  }, [scanId]);

  async function handleCopySnippet() {
    try {
      await navigator.clipboard.writeText(NEXT_CONFIG_HEADERS_SNIPPET);
      setCopiedSnippet(true);
      setTimeout(() => setCopiedSnippet(false), 1800);
    } catch {
      setCopiedSnippet(false);
    }
  }

  async function handlePreviewFix(findingId: string) {
    setFixPreviews((prev) => ({
      ...prev,
      [findingId]: { loading: true },
    }));
    try {
      const res = await fetch("/api/autofix/preview", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scanRunId: scanId, findingId }),
      });
      const json = (await res.json()) as {
        supported?: boolean;
        reason?: string;
        summary?: string;
        proposal?: { unifiedDiff?: string };
        cliCommand?: string;
        error?: string;
      };
      if (!res.ok) {
        setFixPreviews((prev) => ({
          ...prev,
          [findingId]: {
            loading: false,
            error: json.error || "Unable to preview safe fix.",
          },
        }));
        return;
      }
      setFixPreviews((prev) => ({
        ...prev,
        [findingId]: {
          loading: false,
          supported: json.supported,
          reason: json.reason,
          summary: json.summary,
          unifiedDiff: json.proposal?.unifiedDiff,
          cliCommand: json.cliCommand,
        },
      }));
    } catch {
      setFixPreviews((prev) => ({
        ...prev,
        [findingId]: {
          loading: false,
          error: "Network error loading fix preview.",
        },
      }));
    }
  }

  async function handleCopyFixDiff(findingId: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setFixPreviews((prev) => ({
        ...prev,
        [findingId]: { ...(prev[findingId] ?? { loading: false }), copiedDiff: true },
      }));
      setTimeout(() => {
        setFixPreviews((prev) => ({
          ...prev,
          [findingId]: { ...(prev[findingId] ?? { loading: false }), copiedDiff: false },
        }));
      }, 1800);
    } catch {
      // Ignore clipboard failure
    }
  }

  async function handleUpdateTriageStatus(
    findingId: string,
    nextStatus: FindingTriageStatus
  ) {
    setUpdatingFindingId(findingId);
    setTriageError(null);
    try {
      const res = await fetch(
        `/api/findings/${encodeURIComponent(findingId)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nextStatus }),
        }
      );
      const json = (await res.json()) as TriagePatchPayload;
      if (!res.ok) {
        setTriageError(json.error || "Unable to update finding status.");
        return;
      }

      setPayload((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          findings: prev.findings.map((item) =>
            item.id === json.finding.id ? json.finding : item
          ),
          scanRun: {
            ...json.scanRun,
            summary_json: {
              ...(json.scanRun.summary_json ?? prev.scanRun.summary_json ?? {}),
              scoreSummary: json.scoreSummary,
            },
          },
        };
      });
    } catch {
      setTriageError("Network error updating finding status.");
    } finally {
      setUpdatingFindingId(null);
    }
  }

  if (loading) {
    return (
      <main className="mx-auto flex w-full max-w-6xl flex-1 items-center justify-center px-6 py-16 font-mono text-sm text-zinc-400">
        Loading Passive Security Report...
      </main>
    );
  }

  if (error || !payload) {
    return (
      <main className="mx-auto flex w-full max-w-4xl flex-1 flex-col items-start justify-center gap-4 px-6 py-16">
        <Link
          href="/verify"
          className="rounded-md border border-zinc-800 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-300 hover:border-zinc-700"
        >
          ← Back to Verification Console
        </Link>
        <div className="w-full rounded-xl border border-rose-500/30 bg-rose-500/10 p-5 text-sm text-rose-200">
          {error || "Scan report not found."}
        </div>
      </main>
    );
  }

  const { scanRun, findings, target } = payload;
  const isCodeScan = scanRun.target_type === "repo";
  const summary = (scanRun.summary_json ?? {}) as PassiveSummaryShape;
  const computedLiveSummary = computeScoreFromFindingRecords(findings);
  const scoreSummary =
    findings.length > 0 ? computedLiveSummary : summary.scoreSummary;
  const score =
    scanRun.score ?? computedLiveSummary.score ?? scoreSummary?.score ?? 0;
  const grade =
    scoreSummary?.grade ?? scoreToGrade(score);
  const targetLabel =
    summary.domain ??
    summary.repo ??
    target?.domain ??
    target?.repo_full_name_or_path ??
    scanRun.target_id;

  const activeCount = findings.filter((f) =>
    isFindingActiveForScore(f.status)
  ).length;
  const suppressedCount = findings.length - activeCount;

  const filteredFindings = findings.filter((f) => {
    const matchesSeverity =
      severityFilter === "all" || f.severity === severityFilter;
    const normalizedTriage = normalizeFindingTriageStatus(f.status);
    const matchesTriage =
      triageFilter === "all" || normalizedTriage === triageFilter;
    return matchesSeverity && matchesTriage;
  });

  const headerEntries = Object.entries(summary.headersPresent ?? {});

  return (
    <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-8 px-6 py-10 font-sans print:px-0 print:py-4">
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-800 pb-6 print:border-zinc-300">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 print:hidden">
            <Link
              href="/dashboard"
              className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
            >
              ← Command Center
            </Link>
            <Link
              href="/verify"
              className="rounded-md border border-zinc-800 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-200"
            >
              Console
            </Link>
            <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 font-mono text-xs text-emerald-300">
              {isCodeScan
                ? "Static Code Audit · Authorized Workspace"
                : "Strictly Passive · Ownership Verified"}
            </span>
            {summary.httpStatus && (
              <span className="inline-flex items-center rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-300">
                HTTP {summary.httpStatus}
              </span>
            )}
            {isCodeScan && summary.defaultBranch && (
              <span className="inline-flex items-center rounded-full border border-zinc-700 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-300">
                branch: {summary.defaultBranch}
              </span>
            )}
          </div>
          <h1 className="break-all font-mono text-2xl font-semibold tracking-tight text-white print:text-zinc-950 sm:text-3xl">
            {targetLabel}
          </h1>
          <p className="koshik-print-muted font-mono text-xs text-zinc-400">
            {isCodeScan
              ? `Workspace: ${targetLabel} · ${summary.filesScanned ?? 0} files scanned · `
              : `Target URL: ${summary.finalUrl ?? summary.targetUrl ?? `https://${targetLabel}/`} · `}
            Scanned{" "}
            {new Date(scanRun.completed_at ?? scanRun.created_at).toLocaleString()}
          </p>

          {/* Export Action Bar */}
          <div className="flex flex-wrap items-center gap-2 pt-2 print:hidden">
            <a
              href={`/api/scans/${encodeURIComponent(scanRun.id)}/export?format=md`}
              className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              Export Markdown (.md)
            </a>
            <a
              href={`/api/scans/${encodeURIComponent(scanRun.id)}/export?format=sarif`}
              className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              Export SARIF 2.1.0
            </a>
            <a
              href={`/api/scans/${encodeURIComponent(scanRun.id)}/export?format=json`}
              className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
            >
              Export JSON
            </a>
            <button
              type="button"
              onClick={() => window.print()}
              className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 font-mono text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
            >
              Print / Save as PDF
            </button>
          </div>
        </div>

        {/* Score Card */}
        <div className="koshik-print-card flex items-center gap-4 rounded-2xl border border-zinc-800 bg-zinc-900/70 px-5 py-4">
          <div className="text-right">
            <p className="koshik-print-muted font-mono text-[11px] uppercase tracking-wider text-zinc-400">
              Effective Score
            </p>
            <p className="text-3xl font-bold text-white print:text-zinc-950">
              {score}
              <span className="text-base font-normal text-zinc-500">/100</span>
            </p>
            <p className="koshik-print-muted font-mono text-[10px] text-zinc-400">
              {activeCount} active · {suppressedCount} triaged out
            </p>
          </div>
          <div
            className={`flex h-14 w-14 items-center justify-center rounded-xl border text-2xl font-bold ${
              GRADE_STYLE[grade] ?? GRADE_STYLE.F
            }`}
          >
            {grade}
          </div>
        </div>
      </header>

      {/* Top Evidence Grid: Code Scanner Coverage OR URL TLS/CORS */}
      {isCodeScan ? (
        <section className="grid gap-6 lg:grid-cols-3">
          <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
            <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
              Workspace Audit Coverage
            </h2>
            <dl className="space-y-2 text-xs">
              <div className="flex justify-between gap-2">
                <dt className="text-zinc-500">Files Scanned</dt>
                <dd className="font-mono text-white">
                  {summary.filesScanned ?? 0}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-zinc-500">Deduplicated Findings</dt>
                <dd className="font-mono text-white">{findings.length}</dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-zinc-500">Raw Scanner Hits</dt>
                <dd className="font-mono text-zinc-300">
                  {summary.rawFindingsCount ?? findings.length}
                </dd>
              </div>
              <div className="flex justify-between gap-2">
                <dt className="text-zinc-500">Default Branch</dt>
                <dd className="font-mono text-zinc-300">
                  {summary.defaultBranch ?? "main"}
                </dd>
              </div>
            </dl>
          </div>

          <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
            <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
              Scanner Engines Executed
            </h2>
            <ul className="space-y-2 text-xs">
              {(summary.tools ?? []).map((toolRun) => (
                <li
                  key={toolRun.tool}
                  className="flex flex-col gap-0.5 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-white">
                      {toolRun.tool}
                      {toolRun.version ? ` v${toolRun.version}` : ""}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                        toolRun.status === "completed"
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : toolRun.status === "skipped"
                            ? "border-zinc-700 bg-zinc-900 text-zinc-400"
                            : "border-rose-500/30 bg-rose-500/10 text-rose-300"
                      }`}
                    >
                      {toolRun.status} ({toolRun.findingsCount})
                    </span>
                  </div>
                  {(toolRun.note || toolRun.installHint) && (
                    <span className="font-mono text-[10px] text-zinc-500">
                      {toolRun.status === "skipped" && toolRun.installHint
                        ? `Install: ${toolRun.installHint}`
                        : toolRun.note}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </div>

          <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
            <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
              OWASP Top 10:2025 Breakdown
            </h2>
            {scoreSummary?.owaspBreakdown &&
            scoreSummary.owaspBreakdown.length > 0 ? (
              <ul className="space-y-2 text-xs">
                {scoreSummary.owaspBreakdown.map((item) => (
                  <li
                    key={item.category}
                    className="flex items-center justify-between gap-2"
                  >
                    <span className="font-mono text-zinc-200">
                      {item.category}
                    </span>
                    <span className="flex items-center gap-2">
                      <span className="font-mono text-zinc-400">
                        {item.count} finding{item.count === 1 ? "" : "s"}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                          SEVERITY_BADGE[item.highestSeverity]
                        }`}
                      >
                        {item.highestSeverity}
                      </span>
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-emerald-300">
                No OWASP 2025 code findings detected.
              </p>
            )}
          </div>
        </section>
      ) : (
        <>
          <section className="grid gap-6 lg:grid-cols-3">
            {/* TLS Metadata */}
            <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
                TLS Handshake Posture
              </h2>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Protocol</dt>
                  <dd className="font-mono text-white">
                    {summary.tls?.protocolVersion ?? "Unknown"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Certificate Trusted</dt>
                  <dd
                    className={`font-mono ${
                      summary.tls?.certificateValid
                        ? "text-emerald-300"
                        : "text-rose-300"
                    }`}
                  >
                    {summary.tls?.certificateValid ? "Yes" : "No"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Days Until Expiry</dt>
                  <dd className="font-mono text-white">
                    {summary.tls?.daysUntilExpiry !== null &&
                    summary.tls?.daysUntilExpiry !== undefined
                      ? `${summary.tls.daysUntilExpiry}d`
                      : "N/A"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Issuer</dt>
                  <dd className="truncate font-mono text-zinc-300">
                    {summary.tls?.issuerCn ?? "—"}
                  </dd>
                </div>
              </dl>
            </div>

            {/* CORS & Fingerprint */}
            <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
                CORS &amp; Server Stack
              </h2>
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Allow-Origin</dt>
                  <dd className="truncate font-mono text-white">
                    {summary.cors?.allowOrigin ?? "Not set"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Allow-Credentials</dt>
                  <dd className="font-mono text-white">
                    {summary.cors?.allowCredentials ? "true" : "false"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">Server</dt>
                  <dd className="truncate font-mono text-zinc-300">
                    {summary.serverFingerprint?.server ?? "Hidden / Omitted"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-zinc-500">X-Powered-By</dt>
                  <dd className="truncate font-mono text-zinc-300">
                    {summary.serverFingerprint?.xPoweredBy ?? "Hidden / Omitted"}
                  </dd>
                </div>
              </dl>
            </div>

            {/* OWASP 2025 Breakdown */}
            <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
                OWASP Top 10:2025 Breakdown
              </h2>
              {scoreSummary?.owaspBreakdown &&
              scoreSummary.owaspBreakdown.length > 0 ? (
                <ul className="space-y-2 text-xs">
                  {scoreSummary.owaspBreakdown.map((item) => (
                    <li
                      key={item.category}
                      className="flex items-center justify-between gap-2"
                    >
                      <span className="font-mono text-zinc-200">
                        {item.category}
                      </span>
                      <span className="flex items-center gap-2">
                        <span className="font-mono text-zinc-400">
                          {item.count} finding{item.count === 1 ? "" : "s"}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] ${
                            SEVERITY_BADGE[item.highestSeverity]
                          }`}
                        >
                          {item.highestSeverity}
                        </span>
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-emerald-300">
                  No OWASP 2025 header/TLS/cookie findings detected.
                </p>
              )}
            </div>
          </section>

          {/* Observed Security Headers & Cookies */}
          <section className="grid gap-6 lg:grid-cols-2">
            <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
                Observed HTTP Security Headers
              </h2>
              <div className="space-y-2">
                {headerEntries.map(([name, value]) => (
                  <div
                    key={name}
                    className="flex items-start justify-between gap-3 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <code className="shrink-0 font-mono text-zinc-300">
                      {name}
                    </code>
                    <code
                      className={`truncate font-mono ${
                        value ? "text-emerald-300" : "text-rose-300"
                      }`}
                    >
                      {value ?? "MISSING"}
                    </code>
                  </div>
                ))}
              </div>
            </div>

            <div className="space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
              <h2 className="font-mono text-xs uppercase tracking-wider text-zinc-400">
                Observed Set-Cookie Flags ({summary.cookies?.length ?? 0})
              </h2>
              {summary.cookies && summary.cookies.length > 0 ? (
                <div className="space-y-2">
                  {summary.cookies.map((cookie, idx) => (
                    <div
                      key={`${cookie.name}-${idx}`}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-zinc-800 bg-zinc-950/60 px-3 py-2 text-xs"
                    >
                      <code className="font-mono text-white">
                        {cookie.name}
                      </code>
                      <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                        <span
                          className={`rounded px-1.5 py-0.5 ${
                            cookie.hasSecure
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          Secure: {cookie.hasSecure ? "✓" : "✗"}
                        </span>
                        <span
                          className={`rounded px-1.5 py-0.5 ${
                            cookie.hasHttpOnly
                              ? "bg-emerald-500/15 text-emerald-300"
                              : "bg-amber-500/15 text-amber-300"
                          }`}
                        >
                          HttpOnly: {cookie.hasHttpOnly ? "✓" : "✗"}
                        </span>
                        <span className="rounded bg-zinc-800 px-1.5 py-0.5 text-zinc-300">
                          SameSite: {cookie.sameSite}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-zinc-500">
                  No Set-Cookie headers were returned on the root HTTPS GET
                  response.
                </p>
              )}
            </div>
          </section>
        </>
      )}

      {/* Findings List with Severity & Triage Filter Controls */}
      <section className="koshik-print-card space-y-4 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white print:text-zinc-950">
              {isCodeScan ? "Code Findings" : "Passive Findings"} (
              {filteredFindings.length})
            </h2>
            <p className="koshik-print-muted font-mono text-[11px] text-zinc-400">
              Marking findings as Resolved or False Positive updates the
              effective posture score immediately.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5 print:hidden">
            {SEVERITY_FILTERS.map((sev) => {
              const active = severityFilter === sev;
              const count =
                sev === "all"
                  ? findings.length
                  : findings.filter((f) => f.severity === sev).length;
              return (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded-full border px-3 py-1 font-mono text-xs capitalize transition-colors ${
                    active
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                  }`}
                >
                  {sev} ({count})
                </button>
              );
            })}
          </div>
        </div>

        {/* Triage Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-y border-zinc-800/80 py-2.5 print:hidden">
          <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-500">
            Triage Status Filter
          </span>
          <div className="flex flex-wrap gap-1.5">
            {TRIAGE_FILTERS.map((tab) => {
              const active = triageFilter === tab.id;
              const count =
                tab.id === "all"
                  ? findings.length
                  : findings.filter(
                      (f) => normalizeFindingTriageStatus(f.status) === tab.id
                    ).length;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setTriageFilter(tab.id)}
                  className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] transition-colors ${
                    active
                      ? "border-zinc-500 bg-zinc-800 text-white"
                      : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                  }`}
                >
                  {tab.label} ({count})
                </button>
              );
            })}
          </div>
        </div>

        {triageError && (
          <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200 print:hidden">
            {triageError}
          </div>
        )}

        {filteredFindings.length === 0 ? (
          <div className="rounded-xl border border-zinc-800 bg-zinc-950/60 p-5 text-sm text-zinc-400">
            No findings match the selected severity and triage filters.
          </div>
        ) : (
          <ul className="space-y-3">
            {filteredFindings.map((finding) => {
              const ev = finding.evidence_json as {
                tool?: string;
                corroboratedBy?: string[];
                cweId?: string | null;
                description?: string;
                remediationSummary?: string | null;
                maskedSnippet?: string | null;
              };
              const toolsList =
                ev?.corroboratedBy && ev.corroboratedBy.length > 0
                  ? ev.corroboratedBy
                  : ev?.tool
                    ? [ev.tool]
                    : [];
              const normalizedStatus = normalizeFindingTriageStatus(
                finding.status
              );
              const excludedFromScore = !isFindingActiveForScore(finding.status);
              const isSaving = updatingFindingId === finding.id;

              return (
                <li
                  key={finding.id}
                  className={`koshik-print-card space-y-2.5 rounded-xl border p-4 transition-opacity ${
                    excludedFromScore
                      ? "border-zinc-800/70 bg-zinc-950/40 opacity-75"
                      : "border-zinc-800 bg-zinc-950/70"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] uppercase ${
                          SEVERITY_BADGE[finding.severity]
                        }`}
                      >
                        {finding.severity}
                      </span>
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] uppercase ${
                          TRIAGE_BADGE[normalizedStatus]
                        }`}
                      >
                        {normalizedStatus.replace("_", " ")}
                      </span>
                      {excludedFromScore && (
                        <span className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[10px] text-zinc-400">
                          Excluded from score
                        </span>
                      )}
                      {finding.owasp_category && (
                        <span className="rounded border border-zinc-700 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                          {finding.owasp_category}
                        </span>
                      )}
                      {ev?.cweId && (
                        <span className="rounded border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                          {ev.cweId}
                        </span>
                      )}
                      {toolsList.map((toolName) => (
                        <span
                          key={toolName}
                          className="rounded border border-emerald-500/20 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300"
                        >
                          {toolsList.length > 1
                            ? `corroborated: ${toolName}`
                            : toolName}
                        </span>
                      ))}
                    </div>
                    <code className="font-mono text-[11px] text-zinc-500">
                      {finding.rule_id}
                    </code>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3
                      className={`text-sm font-semibold print:text-zinc-950 ${
                        excludedFromScore
                          ? "text-zinc-300 line-through decoration-zinc-500"
                          : "text-white"
                      }`}
                    >
                      {finding.title}
                    </h3>
                    <code className="rounded bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-300 print:bg-zinc-100 print:text-zinc-800">
                      {finding.file_path}:{finding.line_start}
                    </code>
                  </div>

                  {ev?.description && (
                    <p className="koshik-print-muted text-xs leading-relaxed text-zinc-400">
                      {ev.description}
                    </p>
                  )}

                  {ev?.maskedSnippet && (
                    <pre className="overflow-x-auto rounded-lg border border-zinc-800 bg-zinc-900/80 px-3 py-2 font-mono text-xs text-zinc-200 print:border-zinc-300 print:bg-zinc-100 print:text-zinc-900">
                      {ev.maskedSnippet}
                    </pre>
                  )}

                  {ev?.remediationSummary && (
                    <div className="rounded-lg border border-emerald-500/20 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200 print:border-zinc-300 print:bg-zinc-50 print:text-zinc-800">
                      <span className="font-semibold">Fix: </span>
                      {ev.remediationSummary}
                    </div>
                  )}

                  {/* Interactive Triage & Read-Only Auto-Fix Preview Controls */}
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-zinc-800/70 pt-2.5 print:hidden">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] text-zinc-500">
                        {isSaving ? "Saving triage status..." : "Update triage:"}
                      </span>
                      {isCodeScan && AUTOFIXABLE_RULE_IDS.has(finding.rule_id) && (
                        <button
                          type="button"
                          disabled={fixPreviews[finding.id]?.loading}
                          onClick={() => void handlePreviewFix(finding.id)}
                          className="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:opacity-60"
                        >
                          {fixPreviews[finding.id]?.loading
                            ? "Generating Diff..."
                            : "Preview Safe Fix"}
                        </button>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {TRIAGE_OPTIONS.map((option) => {
                        const isSelected = normalizedStatus === option.id;
                        return (
                          <button
                            key={option.id}
                            type="button"
                            disabled={isSaving || isSelected}
                            onClick={() =>
                              void handleUpdateTriageStatus(
                                finding.id,
                                option.id
                              )
                            }
                            className={`rounded-md border px-2.5 py-1 font-mono text-[11px] transition ${
                              isSelected
                                ? option.activeClass
                                : "border-zinc-800 bg-zinc-900/80 text-zinc-400 hover:border-zinc-600 hover:text-zinc-100"
                            } disabled:cursor-default disabled:opacity-75`}
                          >
                            {option.label}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {fixPreviews[finding.id] &&
                    !fixPreviews[finding.id].loading && (
                      <div className="space-y-2 rounded-lg border border-zinc-800 bg-zinc-900/70 p-3 print:hidden">
                        {fixPreviews[finding.id].error ? (
                          <p className="text-xs text-rose-300">
                            {fixPreviews[finding.id].error}
                          </p>
                        ) : !fixPreviews[finding.id].supported ? (
                          <p className="text-xs text-zinc-400">
                            {fixPreviews[finding.id].reason ||
                              "No automatic patch available."}
                          </p>
                        ) : (
                          <>
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-mono text-[11px] font-semibold text-emerald-300">
                                Read-Only Patch Preview:{" "}
                                {fixPreviews[finding.id].summary}
                              </span>
                              {fixPreviews[finding.id].unifiedDiff && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleCopyFixDiff(
                                      finding.id,
                                      fixPreviews[finding.id].unifiedDiff!
                                    )
                                  }
                                  className="rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-200 hover:border-zinc-500"
                                >
                                  {fixPreviews[finding.id].copiedDiff
                                    ? "Copied Diff!"
                                    : "Copy Diff"}
                                </button>
                              )}
                            </div>
                            {fixPreviews[finding.id].unifiedDiff && (
                              <pre className="overflow-x-auto rounded border border-zinc-800 bg-zinc-950 p-2.5 font-mono text-[11px] leading-relaxed text-zinc-200">
                                {fixPreviews[finding.id].unifiedDiff}
                              </pre>
                            )}
                            {fixPreviews[finding.id].cliCommand && (
                              <p className="font-mono text-[11px] text-zinc-400">
                                Apply locally with closed-loop verification:{" "}
                                <code className="rounded bg-zinc-950 px-1.5 py-0.5 text-emerald-300">
                                  {fixPreviews[finding.id].cliCommand}
                                </code>
                              </p>
                            )}
                          </>
                        )}
                      </div>
                    )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Copyable Remediation Snippet (shown on URL scans) */}
      {!isCodeScan && (
        <section className="koshik-print-card space-y-3 rounded-2xl border border-zinc-800 bg-zinc-900/50 p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white print:text-zinc-950">
                Recommended Defensive Header Config (Next.js)
              </h2>
              <p className="koshik-print-muted text-xs text-zinc-400">
                Deterministic template to close missing security headers and
                strip <code className="text-zinc-300">X-Powered-By</code>.
              </p>
            </div>
            <button
              type="button"
              onClick={handleCopySnippet}
              className="rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 font-mono text-xs text-zinc-200 hover:border-zinc-600 print:hidden"
            >
              {copiedSnippet ? "Copied!" : "Copy next.config.ts Snippet"}
            </button>
          </div>
          <pre className="overflow-x-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-xs leading-relaxed text-emerald-300 print:border-zinc-300 print:bg-zinc-100 print:text-zinc-900">
            {NEXT_CONFIG_HEADERS_SNIPPET}
          </pre>
        </section>
      )}
    </main>
  );
}
