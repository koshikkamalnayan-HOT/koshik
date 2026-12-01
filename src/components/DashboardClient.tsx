"use client";

import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import type { DashboardSummaryData } from "@/lib/db/store";
import type { ToolAvailabilityInfo } from "@/lib/scanners/code/runners/detect";
import type { SeverityLevel } from "@/lib/types/security";

interface BuiltinToolSummary {
  tool: string;
  available: boolean;
  version: string;
  description: string;
}

interface ToolsPayload {
  builtin: BuiltinToolSummary;
  tools: ToolAvailabilityInfo[];
}

interface DashboardSnapshot {
  summary: DashboardSummaryData;
  tools: ToolsPayload | null;
}

type ScanTypeFilter = "all" | "domain" | "repo";

const GRADE_STYLE: Record<string, string> = {
  A: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  B: "border-lime-500/40 bg-lime-500/15 text-lime-300",
  C: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  D: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  F: "border-red-500/40 bg-red-500/15 text-red-300",
};

const SEVERITY_META: Array<{
  key: SeverityLevel;
  label: string;
  barClass: string;
  badgeClass: string;
}> = [
  {
    key: "critical",
    label: "Critical",
    barClass: "bg-red-500",
    badgeClass: "border-red-500/40 bg-red-500/15 text-red-300",
  },
  {
    key: "high",
    label: "High",
    barClass: "bg-orange-500",
    badgeClass: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  },
  {
    key: "medium",
    label: "Medium",
    barClass: "bg-amber-400",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  },
  {
    key: "low",
    label: "Low",
    barClass: "bg-sky-400",
    badgeClass: "border-sky-500/40 bg-sky-500/15 text-sky-300",
  },
  {
    key: "info",
    label: "Info",
    barClass: "bg-zinc-500",
    badgeClass: "border-zinc-700 bg-zinc-800/80 text-zinc-300",
  },
];

async function fetchDashboardSnapshot(): Promise<DashboardSnapshot> {
  const [summaryRes, toolsRes] = await Promise.all([
    fetch("/api/dashboard/summary", { cache: "no-store" }),
    fetch("/api/scans/tools", { cache: "no-store" }),
  ]);

  if (!summaryRes.ok) {
    throw new Error(
      `Failed to load dashboard summary (HTTP ${summaryRes.status}).`
    );
  }

  const summary = (await summaryRes.json()) as DashboardSummaryData;
  const tools = toolsRes.ok ? ((await toolsRes.json()) as ToolsPayload) : null;
  return { summary, tools };
}

function formatShortDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function ScoreTrendChart({
  points,
}: {
  points: DashboardSummaryData["scoreTrend"];
}) {
  if (points.length === 0) {
    return (
      <div className="flex h-52 flex-col items-center justify-center rounded-xl border border-dashed border-zinc-800 bg-zinc-950/60 px-6 text-center">
        <p className="text-sm font-medium text-zinc-300">
          No completed scans yet
        </p>
        <p className="mt-1 max-w-xs text-xs text-zinc-500">
          Verify a domain or connect a repository to track your security score
          trend over time.
        </p>
        <Link
          href="/verify"
          className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
        >
          Launch Verification Console →
        </Link>
      </div>
    );
  }

  const width = 640;
  const height = 210;
  const padLeft = 38;
  const padRight = 22;
  const padTop = 18;
  const padBottom = 30;
  const plotWidth = width - padLeft - padRight;
  const plotHeight = height - padTop - padBottom;

  const coords = points.map((point, index) => {
    const x =
      points.length === 1
        ? padLeft + plotWidth / 2
        : padLeft + (index / (points.length - 1)) * plotWidth;
    const clampedScore = Math.max(0, Math.min(100, point.score));
    const y = padTop + ((100 - clampedScore) / 100) * plotHeight;
    return { ...point, x, y, clampedScore };
  });

  const polylinePoints = coords.map((p) => `${p.x},${p.y}`).join(" ");
  const areaPoints =
    coords.length > 1
      ? `${coords[0].x},${padTop + plotHeight} ${polylinePoints} ${
          coords[coords.length - 1].x
        },${padTop + plotHeight}`
      : "";

  const ticks = [0, 25, 50, 75, 100];

  return (
    <div className="w-full overflow-x-auto">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-52 w-full min-w-[420px]"
        role="img"
        aria-label="Chronological security posture score trend chart"
      >
        <defs>
          <linearGradient id="koshikTrendFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#10b981" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#10b981" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {ticks.map((tick) => {
          const y = padTop + ((100 - tick) / 100) * plotHeight;
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="#27272a"
                strokeDasharray={tick === 0 || tick === 100 ? undefined : "4 4"}
                strokeWidth="1"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                className="fill-zinc-500 font-mono text-[10px]"
              >
                {tick}
              </text>
            </g>
          );
        })}

        {areaPoints && (
          <polygon points={areaPoints} fill="url(#koshikTrendFill)" />
        )}

        {coords.length > 1 && (
          <polyline
            fill="none"
            stroke="#34d399"
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeLinejoin="round"
            points={polylinePoints}
          />
        )}

        {coords.map((point, idx) => {
          const dotColor =
            point.clampedScore >= 80
              ? "#34d399"
              : point.clampedScore >= 60
                ? "#fbbf24"
                : "#f87171";
          const showLabel =
            coords.length <= 6 || idx === 0 || idx === coords.length - 1;
          return (
            <g key={point.scanId}>
              <circle
                cx={point.x}
                cy={point.y}
                r="5"
                fill="#09090b"
                stroke={dotColor}
                strokeWidth="2.5"
              >
                <title>
                  {`${point.targetLabel} (${point.targetType}): ${point.clampedScore}/100 on ${formatShortDate(point.createdAt)}`}
                </title>
              </circle>
              <text
                x={point.x}
                y={Math.max(12, point.y - 10)}
                textAnchor="middle"
                className="fill-zinc-300 font-mono text-[10px]"
              >
                {point.clampedScore}
              </text>
              {showLabel && (
                <text
                  x={point.x}
                  y={height - 8}
                  textAnchor="middle"
                  className="fill-zinc-500 font-mono text-[9px]"
                >
                  {point.targetLabel.length > 16
                    ? `${point.targetLabel.slice(0, 15)}…`
                    : point.targetLabel}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export function DashboardClient() {
  const [snapshot, setSnapshot] = useState<DashboardSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanFilter, setScanFilter] = useState<ScanTypeFilter>("all");

  useEffect(() => {
    let active = true;

    fetchDashboardSnapshot()
      .then((data) => {
        if (!active) return;
        setSnapshot(data);
        setError(null);
      })
      .catch((err) => {
        if (!active) return;
        setError(
          err instanceof Error
            ? err.message
            : "Unable to load Koshik Command Center."
        );
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  async function handleRefresh() {
    setRefreshing(true);
    try {
      const data = await fetchDashboardSnapshot();
      setSnapshot(data);
      setError(null);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to refresh dashboard."
      );
    } finally {
      setRefreshing(false);
    }
  }

  const summary = snapshot?.summary ?? null;
  const tools = snapshot?.tools ?? null;

  const filteredScans = useMemo(() => {
    if (!summary) return [];
    if (scanFilter === "all") return summary.recentScans;
    return summary.recentScans.filter((row) => row.target_type === scanFilter);
  }, [summary, scanFilter]);

  const totalOpenFindings = useMemo(() => {
    if (!summary) return 0;
    return Object.values(summary.openFindingsBySeverity).reduce(
      (sum, n) => sum + n,
      0
    );
  }, [summary]);

  const maxOwaspCount = useMemo(() => {
    if (!summary || summary.owaspDistribution.length === 0) return 1;
    return Math.max(...summary.owaspDistribution.map((item) => item.count), 1);
  }, [summary]);

  const availableCliCount = useMemo(() => {
    if (!tools) return 0;
    return tools.tools.filter((item) => item.available).length;
  }, [tools]);

  if (loading && !summary) {
    return (
      <main className="mx-auto flex w-full max-w-6xl flex-1 items-center justify-center px-6 py-16 font-mono text-sm text-zinc-400">
        Loading Koshik Command Center...
      </main>
    );
  }

  return (
    <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-6 px-6 py-8">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-zinc-800/80 pb-6">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] uppercase tracking-wider text-emerald-300">
              Command Center
            </span>
            {summary && (
              <span className="rounded-full border border-zinc-800 bg-zinc-900 px-2.5 py-0.5 font-mono text-[11px] text-zinc-400">
                Storage:{" "}
                {summary.storageMode === "supabase"
                  ? "Supabase PostgreSQL (RLS)"
                  : "Local JSON (.koshik-data)"}
              </span>
            )}
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            Security Posture &amp; Triage Overview
          </h1>
          <p className="text-sm text-zinc-400">
            Track verified domains, connected repositories, OWASP Top 10:2025
            exposures, and live remediation progress.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => void handleRefresh()}
            disabled={refreshing}
            className="rounded-lg border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-zinc-700 hover:bg-zinc-800 disabled:opacity-50"
          >
            {refreshing ? "Refreshing..." : "Refresh Data"}
          </button>
          <Link
            href="/verify"
            className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-zinc-950 transition hover:bg-emerald-400"
          >
            + Verify Domain or Connect Repo
          </Link>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      {summary && (
        <>
          {/* KPI Strip */}
          <section
            aria-label="Key security posture indicators"
            className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
          >
            {/* Card 1: Latest Average Score */}
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                    Latest Posture Score
                  </p>
                  <p className="mt-2 text-3xl font-bold text-white">
                    {summary.latestAverageScore !== null
                      ? summary.latestAverageScore
                      : "—"}
                    {summary.latestAverageScore !== null && (
                      <span className="text-sm font-normal text-zinc-500">
                        /100
                      </span>
                    )}
                  </p>
                </div>
                {summary.latestGrade ? (
                  <span
                    className={`flex h-10 w-10 items-center justify-center rounded-xl border text-lg font-bold ${
                      GRADE_STYLE[summary.latestGrade] ?? GRADE_STYLE.F
                    }`}
                  >
                    {summary.latestGrade}
                  </span>
                ) : (
                  <span className="rounded-xl border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-xs text-zinc-500">
                    N/A
                  </span>
                )}
              </div>
              <p className="mt-3 text-xs text-zinc-400">
                Across {summary.completedScansCount} completed of{" "}
                {summary.totalScansCount} total runs
              </p>
            </div>

            {/* Card 2: Verified Assets */}
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-5">
              <p className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                Authorized Assets
              </p>
              <p className="mt-2 text-3xl font-bold text-white">
                {summary.verifiedDomainsCount + summary.connectedReposCount}
              </p>
              <p className="mt-3 text-xs text-zinc-400">
                {summary.verifiedDomainsCount}/{summary.totalDomainsCount}{" "}
                verified domains · {summary.connectedReposCount} connected repos
              </p>
            </div>

            {/* Card 3: Open Critical & High */}
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-5">
              <p className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                Open Critical / High
              </p>
              <p
                className={`mt-2 text-3xl font-bold ${
                  summary.openCriticalHighCount > 0
                    ? "text-red-400"
                    : "text-emerald-400"
                }`}
              >
                {summary.openCriticalHighCount}
              </p>
              <p className="mt-3 text-xs text-zinc-400">
                {totalOpenFindings} total open findings across latest asset
                snapshots
              </p>
            </div>

            {/* Card 4: Active Scanner Engines */}
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/70 p-5">
              <p className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                Active Code Engines
              </p>
              <p className="mt-2 text-3xl font-bold text-white">
                {1 + availableCliCount}
                <span className="text-sm font-normal text-zinc-500">
                  {" "}
                  / {1 + (tools ? tools.tools.length : 5)}
                </span>
              </p>
              <p className="mt-3 text-xs text-zinc-400">
                Built-in deterministic engine + {availableCliCount} CLI
                scanners detected
              </p>
            </div>
          </section>

          {/* Analytics Row: Trend Chart + Severity/OWASP Breakdown */}
          <section className="grid gap-6 lg:grid-cols-5">
            {/* Trend Chart (3 cols) */}
            <div className="rounded-2xl border border-zinc-800 bg-zinc-900/60 p-5 lg:col-span-3">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-semibold text-white">
                    Security Score Trend
                  </h2>
                  <p className="text-xs text-zinc-400">
                    Chronological posture score history (0–100 scale, excludes
                    resolved / false positives)
                  </p>
                </div>
                <span className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-400">
                  {summary.scoreTrend.length} data points
                </span>
              </div>
              <ScoreTrendChart points={summary.scoreTrend} />
            </div>

            {/* Risk Breakdown (2 cols) */}
            <div className="flex flex-col gap-5 rounded-2xl border border-zinc-800 bg-zinc-900/60 p-5 lg:col-span-2">
              <div>
                <h2 className="text-sm font-semibold text-white">
                  Open Findings by Severity
                </h2>
                <p className="text-xs text-zinc-400">
                  Deduplicated active backlog from latest scans
                </p>
                <div className="mt-3 grid grid-cols-5 gap-1.5">
                  {SEVERITY_META.map((sev) => {
                    const count = summary.openFindingsBySeverity[sev.key] ?? 0;
                    return (
                      <div
                        key={sev.key}
                        className={`rounded-lg border px-2 py-2 text-center ${sev.badgeClass}`}
                      >
                        <div className="text-base font-bold">{count}</div>
                        <div className="font-mono text-[9px] uppercase tracking-wider opacity-90">
                          {sev.label}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="border-t border-zinc-800/80 pt-4">
                <h3 className="text-sm font-semibold text-white">
                  OWASP Top 10:2025 Distribution
                </h3>
                {summary.owaspDistribution.length === 0 ? (
                  <p className="mt-2 text-xs text-zinc-500">
                    No open OWASP categories flagged across latest asset scans.
                  </p>
                ) : (
                  <ul className="mt-3 space-y-2.5">
                    {summary.owaspDistribution.slice(0, 6).map((item) => {
                      const pct = Math.max(
                        8,
                        Math.round((item.count / maxOwaspCount) * 100)
                      );
                      return (
                        <li key={item.category} className="space-y-1">
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="truncate font-mono text-[11px] text-zinc-300">
                              {item.category}
                            </span>
                            <span className="shrink-0 font-mono text-[11px] text-zinc-400">
                              {item.count} ({item.highestSeverity})
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                            <div
                              className="h-full rounded-full bg-emerald-400"
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          </section>

          {/* Scanner Engines Strip */}
          {tools && (
            <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 px-5 py-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-400">
                  Scanner Tooling Status
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-300">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                    {tools.builtin.tool} v{tools.builtin.version}
                  </span>
                  {tools.tools.map((tool) => (
                    <span
                      key={tool.tool}
                      title={tool.versionWarning ?? tool.installHint}
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 font-mono text-[11px] ${
                        tool.available
                          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                          : "border-zinc-800 bg-zinc-950 text-zinc-500"
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          tool.available ? "bg-emerald-400" : "bg-zinc-600"
                        }`}
                      />
                      {tool.tool}
                      {tool.available && tool.version
                        ? ` ${tool.version}`
                        : " (optional)"}
                    </span>
                  ))}
                </div>
              </div>
            </section>
          )}

          {/* Filterable Recent Scans Table */}
          <section className="rounded-2xl border border-zinc-800 bg-zinc-900/60 p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white">
                  Recent Security Audits ({filteredScans.length})
                </h2>
                <p className="text-xs text-zinc-400">
                  Inspect findings, update triage status, or export Markdown /
                  SARIF / JSON reports.
                </p>
              </div>
              <div className="flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-950 p-1">
                {(
                  [
                    { id: "all", label: "All" },
                    { id: "domain", label: "Passive URL" },
                    { id: "repo", label: "Deep Code" },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setScanFilter(tab.id)}
                    className={`rounded-lg px-3 py-1 text-xs font-medium transition ${
                      scanFilter === tab.id
                        ? "bg-zinc-800 text-white"
                        : "text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>
            </div>

            {filteredScans.length === 0 ? (
              <div className="rounded-xl border border-dashed border-zinc-800 bg-zinc-950/60 p-8 text-center">
                <p className="text-sm font-medium text-zinc-300">
                  No scans match this filter yet.
                </p>
                <p className="mt-1 text-xs text-zinc-500">
                  Run a passive domain audit or authorized repository code scan
                  from the Verification Console.
                </p>
                <Link
                  href="/verify"
                  className="mt-4 inline-block rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20"
                >
                  Open Verification &amp; Scan Console →
                </Link>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-sm">
                  <thead>
                    <tr className="border-b border-zinc-800 font-mono text-[11px] uppercase tracking-wider text-zinc-500">
                      <th className="py-2.5 pr-4">Target</th>
                      <th className="px-3 py-2.5">Mode</th>
                      <th className="px-3 py-2.5">Status</th>
                      <th className="px-3 py-2.5">Score</th>
                      <th className="px-3 py-2.5">Open / Total</th>
                      <th className="px-3 py-2.5">Started</th>
                      <th className="py-2.5 pl-3 text-right">Report</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {filteredScans.map((row) => (
                      <tr
                        key={row.id}
                        className="transition hover:bg-zinc-900/80"
                      >
                        <td className="py-3 pr-4 font-mono text-xs text-zinc-100">
                          {row.targetLabel}
                        </td>
                        <td className="px-3 py-3">
                          <span
                            className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                              row.target_type === "repo"
                                ? "border-violet-500/30 bg-violet-500/10 text-violet-300"
                                : "border-sky-500/30 bg-sky-500/10 text-sky-300"
                            }`}
                          >
                            {row.target_type === "repo"
                              ? "Code SAST"
                              : "Passive URL"}
                          </span>
                        </td>
                        <td className="px-3 py-3">
                          <span className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
                            {row.status}
                          </span>
                        </td>
                        <td className="px-3 py-3 font-mono text-xs font-semibold text-white">
                          {row.score !== null ? `${row.score}/100` : "—"}
                        </td>
                        <td className="px-3 py-3 font-mono text-xs text-zinc-300">
                          <span
                            className={
                              row.openFindingsCount > 0
                                ? "text-amber-300"
                                : "text-emerald-400"
                            }
                          >
                            {row.openFindingsCount}
                          </span>
                          <span className="text-zinc-500">
                            {" "}
                            / {row.totalFindingsCount}
                          </span>
                        </td>
                        <td className="px-3 py-3 text-xs text-zinc-400">
                          {formatShortDate(row.created_at)}
                        </td>
                        <td className="py-3 pl-3 text-right">
                          <Link
                            href={`/scans/${row.id}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-1 text-xs font-medium text-zinc-200 transition hover:border-emerald-500/40 hover:text-emerald-300"
                          >
                            View &amp; Triage →
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </main>
  );
}
