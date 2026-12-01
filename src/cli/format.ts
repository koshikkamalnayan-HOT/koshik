import {
  formatExecutiveMarkdownReport,
  formatJsonExport,
  formatSarifExport,
  redactSecretsInText,
} from "../lib/reports/export";
import type { CodeScanOrchestratorResult } from "../lib/scanners/code/orchestrator";
import { buildEphemeralCodeScanRecords } from "../lib/scanners/code/report-adapter";
import type { CliToolRunResult } from "../lib/scanners/code/runners/cli-runners";
import type { ToolAvailabilityInfo } from "../lib/scanners/code/runners/detect";
import type { SecurityScoreSummary } from "../lib/scanners/score";
import type { ScanFindingRecord, ScanRunRecord } from "../lib/db/types";
import type { NormalizedFinding, SeverityLevel } from "../lib/types/security";

export type CliOutputFormat = "table" | "md" | "sarif" | "json";
export type FailOnThreshold = "critical" | "high" | "none";

const FAIL_SEVERITIES: Record<FailOnThreshold, ReadonlySet<SeverityLevel>> = {
  critical: new Set<SeverityLevel>(["critical"]),
  high: new Set<SeverityLevel>(["critical", "high"]),
  none: new Set<SeverityLevel>(),
};

/**
 * Returns true if any finding meets or exceeds the configured `--fail-on` gate.
 */
export function meetsFailThreshold(
  findings: readonly NormalizedFinding[],
  threshold: FailOnThreshold
): boolean {
  const failing = FAIL_SEVERITIES[threshold];
  if (failing.size === 0) return false;
  return findings.some((finding) => failing.has(finding.severity));
}

function padRight(value: string, width: number): string {
  if (value.length >= width) return value;
  return `${value}${" ".repeat(width - value.length)}`;
}

export function formatFindingsTable(params: {
  title: string;
  targetLabel: string;
  filesScanned: number;
  rawFindingsCount?: number;
  scoreSummary: SecurityScoreSummary;
  findings: readonly NormalizedFinding[];
  toolStatuses?: ReadonlyArray<Omit<CliToolRunResult, "findings">>;
  savedScanId?: string;
}): string {
  const {
    title,
    targetLabel,
    filesScanned,
    rawFindingsCount,
    scoreSummary,
    findings,
    toolStatuses,
    savedScanId,
  } = params;

  const lines: string[] = [
    `Koshik — ${title}`,
    `Target:   ${redactSecretsInText(targetLabel)}`,
    `Score:    ${scoreSummary.score}/100 (Grade ${scoreSummary.grade})`,
    `Scanned:  ${filesScanned} files · ${findings.length} finding(s)${
      typeof rawFindingsCount === "number" && rawFindingsCount !== findings.length
        ? ` (deduplicated from ${rawFindingsCount} raw hits)`
        : ""
    }`,
    `Severity: critical=${scoreSummary.severityCounts.critical} high=${scoreSummary.severityCounts.high} medium=${scoreSummary.severityCounts.medium} low=${scoreSummary.severityCounts.low} info=${scoreSummary.severityCounts.info}`,
  ];

  if (savedScanId) {
    lines.push(
      `Saved:    Scan ${savedScanId} -> /scans/${savedScanId} (Command Center: /dashboard)`
    );
  }

  if (toolStatuses && toolStatuses.length > 0) {
    lines.push(``, `Scanners:`);
    for (const status of toolStatuses) {
      const version = status.version ? ` v${status.version}` : "";
      const detail =
        status.status === "skipped" && status.installHint
          ? `skipped (${status.installHint})`
          : `${status.status} (${status.findingsCount} hits, ${status.durationMs}ms)`;
      lines.push(`  - ${padRight(`${status.tool}${version}`, 24)} ${detail}`);
    }
  }

  if (findings.length === 0) {
    lines.push(``, `No security findings detected.`);
    return `${lines.join("\n")}\n`;
  }

  lines.push(``, `Findings:`);
  lines.push(
    `  ${padRight("SEV", 9)} ${padRight("OWASP", 9)} ${padRight("LOCATION", 34)} TITLE`
  );
  lines.push(`  ${"-".repeat(9)} ${"-".repeat(9)} ${"-".repeat(34)} ${"-".repeat(32)}`);

  for (const finding of findings) {
    const sev = finding.severity.toUpperCase();
    const owasp = finding.owasp2025 ?? "-";
    const loc = redactSecretsInText(
      `${finding.location.file}:${finding.location.startLine}`
    );
    const cleanTitle = redactSecretsInText(finding.title);
    lines.push(
      `  ${padRight(sev, 9)} ${padRight(owasp, 9)} ${padRight(loc, 34)} ${cleanTitle}`
    );
    if (finding.maskedSnippet) {
      lines.push(
        `            Snippet: ${redactSecretsInText(finding.maskedSnippet)}`
      );
    }
    if (finding.remediationSummary) {
      lines.push(
        `            Fix:     ${redactSecretsInText(finding.remediationSummary)}`
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

export function formatWatchFileReport(params: {
  relPath: string;
  findings: readonly NormalizedFinding[];
  timestampIso: string;
}): string {
  const timeLabel = params.timestampIso.slice(11, 19);
  if (params.findings.length === 0) {
    return `[${timeLabel}] OK       ${params.relPath} (0 findings)\n`;
  }

  const lines: string[] = [
    `[${timeLabel}] ALERT    ${params.relPath} (${params.findings.length} finding(s))`,
  ];
  for (const finding of params.findings) {
    const loc = `${finding.location.file}:${finding.location.startLine}`;
    lines.push(
      `  [${finding.severity.toUpperCase()}] ${loc} — ${redactSecretsInText(finding.title)}`
    );
    if (finding.maskedSnippet) {
      lines.push(
        `    Evidence: ${redactSecretsInText(finding.maskedSnippet)}`
      );
    }
    if (finding.remediationSummary) {
      lines.push(
        `    Fix:      ${redactSecretsInText(finding.remediationSummary)}`
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

export function formatToolsInventory(tools: readonly ToolAvailabilityInfo[]): string {
  const lines: string[] = [
    `Koshik Security Tooling Inventory (Zero API Keys Required)`,
    ``,
    `  ${padRight("TOOL", 16)} ${padRight("STATUS", 12)} ${padRight("VERSION", 14)} DETAILS / INSTALL HINT`,
    `  ${"-".repeat(16)} ${"-".repeat(12)} ${"-".repeat(14)} ${"-".repeat(42)}`,
    `  ${padRight("koshik-builtin", 16)} ${padRight("READY", 12)} ${padRight("1.0.0", 14)} Secrets, SAST sinks, SQL RLS, npm/Next.js config`,
  ];

  for (const item of tools) {
    const status = item.available ? "AVAILABLE" : "MISSING";
    const version = item.version ?? "-";
    const detail = item.versionWarning
      ? `${item.versionWarning} | ${item.installHint}`
      : item.available
        ? `Ready on PATH (${item.binary})`
        : item.installHint;
    lines.push(
      `  ${padRight(item.tool, 16)} ${padRight(status, 12)} ${padRight(version, 14)} ${detail}`
    );
  }

  return `${lines.join("\n")}\n`;
}

/**
 * Renders structured scan outputs by directly delegating Markdown, SARIF 2.1.0,
 * and JSON serialization to Phase 5's `src/lib/reports/export.ts` exporters.
 */
export function renderFormattedScanOutput(params: {
  format: CliOutputFormat;
  title: string;
  targetLabel: string;
  defaultBranch?: string;
  result: CodeScanOrchestratorResult;
  persistedRecords?: {
    scanRun: ScanRunRecord;
    findings: ScanFindingRecord[];
  };
}): string {
  const {
    format,
    title,
    targetLabel,
    defaultBranch,
    result,
    persistedRecords,
  } = params;

  if (format === "table") {
    return formatFindingsTable({
      title,
      targetLabel,
      filesScanned: result.filesScanned,
      rawFindingsCount: result.rawFindingsCount,
      scoreSummary: result.scoreSummary,
      findings: result.findings,
      toolStatuses: result.toolStatuses,
      savedScanId: persistedRecords?.scanRun.id,
    });
  }

  const records =
    persistedRecords ??
    buildEphemeralCodeScanRecords({
      result,
      repoLabel: targetLabel,
      defaultBranch,
    });

  if (format === "md") {
    return `${formatExecutiveMarkdownReport(
      records.scanRun,
      records.findings,
      targetLabel
    )}\n`;
  }

  if (format === "sarif") {
    return `${JSON.stringify(
      formatSarifExport(records.scanRun, records.findings),
      null,
      2
    )}\n`;
  }

  return `${JSON.stringify(
    formatJsonExport(records.scanRun, records.findings, targetLabel),
    null,
    2
  )}\n`;
}
