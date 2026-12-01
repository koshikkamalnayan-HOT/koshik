import type { NormalizedFinding, SeverityLevel } from "../../types/security";
import { computeSecurityScore, type SecurityScoreSummary } from "../score";
import { runBuiltinStaticAuditor, type BuiltinAuditResult } from "./builtin-auditor";
import { normalizeSarifUri } from "./index";
import {
  runExternalCliScanners,
  type CliToolRunResult,
} from "./runners/cli-runners";

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface CodeScanOrchestratorResult {
  workspacePath: string;
  scannedAtIso: string;
  filesScanned: number;
  rawFindingsCount: number;
  findings: NormalizedFinding[];
  scoreSummary: SecurityScoreSummary;
  toolStatuses: Array<Omit<CliToolRunResult, "findings">>;
}

/**
 * Maps tool-specific rule IDs and descriptions into canonical semantic buckets
 * so overlapping findings across Semgrep, Gitleaks, Trivy, OSV-Scanner, and
 * Koshik's built-in auditor deduplicate cleanly.
 */
export function inferSemanticBucket(finding: NormalizedFinding): string {
  const combined = `${finding.ruleId} ${finding.title} ${finding.description}`.toLowerCase();

  const advisoryMatch = /\b(cve-\d{4}-\d+|ghsa-[a-z0-9-]+)\b/i.exec(combined);
  if (advisoryMatch) {
    return `advisory:${advisoryMatch[1].toLowerCase()}`;
  }

  if (finding.tool === "rls-static" || /row.level.security|rls/.test(combined)) {
    return `rls:${finding.ruleId.toLowerCase()}`;
  }

  if (/aws|akia/.test(combined) && /key|secret|token|credential/.test(combined)) {
    return "secret:aws-access-key";
  }
  if (/stripe|sk_live_/.test(combined)) {
    return "secret:stripe-live-key";
  }
  if (/github|ghp_|github_pat_/.test(combined)) {
    return "secret:github-token";
  }
  if (/supabase|sb_secret_/.test(combined)) {
    return "secret:supabase-secret";
  }
  if (/private key|pem/.test(combined)) {
    return "secret:private-key";
  }
  if (finding.tool === "gitleaks" || finding.cweId === "CWE-798") {
    return "secret:generic";
  }

  if (/eval|new function/.test(combined) || finding.cweId === "CWE-95") {
    return "sast:dynamic-code-exec";
  }
  if (/dangerouslysetinnerhtml/.test(combined) || finding.cweId === "CWE-79") {
    return "sast:xss-innerhtml";
  }
  if (/command|child_process|exec\(|execsync/.test(combined) || finding.cweId === "CWE-78") {
    return "sast:command-injection";
  }
  if (/rejectunauthorized/.test(combined) || finding.cweId === "CWE-295") {
    return "sast:tls-verify";
  }
  if (/access-control-allow-origin|cors/.test(combined) || finding.cweId === "CWE-942") {
    return "sast:cors";
  }

  return `rule:${finding.ruleId.toLowerCase()}`;
}

export function computeFindingDedupeKey(
  finding: NormalizedFinding,
  workspaceRoot?: string
): string {
  const relFile = normalizeSarifUri(finding.location.file, workspaceRoot);
  const line = finding.location.startLine || 1;
  const bucket = inferSemanticBucket(finding);
  return `${relFile}::${line}::${bucket}`;
}

/**
 * Deduplicates findings across multiple scanners by normalized POSIX file path,
 * start line, and semantic vulnerability bucket while preserving `corroboratedBy`.
 */
export function deduplicateFindings(
  findings: readonly NormalizedFinding[],
  workspaceRoot?: string
): NormalizedFinding[] {
  const merged = new Map<string, NormalizedFinding>();

  for (const finding of findings) {
    const relFile = normalizeSarifUri(finding.location.file, workspaceRoot);
    const key = computeFindingDedupeKey(finding, workspaceRoot);
    const normalizedFinding: NormalizedFinding = {
      ...finding,
      location: {
        ...finding.location,
        file: relFile,
      },
      corroboratedBy: Array.from(
        new Set(finding.corroboratedBy ?? [finding.tool])
      ),
    };

    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, normalizedFinding);
      continue;
    }

    const corroboratedBy = Array.from(
      new Set([
        ...(existing.corroboratedBy ?? [existing.tool]),
        ...(normalizedFinding.corroboratedBy ?? [normalizedFinding.tool]),
      ])
    );

    const incomingHigher =
      SEVERITY_RANK[normalizedFinding.severity] >
      SEVERITY_RANK[existing.severity];

    merged.set(key, {
      ...(incomingHigher ? normalizedFinding : existing),
      id: existing.id,
      corroboratedBy,
      owasp2025: existing.owasp2025 ?? normalizedFinding.owasp2025,
      cweId: existing.cweId ?? normalizedFinding.cweId,
      remediationSummary:
        existing.remediationSummary ?? normalizedFinding.remediationSummary,
      maskedSnippet: existing.maskedSnippet ?? normalizedFinding.maskedSnippet,
    });
  }

  return Array.from(merged.values()).sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.location.file.localeCompare(b.location.file);
    if (fileDiff !== 0) return fileDiff;
    return a.location.startLine - b.location.startLine;
  });
}

/**
 * Orchestrates Koshik's built-in static auditor and all available external CLI
 * scanners (`semgrep`, `gitleaks`, `osv-scanner`, `trivy`) in parallel,
 * deduplicates overlapping findings, and computes the deterministic 0–100 score.
 */
export async function runCodeScanOrchestrator(
  input: { workspacePath: string; includeTests?: boolean },
  deps: {
    builtinAuditFn?: (
      workspacePath: string,
      options?: { includeTests?: boolean }
    ) => Promise<BuiltinAuditResult>;
    externalRunnersFn?: (workspacePath: string) => Promise<CliToolRunResult[]>;
    nowFn?: () => Date;
  } = {}
): Promise<CodeScanOrchestratorResult> {
  const builtinStart = Date.now();
  const builtinFn = deps.builtinAuditFn ?? runBuiltinStaticAuditor;
  const externalFn = deps.externalRunnersFn ?? runExternalCliScanners;
  const scannedAtIso = (deps.nowFn ?? (() => new Date()))().toISOString();

  const [builtinResult, externalResults] = await Promise.all([
    builtinFn(input.workspacePath, { includeTests: input.includeTests }),
    externalFn(input.workspacePath),
  ]);

  const builtinDurationMs = Date.now() - builtinStart;

  const builtinStatus: Omit<CliToolRunResult, "findings"> = {
    tool: "koshik-builtin",
    status: "completed",
    version: "1.0.0",
    findingsCount: builtinResult.findings.length,
    durationMs: builtinDurationMs,
    note: `Scanned ${builtinResult.filesScanned} files (secrets, SAST sinks, SQL RLS, dependencies).`,
  };

  const allRawFindings: NormalizedFinding[] = [
    ...builtinResult.findings,
    ...externalResults.flatMap((res) => res.findings),
  ];

  const deduplicated = deduplicateFindings(allRawFindings, input.workspacePath);
  const scoreSummary = computeSecurityScore(deduplicated);

  const toolStatuses: Array<Omit<CliToolRunResult, "findings">> = [
    builtinStatus,
    ...externalResults.map((res) => ({
      tool: res.tool,
      status: res.status,
      ...(res.version ? { version: res.version } : {}),
      findingsCount: res.findingsCount,
      durationMs: res.durationMs,
      ...(res.installHint ? { installHint: res.installHint } : {}),
      ...(res.note ? { note: res.note } : {}),
    })),
  ];

  return {
    workspacePath: input.workspacePath,
    scannedAtIso,
    filesScanned: builtinResult.filesScanned,
    rawFindingsCount: allRawFindings.length,
    findings: deduplicated,
    scoreSummary,
    toolStatuses,
  };
}
