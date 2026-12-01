import type { KoshikStore } from "../../db/store";
import type { ScanFindingRecord, ScanRunRecord } from "../../db/types";
import type { NormalizedFinding } from "../../types/security";
import type { CodeScanOrchestratorResult } from "./orchestrator";

/**
 * Converts normalized code scanner findings into database-ready `ScanFindingRecord`
 * payloads matching the `/api/scans/[id]` and `/dashboard` schema.
 */
export function toScanFindingInsertInputs(
  scanRunId: string,
  findings: readonly NormalizedFinding[]
): Omit<ScanFindingRecord, "id">[] {
  return findings.map((finding) => ({
    scan_run_id: scanRunId,
    severity: finding.severity,
    owasp_category: finding.owasp2025 ?? null,
    rule_id: finding.ruleId,
    file_path: finding.location.file,
    line_start: finding.location.startLine,
    title: finding.title,
    status: "open",
    evidence_json: {
      tool: finding.tool,
      corroboratedBy: finding.corroboratedBy ?? [finding.tool],
      cweId: finding.cweId ?? null,
      description: finding.description,
      remediationSummary: finding.remediationSummary ?? null,
      maskedSnippet: finding.maskedSnippet ?? null,
    },
  }));
}

export function buildCodeScanSummaryJson(params: {
  repoLabel: string;
  defaultBranch?: string;
  result: CodeScanOrchestratorResult;
}): Record<string, unknown> {
  return {
    repo: params.repoLabel,
    defaultBranch: params.defaultBranch ?? "main",
    mode: "static-code",
    filesScanned: params.result.filesScanned,
    rawFindingsCount: params.result.rawFindingsCount,
    scoreSummary: params.result.scoreSummary,
    tools: params.result.toolStatuses,
  };
}

/**
 * Builds ephemeral `ScanRunRecord` + `ScanFindingRecord[]` values from an
 * orchestrator result so CLI exporters can reuse Phase 5 report formatters
 * without persisting anything unless `--save` is passed.
 */
export function buildEphemeralCodeScanRecords(params: {
  result: CodeScanOrchestratorResult;
  repoLabel: string;
  defaultBranch?: string;
  userId?: string;
  targetId?: string;
  scanId?: string;
}): {
  scanRun: ScanRunRecord;
  findings: ScanFindingRecord[];
} {
  const scanId = params.scanId ?? "00000000-0000-4000-8000-000000000000";
  const userId = params.userId ?? "00000000-0000-4000-8000-000000000001";
  const targetId = params.targetId ?? "00000000-0000-4000-8000-000000000000";

  const scanRun: ScanRunRecord = {
    id: scanId,
    user_id: userId,
    target_type: "repo",
    target_id: targetId,
    status: "completed",
    score: params.result.scoreSummary.score,
    summary_json: buildCodeScanSummaryJson({
      repoLabel: params.repoLabel,
      defaultBranch: params.defaultBranch,
      result: params.result,
    }),
    created_at: params.result.scannedAtIso,
    completed_at: params.result.scannedAtIso,
  };

  const insertInputs = toScanFindingInsertInputs(scanId, params.result.findings);
  const findings: ScanFindingRecord[] = insertInputs.map((item, idx) => ({
    ...item,
    id: params.result.findings[idx]?.id ?? `cli-finding-${idx + 1}`,
  }));

  return { scanRun, findings };
}

/**
 * Persists a completed code scan orchestrator result into `KoshikStore` so it
 * appears immediately in `/dashboard`, `/scans/[id]`, and API exports.
 */
export async function persistCodeScanResult(
  store: KoshikStore,
  params: {
    userId: string;
    repoRecordId: string;
    repoLabel: string;
    defaultBranch?: string;
    result: CodeScanOrchestratorResult;
  }
): Promise<{
  scanRun: ScanRunRecord;
  findings: ScanFindingRecord[];
}> {
  const scanRun = await store.createScanRun({
    user_id: params.userId,
    target_type: "repo",
    target_id: params.repoRecordId,
    status: "completed",
    score: params.result.scoreSummary.score,
    completed_at: params.result.scannedAtIso,
    summary_json: buildCodeScanSummaryJson({
      repoLabel: params.repoLabel,
      defaultBranch: params.defaultBranch,
      result: params.result,
    }),
  });

  const findings = await store.insertFindings(
    toScanFindingInsertInputs(scanRun.id, params.result.findings)
  );

  return { scanRun, findings };
}
