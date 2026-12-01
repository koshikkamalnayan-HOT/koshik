import {
  isFindingActiveForScore,
  type ScanFindingRecord,
} from "../db/types";
import type {
  NormalizedFinding,
  Owasp2025Category,
  SeverityLevel,
} from "../types/security";

export const SEVERITY_DEDUCTIONS: Record<SeverityLevel, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export type SecurityGrade = "A" | "B" | "C" | "D" | "F";

export interface OwaspCategoryBreakdown {
  category: Owasp2025Category;
  count: number;
  highestSeverity: SeverityLevel;
}

export interface SecurityScoreSummary {
  score: number;
  grade: SecurityGrade;
  totalFindings: number;
  totalDeductions: number;
  severityCounts: Record<SeverityLevel, number>;
  owaspBreakdown: OwaspCategoryBreakdown[];
}

export function scoreToGrade(score: number): SecurityGrade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

/**
 * Computes a deterministic 0–100 security posture score from normalized findings.
 * Refuted findings are excluded from deductions and totals.
 */
export function computeSecurityScore(
  findings: readonly NormalizedFinding[]
): SecurityScoreSummary {
  const severityCounts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  const owaspMap = new Map<
    Owasp2025Category,
    { count: number; highestSeverity: SeverityLevel }
  >();

  let totalDeductions = 0;
  let activeCount = 0;

  for (const finding of findings) {
    if (finding.verificationStatus === "refuted") {
      continue;
    }

    activeCount += 1;
    severityCounts[finding.severity] += 1;
    totalDeductions += SEVERITY_DEDUCTIONS[finding.severity];

    if (finding.owasp2025) {
      const existing = owaspMap.get(finding.owasp2025);
      if (!existing) {
        owaspMap.set(finding.owasp2025, {
          count: 1,
          highestSeverity: finding.severity,
        });
      } else {
        existing.count += 1;
        if (
          SEVERITY_RANK[finding.severity] >
          SEVERITY_RANK[existing.highestSeverity]
        ) {
          existing.highestSeverity = finding.severity;
        }
      }
    }
  }

  const score = Math.max(0, Math.min(100, 100 - totalDeductions));
  const owaspBreakdown: OwaspCategoryBreakdown[] = Array.from(
    owaspMap.entries()
  )
    .map(([category, info]) => ({
      category,
      count: info.count,
      highestSeverity: info.highestSeverity,
    }))
    .sort((a, b) => a.category.localeCompare(b.category));

  return {
    score,
    grade: scoreToGrade(score),
    totalFindings: activeCount,
    totalDeductions,
    severityCounts,
    owaspBreakdown,
  };
}

/**
 * Recalculates effective security score from persisted `scan_findings` rows,
 * excluding `resolved`, `false_positive`, and `refuted` entries.
 */
export function computeScoreFromFindingRecords(
  records: readonly ScanFindingRecord[]
): SecurityScoreSummary {
  const normalized: NormalizedFinding[] = records.map((rec) => ({
    id: rec.id,
    tool: "koshik-builtin",
    ruleId: rec.rule_id,
    title: rec.title,
    description: "",
    severity: rec.severity,
    ...(rec.owasp_category ? { owasp2025: rec.owasp_category } : {}),
    location: { file: rec.file_path, startLine: rec.line_start },
    verificationStatus: isFindingActiveForScore(rec.status)
      ? "confirmed"
      : "refuted",
  }));
  return computeSecurityScore(normalized);
}
