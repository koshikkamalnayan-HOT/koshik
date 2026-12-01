import {
  isFindingActiveForScore,
  normalizeFindingTriageStatus,
  type ScanFindingRecord,
  type ScanRunRecord,
} from "../db/types";
import { computeScoreFromFindingRecords } from "../scanners/score";
import type { SeverityLevel } from "../types/security";

export type ExportFormat = "md" | "json" | "sarif";

const SEVERITY_ORDER: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SECRET_REDACTION_PATTERNS: readonly RegExp[] = [
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(sk_live_[0-9A-Za-z]{16,})\b/g,
  /\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})\b/g,
  /\b(sb_secret_[0-9A-Za-z_-]{20,})\b/g,
  new RegExp(
    "(-----" + "BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)",
    "g"
  ),
];

/**
 * Defense-in-depth redaction pass applied to all exported report fields so
 * raw credentials never appear in Markdown, JSON, or SARIF artifacts.
 */
export function redactSecretsInText(input: string): string {
  let output = input;
  for (const pattern of SECRET_REDACTION_PATTERNS) {
    pattern.lastIndex = 0;
    output = output.replace(pattern, (match: string) => {
      const prefix = match.slice(0, Math.min(8, match.length));
      return `${prefix}…[REDACTED]`;
    });
  }
  return output;
}

/**
 * Sanitizes target labels and scan IDs into safe download filenames with zero
 * path-traversal or HTTP header-injection characters.
 */
export function buildSafeReportFilename(
  targetLabel: string,
  scanId: string,
  format: ExportFormat
): string {
  const safeTarget =
    targetLabel
      .replace(/[^a-zA-Z0-9._-]+/g, "-")
      .replace(/\.{2,}/g, "-")
      .replace(/-+/g, "-")
      .replace(/^[-.]+|[-.]+$/g, "")
      .slice(0, 48) || "asset";

  const safeId =
    scanId
      .replace(/[^a-zA-Z0-9-]+/g, "")
      .slice(0, 8) || "scan";

  const ext =
    format === "md" ? "md" : format === "sarif" ? "sarif.json" : "json";

  return `koshik-report-${safeTarget}-${safeId}.${ext}`;
}

export function buildContentDispositionHeader(filename: string): string {
  const clean = filename.replace(/[\r\n"\\;/]/g, "");
  return `attachment; filename="${clean}"; filename*=UTF-8''${encodeURIComponent(clean)}`;
}

interface EvidenceShape {
  tool?: string;
  corroboratedBy?: string[];
  cweId?: string | null;
  description?: string;
  remediationSummary?: string | null;
  maskedSnippet?: string | null;
}

function readEvidence(finding: ScanFindingRecord): EvidenceShape {
  return (finding.evidence_json ?? {}) as EvidenceShape;
}

function sortFindingsBySeverity(
  findings: readonly ScanFindingRecord[]
): ScanFindingRecord[] {
  return [...findings].sort((a, b) => {
    const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
    if (diff !== 0) return diff;
    const fileDiff = a.file_path.localeCompare(b.file_path);
    if (fileDiff !== 0) return fileDiff;
    return a.line_start - b.line_start;
  });
}

/**
 * Generates an executive + technical Markdown security report with effective
 * score, OWASP Top 10:2025 breakdown, prioritized remediations, and redacted evidence.
 */
export function formatExecutiveMarkdownReport(
  run: ScanRunRecord,
  findings: readonly ScanFindingRecord[],
  targetLabel: string
): string {
  const scoreSummary = computeScoreFromFindingRecords(findings);
  const sorted = sortFindingsBySeverity(findings);
  const activeFindings = sorted.filter((f) => isFindingActiveForScore(f.status));
  const triagedFindings = sorted.filter(
    (f) => !isFindingActiveForScore(f.status)
  );

  const scanModeLabel =
    run.target_type === "domain"
      ? "Strictly Passive URL Posture Audit"
      : "Static Code, Secrets, RLS & SCA Audit";

  const lines: string[] = [
    `# Koshik Security Audit Report — ${redactSecretsInText(targetLabel)}`,
    ``,
    `- **Scan ID:** \`${run.id}\``,
    `- **Audit Type:** ${scanModeLabel}`,
    `- **Target:** \`${redactSecretsInText(targetLabel)}\``,
    `- **Completed At:** ${run.completed_at ?? run.created_at}`,
    `- **Effective Security Score:** **${scoreSummary.score}/100 (Grade ${scoreSummary.grade})**`,
    `- **Active Findings:** ${activeFindings.length} (${scoreSummary.severityCounts.critical} Critical, ${scoreSummary.severityCounts.high} High, ${scoreSummary.severityCounts.medium} Medium, ${scoreSummary.severityCounts.low} Low, ${scoreSummary.severityCounts.info} Info)`,
    `- **Resolved / False Positive:** ${triagedFindings.length}`,
    ``,
    `## Executive Summary`,
    ``,
    activeFindings.length === 0
      ? `No active open security findings remain in this audit run.`
      : `This audit identified **${activeFindings.length} active finding(s)** across **${scoreSummary.owaspBreakdown.length} OWASP Top 10:2025 category(ies)**. Prioritize Critical and High items first.`,
    ``,
  ];

  if (scoreSummary.owaspBreakdown.length > 0) {
    lines.push(
      `## OWASP Top 10:2025 Category Breakdown`,
      ``,
      `| Category | Active Findings | Highest Severity |`,
      `| --- | ---: | --- |`
    );
    for (const item of scoreSummary.owaspBreakdown) {
      lines.push(
        `| ${item.category} | ${item.count} | ${item.highestSeverity.toUpperCase()} |`
      );
    }
    lines.push(``);
  }

  lines.push(`## Active Findings (${activeFindings.length})`, ``);
  if (activeFindings.length === 0) {
    lines.push(`_No active findings._`, ``);
  } else {
    for (const [index, finding] of activeFindings.entries()) {
      const ev = readEvidence(finding);
      const triageStatus = normalizeFindingTriageStatus(finding.status);
      const tools =
        ev.corroboratedBy && ev.corroboratedBy.length > 0
          ? ev.corroboratedBy.join(", ")
          : ev.tool ?? "koshik";

      lines.push(
        `### ${index + 1}. [${finding.severity.toUpperCase()}] ${redactSecretsInText(finding.title)}`,
        `- **Status:** \`${triageStatus}\``,
        `- **Location:** \`${redactSecretsInText(finding.file_path)}:${finding.line_start}\``,
        `- **Rule ID:** \`${finding.rule_id}\`${finding.owasp_category ? ` · **OWASP:** \`${finding.owasp_category}\`` : ""}${ev.cweId ? ` · **CWE:** \`${ev.cweId}\`` : ""}`,
        `- **Detected By:** ${tools}`
      );
      if (ev.description) {
        lines.push(`- **Details:** ${redactSecretsInText(ev.description)}`);
      }
      if (ev.maskedSnippet) {
        lines.push(
          `- **Evidence (Redacted):** \`${redactSecretsInText(ev.maskedSnippet)}\``
        );
      }
      if (ev.remediationSummary) {
        lines.push(
          `- **Recommended Fix:** ${redactSecretsInText(ev.remediationSummary)}`
        );
      }
      lines.push(``);
    }
  }

  if (triagedFindings.length > 0) {
    lines.push(`## Triaged / Closed Findings (${triagedFindings.length})`, ``);
    for (const finding of triagedFindings) {
      lines.push(
        `- [${finding.severity.toUpperCase()}] \`${normalizeFindingTriageStatus(finding.status)}\` — ${redactSecretsInText(finding.title)} (\`${finding.file_path}:${finding.line_start}\`)`
      );
    }
    lines.push(``);
  }

  lines.push(
    `## Coverage & Compliance Notice`,
    ``,
    `Automated passive HTTP posture inspection and static analysis provide technical evidence supporting controls (such as OWASP Top 10:2025, ISO/IEC 27001:2022, and GDPR Art. 32). A clean scan does not constitute formal compliance certification or replace manual security architecture reviews.`,
    ``
  );

  return lines.join("\n");
}

function severityToSarifLevel(
  severity: SeverityLevel
): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function severityToCvssNumeric(severity: SeverityLevel): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.5";
    case "low":
      return "3.1";
    case "info":
    default:
      return "1.0";
  }
}

/**
 * Generates an OASIS SARIF 2.1.0 report compatible with GitHub Code Scanning
 * and CI/CD SARIF consumers. Resolved/false-positive findings carry SARIF
 * external suppression metadata and secrets remain strictly redacted.
 */
export function formatSarifExport(
  run: ScanRunRecord,
  findings: readonly ScanFindingRecord[]
): Record<string, unknown> {
  const ruleIndexMap = new Map<string, number>();
  const rules: Array<Record<string, unknown>> = [];

  for (const finding of findings) {
    if (ruleIndexMap.has(finding.rule_id)) continue;
    const ev = readEvidence(finding);
    const tags: string[] = ["security"];
    if (finding.owasp_category) tags.push(finding.owasp_category);
    if (ev.cweId) tags.push(ev.cweId);

    ruleIndexMap.set(finding.rule_id, rules.length);
    rules.push({
      id: finding.rule_id,
      name: finding.rule_id,
      shortDescription: {
        text: redactSecretsInText(finding.title),
      },
      fullDescription: {
        text: redactSecretsInText(ev.description ?? finding.title),
      },
      help: {
        text: redactSecretsInText(
          ev.remediationSummary ?? "Apply defensive remediation and verify."
        ),
      },
      defaultConfiguration: {
        level: severityToSarifLevel(finding.severity),
      },
      properties: {
        tags,
        "security-severity": severityToCvssNumeric(finding.severity),
      },
    });
  }

  const results = findings.map((finding) => {
    const ev = readEvidence(finding);
    const triage = normalizeFindingTriageStatus(finding.status);
    const isSuppressed = triage === "resolved" || triage === "false_positive";

    const physicalLocation: Record<string, unknown> = {
      artifactLocation: {
        uri: redactSecretsInText(finding.file_path),
      },
      region: {
        startLine: Math.max(1, finding.line_start),
        ...(ev.maskedSnippet
          ? {
              snippet: {
                text: redactSecretsInText(ev.maskedSnippet),
              },
            }
          : {}),
      },
    };

    return {
      ruleId: finding.rule_id,
      ruleIndex: ruleIndexMap.get(finding.rule_id) ?? 0,
      kind: "fail",
      level: severityToSarifLevel(finding.severity),
      message: {
        text: redactSecretsInText(ev.description || finding.title),
      },
      locations: [{ physicalLocation }],
      partialFingerprints: {
        koshikFindingId: finding.id,
        scanRunId: run.id,
      },
      ...(isSuppressed
        ? {
            suppressions: [
              {
                kind: "external",
                status: "accepted",
                justification: `Triaged in Koshik as ${triage}`,
              },
            ],
          }
        : {}),
    };
  });

  return {
    $schema:
      "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Koshik",
            semanticVersion: "1.0.0",
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: run.status === "completed",
            endTimeUtc: run.completed_at ?? run.created_at,
          },
        ],
        results,
      },
    ],
  };
}

/**
 * Generates a structured JSON export payload with schema version and recalculated
 * effective security score.
 */
export function formatJsonExport(
  run: ScanRunRecord,
  findings: readonly ScanFindingRecord[],
  targetLabel: string
): Record<string, unknown> {
  const scoreSummary = computeScoreFromFindingRecords(findings);
  return {
    schemaVersion: "koshik.report.v1",
    exportedAtIso: new Date().toISOString(),
    target: redactSecretsInText(targetLabel),
    scanRun: {
      id: run.id,
      targetType: run.target_type,
      targetId: run.target_id,
      status: run.status,
      effectiveScore: scoreSummary.score,
      grade: scoreSummary.grade,
      createdAt: run.created_at,
      completedAt: run.completed_at,
    },
    scoreSummary,
    findings: findings.map((f) => {
      const ev = readEvidence(f);
      return {
        id: f.id,
        severity: f.severity,
        status: normalizeFindingTriageStatus(f.status),
        owasp2025: f.owasp_category,
        ruleId: f.rule_id,
        filePath: redactSecretsInText(f.file_path),
        lineStart: f.line_start,
        title: redactSecretsInText(f.title),
        tool: ev.tool ?? null,
        corroboratedBy: ev.corroboratedBy ?? [],
        cweId: ev.cweId ?? null,
        description: ev.description
          ? redactSecretsInText(ev.description)
          : null,
        maskedSnippet: ev.maskedSnippet
          ? redactSecretsInText(ev.maskedSnippet)
          : null,
        remediationSummary: ev.remediationSummary
          ? redactSecretsInText(ev.remediationSummary)
          : null,
      };
    }),
  };
}
