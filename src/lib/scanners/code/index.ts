import path from "node:path";
import type {
  NormalizedFinding,
  Owasp2025Category,
  SeverityLevel,
} from "../../types/security";

export type SupportedCodeScanner =
  | "opengrep"
  | "semgrep"
  | "gitleaks"
  | "osv-scanner"
  | "trivy";

/**
 * Mandatory safety & privacy flags enforced across all local free-stack CLI runners
 * (Opengrep, Semgrep CE, Gitleaks, OSV-Scanner, Trivy >= 0.70).
 */
export const SCANNER_SAFETY_FLAGS: Record<SupportedCodeScanner, readonly string[]> =
  {
    opengrep: ["scan", "--metrics=off", "--sarif"],
    semgrep: ["--metrics=off", "--sarif"],
    gitleaks: ["--redact", "-f", "sarif"],
    "osv-scanner": ["--format", "sarif"],
    trivy: ["--format", "sarif"],
  };

export type SarifLevel = "none" | "note" | "warning" | "error";

export interface SarifRuleDescriptor {
  id: string;
  name?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  defaultConfiguration?: { level?: SarifLevel };
  properties?: {
    tags?: string[];
    "security-severity"?: string | number;
    cwe?: string[];
  };
}

export interface SarifLocation {
  physicalLocation?: {
    artifactLocation?: { uri?: string };
    region?: {
      startLine?: number;
      endLine?: number;
      snippet?: { text?: string };
    };
  };
}

export interface SarifResult {
  ruleId?: string;
  ruleIndex?: number;
  kind?: "notApplicable" | "pass" | "fail" | "review" | "open" | "informational";
  level?: SarifLevel;
  message?: { text?: string };
  locations?: SarifLocation[];
  properties?: {
    "security-severity"?: string | number;
  };
}

export interface SarifRun {
  tool?: {
    driver?: {
      name?: string;
      version?: string;
      rules?: SarifRuleDescriptor[];
    };
  };
  results?: SarifResult[];
}

export interface SarifLog210 {
  version: "2.1.0";
  runs: SarifRun[];
}

/**
 * Redacts raw credential values down to a safe short prefix + `[REDACTED]`.
 */
export function maskSensitiveValue(rawValue: string): string {
  const trimmed = rawValue.trim();
  if (!trimmed) return "[REDACTED]";
  const prefix = trimmed.slice(0, Math.min(8, trimmed.length));
  return `${prefix}…[REDACTED]`;
}

/**
 * Normalizes a SARIF artifact URI to a workspace-relative POSIX file path.
 */
export function normalizeSarifUri(
  rawUri: string | undefined,
  workspaceRoot?: string
): string {
  if (!rawUri) return "unknown";
  let cleaned = rawUri.trim();
  if (cleaned.startsWith("file:///")) {
    cleaned = decodeURIComponent(cleaned.slice("file:///".length));
    // Handle Windows /C:/... vs POSIX /home/...
    if (!/^[a-zA-Z]:\//.test(cleaned) && !cleaned.startsWith("/")) {
      cleaned = `/${cleaned}`;
    }
  } else if (cleaned.startsWith("file://")) {
    cleaned = decodeURIComponent(cleaned.slice("file://".length));
  }

  if (workspaceRoot) {
    const normalizedRoot = path.resolve(workspaceRoot).replace(/\\/g, "/");
    const candidate = cleaned.replace(/\\/g, "/");
    if (candidate.toLowerCase().startsWith(`${normalizedRoot.toLowerCase()}/`)) {
      cleaned = candidate.slice(normalizedRoot.length + 1);
    }
  }

  return cleaned.replace(/\\/g, "/").replace(/^\.\//, "") || "unknown";
}

/**
 * Resolves SARIF 2.1.0 effective level per section 3.27.10:
 * 1) non-"fail" kind -> "none"
 * 2) explicit result.level
 * 3) rule.defaultConfiguration.level (via ruleIndex or ruleId lookup)
 * 4) SARIF default "warning"
 */
export function resolveSarifLevel(
  result: SarifResult,
  run: SarifRun
): SarifLevel {
  const kind = result.kind ?? "fail";
  if (kind !== "fail") {
    return "none";
  }

  if (result.level) {
    return result.level;
  }

  const rules = run.tool?.driver?.rules ?? [];
  const indexedRule =
    typeof result.ruleIndex === "number" && result.ruleIndex >= 0
      ? rules[result.ruleIndex]
      : undefined;
  const matchedRule =
    indexedRule ?? rules.find((rule) => rule.id === result.ruleId);

  return matchedRule?.defaultConfiguration?.level ?? "warning";
}

function mapSarifSeverity(
  level: SarifLevel,
  securitySeverityRaw?: string | number
): SeverityLevel {
  const numeric =
    typeof securitySeverityRaw === "number"
      ? securitySeverityRaw
      : typeof securitySeverityRaw === "string"
        ? Number.parseFloat(securitySeverityRaw)
        : Number.NaN;

  if (!Number.isNaN(numeric)) {
    if (numeric >= 9.0) return "critical";
    if (numeric >= 7.0) return "high";
    if (numeric >= 4.0) return "medium";
    if (numeric > 0) return "low";
  }

  switch (level) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    case "note":
      return "low";
    case "none":
    default:
      return "info";
  }
}

function inferCweFromRule(rule?: SarifRuleDescriptor): string | undefined {
  const direct = rule?.properties?.cwe?.[0];
  if (direct) return direct;
  const tags = rule?.properties?.tags ?? [];
  for (const tag of tags) {
    const match = /CWE-(\d+)/i.exec(tag);
    if (match) return `CWE-${match[1]}`;
  }
  return undefined;
}

function inferOwasp2025FromContext(
  tool: SupportedCodeScanner,
  ruleId: string,
  tags: readonly string[] = []
): Owasp2025Category {
  if (tool === "osv-scanner") return "A03:2025";
  if (tool === "gitleaks") return "A02:2025";

  const combined = `${ruleId} ${tags.join(" ")}`.toLowerCase();
  if (/sql|xss|injection|exec|command|eval|xss|template/.test(combined)) {
    return "A05:2025";
  }
  if (/ssrf|idor|access|authz|rls|permission|traversal/.test(combined)) {
    return "A01:2025";
  }
  if (/crypto|tls|ssl|cipher|hash|md5|sha1|random|key/.test(combined)) {
    return "A04:2025";
  }
  if (/jwt|session|auth|password|login|token/.test(combined)) {
    return "A07:2025";
  }
  if (/cve|ghsa|osv|supply|dependency|package/.test(combined)) {
    return "A03:2025";
  }
  return "A02:2025";
}

/**
 * Normalizes a SARIF 2.1.0 document from Semgrep CE, Gitleaks, OSV-Scanner, or
 * Trivy into Koshik's unified defensive finding format for Phase 4 triage.
 */
export function normalizeSarifToFindings(
  sarif: SarifLog210,
  tool: SupportedCodeScanner,
  workspaceRoot?: string
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  for (const run of sarif.runs ?? []) {
    const rules = run.tool?.driver?.rules ?? [];

    for (const [index, result] of (run.results ?? []).entries()) {
      const level = resolveSarifLevel(result, run);
      if (level === "none") {
        continue;
      }

      const rule =
        (typeof result.ruleIndex === "number"
          ? rules[result.ruleIndex]
          : undefined) ?? rules.find((entry) => entry.id === result.ruleId);

      const physical = result.locations?.[0]?.physicalLocation;
      const file = normalizeSarifUri(
        physical?.artifactLocation?.uri,
        workspaceRoot
      );
      const startLine = physical?.region?.startLine ?? 1;
      const endLine = physical?.region?.endLine;
      const ruleId = result.ruleId ?? rule?.id ?? "unknown-rule";
      const securitySeverity =
        result.properties?.["security-severity"] ??
        rule?.properties?.["security-severity"];
      const tags = rule?.properties?.tags ?? [];
      const cweId = inferCweFromRule(rule);
      const owasp2025 = inferOwasp2025FromContext(tool, ruleId, tags);

      const rawSnippet = physical?.region?.snippet?.text;
      const maskedSnippet =
        tool === "gitleaks" && rawSnippet
          ? maskSensitiveValue(rawSnippet)
          : rawSnippet?.slice(0, 180);

      findings.push({
        id: `${tool}:${ruleId}:${file}:${startLine}:${index}`,
        tool,
        ruleId,
        title: rule?.shortDescription?.text ?? rule?.name ?? ruleId,
        description: result.message?.text ?? "Static analysis candidate finding.",
        severity: mapSarifSeverity(level, securitySeverity),
        owasp2025,
        ...(cweId ? { cweId } : {}),
        location: {
          file,
          startLine,
          ...(endLine !== undefined ? { endLine } : {}),
        },
        verificationStatus: "candidate",
        ...(maskedSnippet ? { maskedSnippet } : {}),
      });
    }
  }

  return findings;
}
