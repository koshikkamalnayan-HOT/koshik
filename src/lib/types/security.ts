/**
 * Shared canonical defensive security types used across Koshik modules.
 *
 * Phase 1 establishes strict type boundaries for ownership verification,
 * passive URL inspection, static SARIF normalization, approval-gated autofix,
 * and rule-based/optional-AI remediation enrichment.
 */

export type SeverityLevel = "critical" | "high" | "medium" | "low" | "info";

/**
 * OWASP Top 10:2025 categories (8th edition, November 2025).
 * Always retain the `:2025` suffix because A03 and A10 changed from 2021.
 */
export type Owasp2025Category =
  | "A01:2025" // Broken Access Control (includes SSRF, BOLA, BFLA)
  | "A02:2025" // Security Misconfiguration
  | "A03:2025" // Software Supply Chain Failures
  | "A04:2025" // Cryptographic Failures
  | "A05:2025" // Injection
  | "A06:2025" // Insecure Design
  | "A07:2025" // Authentication Failures
  | "A08:2025" // Software or Data Integrity Failures
  | "A09:2025" // Security Logging and Alerting Failures
  | "A10:2025"; // Mishandling of Exceptional Conditions

export type VerificationMethod = "dns-txt" | "html-meta" | "well-known";

export interface OwnershipChallenge {
  domain: string;
  method: VerificationMethod;
  token: string;
  recordName: string;
  expectedValue: string;
  expiresAtIso: string;
}

export interface VerificationResult {
  verified: boolean;
  domain: string;
  method: VerificationMethod;
  checkedAtIso: string;
  reason?: string;
}

export type SecurityToolName =
  | "opengrep"
  | "semgrep"
  | "gitleaks"
  | "osv-scanner"
  | "trivy"
  | "passive-url"
  | "rls-static"
  | "koshik-builtin";

export interface NormalizedFinding {
  id: string;
  tool: SecurityToolName;
  ruleId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  owasp2025?: Owasp2025Category;
  cweId?: string;
  location: {
    file: string;
    startLine: number;
    endLine?: number;
  };
  verificationStatus: "candidate" | "confirmed" | "disputed" | "refuted";
  remediationSummary?: string;
  corroboratedBy?: string[];
  maskedSnippet?: string;
}

export type ScannerHealthState = "OK" | "BROKEN" | "MISS";

export interface ScannerInventoryEntry {
  scanner: "semgrep" | "gitleaks" | "osv-scanner" | "trivy";
  state: ScannerHealthState;
  version?: string;
  detail: string;
}

export interface PatchProposal {
  proposalId: string;
  findingId: string;
  repository: string;
  targetBranch: string;
  filePath: string;
  unifiedDiff: string;
  rationale: string;
  requiresApproval: true;
  approved: boolean;
  approvedBy?: string;
  approvedAtIso?: string;
}
