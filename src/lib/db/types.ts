import type {
  Owasp2025Category,
  SeverityLevel,
  VerificationMethod,
} from "../types/security";

export type DomainVerificationStatus =
  | "pending"
  | "verified"
  | "failed"
  | "expired";

export interface VerifiedDomainRecord {
  id: string;
  user_id: string;
  domain: string;
  method: VerificationMethod;
  token: string;
  status: DomainVerificationStatus;
  verified_at: string | null;
  expires_at: string;
  created_at: string;
}

export type RepoProvider = "github" | "local";
export type RepoPermissionLevel = "admin" | "push" | "local-owner";

export interface ConnectedRepoRecord {
  id: string;
  user_id: string;
  provider: RepoProvider;
  repo_full_name_or_path: string;
  default_branch: string;
  permission_level: RepoPermissionLevel;
  verified_at: string;
  created_at: string;
}

export type ScanTargetType = "domain" | "repo";
export type ScanRunStatus = "queued" | "running" | "completed" | "failed";

export interface ScanRunRecord {
  id: string;
  user_id: string;
  target_type: ScanTargetType;
  target_id: string;
  status: ScanRunStatus;
  score: number | null;
  summary_json: Record<string, unknown>;
  created_at: string;
  completed_at: string | null;
}

export type FindingTriageStatus =
  | "open"
  | "in_progress"
  | "resolved"
  | "false_positive";

export type FindingRecordStatus =
  | FindingTriageStatus
  | "candidate"
  | "confirmed"
  | "disputed"
  | "refuted";

export function normalizeFindingTriageStatus(
  status: FindingRecordStatus
): FindingTriageStatus {
  switch (status) {
    case "resolved":
      return "resolved";
    case "false_positive":
    case "refuted":
      return "false_positive";
    case "in_progress":
    case "disputed":
      return "in_progress";
    case "open":
    case "candidate":
    case "confirmed":
    default:
      return "open";
  }
}

export function isFindingActiveForScore(status: FindingRecordStatus): boolean {
  const normalized = normalizeFindingTriageStatus(status);
  return normalized !== "resolved" && normalized !== "false_positive";
}

export interface ScanFindingRecord {
  id: string;
  scan_run_id: string;
  severity: SeverityLevel;
  owasp_category: Owasp2025Category | null;
  rule_id: string;
  file_path: string;
  line_start: number;
  title: string;
  evidence_json: Record<string, unknown>;
  status: FindingRecordStatus;
}

export type PatchProposalStatus =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "pr_opened";

export interface PatchProposalRecord {
  id: string;
  finding_id: string;
  diff_text: string;
  approved_by_user: boolean;
  pr_url: string | null;
  status: PatchProposalStatus;
  created_at: string;
}

export interface KoshikDatabaseSnapshot {
  verified_domains: VerifiedDomainRecord[];
  connected_repos: ConnectedRepoRecord[];
  scan_runs: ScanRunRecord[];
  scan_findings: ScanFindingRecord[];
  patch_proposals: PatchProposalRecord[];
}
