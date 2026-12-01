import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  computeScoreFromFindingRecords,
  scoreToGrade,
  type OwaspCategoryBreakdown,
  type SecurityGrade,
  type SecurityScoreSummary,
} from "../scanners/score";
import type {
  Owasp2025Category,
  SeverityLevel,
  VerificationMethod,
} from "../types/security";
import {
  isFindingActiveForScore,
  type ConnectedRepoRecord,
  type DomainVerificationStatus,
  type FindingTriageStatus,
  type KoshikDatabaseSnapshot,
  type PatchProposalRecord,
  type RepoPermissionLevel,
  type RepoProvider,
  type ScanFindingRecord,
  type ScanRunRecord,
  type VerifiedDomainRecord,
} from "./types";

export const DEFAULT_LOCAL_USER_ID = "00000000-0000-4000-8000-000000000001";

export type StorageBackendMode = "supabase" | "local-json";

export interface UpsertDomainChallengeInput {
  user_id: string;
  domain: string;
  method: VerificationMethod;
  token: string;
  expires_at: string;
}

export interface UpdateDomainVerificationInput {
  method: VerificationMethod;
  status: DomainVerificationStatus;
  verified_at: string | null;
  expires_at?: string;
}

export interface UpdateScanRunInput {
  status?: ScanRunRecord["status"];
  score?: number | null;
  summary_json?: Record<string, unknown>;
  completed_at?: string | null;
}

export interface UpsertConnectedRepoInput {
  user_id: string;
  provider: RepoProvider;
  repo_full_name_or_path: string;
  default_branch: string;
  permission_level: RepoPermissionLevel;
}

export interface FindingTriageResult {
  finding: ScanFindingRecord;
  scanRun: ScanRunRecord;
  scoreSummary: SecurityScoreSummary;
}

export interface DashboardScorePoint {
  scanId: string;
  targetLabel: string;
  targetType: ScanRunRecord["target_type"];
  score: number;
  createdAt: string;
}

export interface DashboardScanRow {
  id: string;
  target_type: ScanRunRecord["target_type"];
  target_id: string;
  targetLabel: string;
  status: ScanRunRecord["status"];
  score: number | null;
  created_at: string;
  completed_at: string | null;
  openFindingsCount: number;
  totalFindingsCount: number;
}

export interface DashboardSummaryData {
  storageMode: StorageBackendMode;
  verifiedDomainsCount: number;
  totalDomainsCount: number;
  connectedReposCount: number;
  totalScansCount: number;
  completedScansCount: number;
  latestAverageScore: number | null;
  latestGrade: SecurityGrade | null;
  openCriticalHighCount: number;
  openFindingsBySeverity: Record<SeverityLevel, number>;
  owaspDistribution: OwaspCategoryBreakdown[];
  scoreTrend: DashboardScorePoint[];
  recentScans: DashboardScanRow[];
}

export interface KoshikStore {
  readonly mode: StorageBackendMode;
  upsertDomainChallenge(
    input: UpsertDomainChallengeInput
  ): Promise<VerifiedDomainRecord>;
  listDomains(userId: string): Promise<VerifiedDomainRecord[]>;
  getDomainById(
    id: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null>;
  getDomainByName(
    domain: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null>;
  updateDomainVerification(
    id: string,
    userId: string,
    update: UpdateDomainVerificationInput
  ): Promise<VerifiedDomainRecord | null>;
  upsertConnectedRepo(
    input: UpsertConnectedRepoInput
  ): Promise<ConnectedRepoRecord>;
  listConnectedRepos(userId: string): Promise<ConnectedRepoRecord[]>;
  getConnectedRepoById(
    id: string,
    userId: string
  ): Promise<ConnectedRepoRecord | null>;
  createScanRun(
    run: Omit<ScanRunRecord, "id" | "created_at">
  ): Promise<ScanRunRecord>;
  getScanRunById(id: string, userId: string): Promise<ScanRunRecord | null>;
  updateScanRun(
    id: string,
    userId: string,
    update: UpdateScanRunInput
  ): Promise<ScanRunRecord | null>;
  listScanRuns(userId: string): Promise<ScanRunRecord[]>;
  insertFindings(
    findings: Omit<ScanFindingRecord, "id">[]
  ): Promise<ScanFindingRecord[]>;
  listFindingsByRunId(
    scanRunId: string,
    userId: string
  ): Promise<ScanFindingRecord[]>;
  updateFindingStatus(
    userId: string,
    findingId: string,
    status: FindingTriageStatus
  ): Promise<FindingTriageResult | null>;
  getDashboardSummary(userId: string): Promise<DashboardSummaryData>;
  createPatchProposal(
    proposal: Omit<PatchProposalRecord, "id" | "created_at">
  ): Promise<PatchProposalRecord>;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const VALID_TRIAGE_STATUSES = new Set<FindingTriageStatus>([
  "open",
  "in_progress",
  "resolved",
  "false_positive",
]);

function resolveRunTargetLabel(
  run: ScanRunRecord,
  domainMap: Map<string, string>,
  repoMap: Map<string, string>
): string {
  if (run.target_type === "domain") {
    return (
      domainMap.get(run.target_id) ??
      (typeof run.summary_json?.domain === "string"
        ? run.summary_json.domain
        : run.target_id)
    );
  }
  return (
    repoMap.get(run.target_id) ??
    (typeof run.summary_json?.repo === "string"
      ? run.summary_json.repo
      : run.target_id)
  );
}

function buildDashboardSummaryData(params: {
  storageMode: StorageBackendMode;
  domains: VerifiedDomainRecord[];
  repos: ConnectedRepoRecord[];
  runs: ScanRunRecord[];
  findingsByRunId: Map<string, ScanFindingRecord[]>;
}): DashboardSummaryData {
  const { storageMode, domains, repos, runs, findingsByRunId } = params;
  const domainMap = new Map(domains.map((d) => [d.id, d.domain]));
  const repoMap = new Map(
    repos.map((r) => [r.id, r.repo_full_name_or_path])
  );

  // Ordered newest -> oldest
  const sortedRuns = [...runs].sort((a, b) =>
    b.created_at.localeCompare(a.created_at)
  );

  const latestCompletedByAsset = new Map<string, ScanRunRecord>();
  for (const run of sortedRuns) {
    if (run.status === "completed" && run.score !== null) {
      const assetKey = `${run.target_type}:${run.target_id}`;
      if (!latestCompletedByAsset.has(assetKey)) {
        latestCompletedByAsset.set(assetKey, run);
      }
    }
  }

  const latestAssetRuns = Array.from(latestCompletedByAsset.values());
  const latestAverageScore =
    latestAssetRuns.length > 0
      ? Math.round(
          latestAssetRuns.reduce((sum, run) => sum + (run.score ?? 0), 0) /
            latestAssetRuns.length
        )
      : null;

  const openFindingsBySeverity: Record<SeverityLevel, number> = {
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

  for (const run of latestAssetRuns) {
    const findings = findingsByRunId.get(run.id) ?? [];
    for (const finding of findings) {
      if (!isFindingActiveForScore(finding.status)) {
        continue;
      }
      openFindingsBySeverity[finding.severity] += 1;
      if (finding.owasp_category) {
        const existing = owaspMap.get(finding.owasp_category);
        if (!existing) {
          owaspMap.set(finding.owasp_category, {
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
  }

  const owaspDistribution: OwaspCategoryBreakdown[] = Array.from(
    owaspMap.entries()
  )
    .map(([category, info]) => ({
      category,
      count: info.count,
      highestSeverity: info.highestSeverity,
    }))
    .sort((a, b) => b.count - a.count || a.category.localeCompare(b.category));

  const scoreTrend: DashboardScorePoint[] = sortedRuns
    .filter((run) => run.status === "completed" && run.score !== null)
    .slice(0, 20)
    .reverse()
    .map((run) => ({
      scanId: run.id,
      targetLabel: resolveRunTargetLabel(run, domainMap, repoMap),
      targetType: run.target_type,
      score: run.score ?? 0,
      createdAt: run.completed_at ?? run.created_at,
    }));

  const recentScans: DashboardScanRow[] = sortedRuns.slice(0, 50).map((run) => {
    const runFindings = findingsByRunId.get(run.id) ?? [];
    const openFindingsCount = runFindings.filter((f) =>
      isFindingActiveForScore(f.status)
    ).length;
    return {
      id: run.id,
      target_type: run.target_type,
      target_id: run.target_id,
      targetLabel: resolveRunTargetLabel(run, domainMap, repoMap),
      status: run.status,
      score: run.score,
      created_at: run.created_at,
      completed_at: run.completed_at,
      openFindingsCount,
      totalFindingsCount: runFindings.length,
    };
  });

  return {
    storageMode,
    verifiedDomainsCount: domains.filter((d) => d.status === "verified").length,
    totalDomainsCount: domains.length,
    connectedReposCount: repos.length,
    totalScansCount: runs.length,
    completedScansCount: runs.filter(
      (r) => r.status === "completed" && r.score !== null
    ).length,
    latestAverageScore,
    latestGrade:
      latestAverageScore !== null ? scoreToGrade(latestAverageScore) : null,
    openCriticalHighCount:
      openFindingsBySeverity.critical + openFindingsBySeverity.high,
    openFindingsBySeverity,
    owaspDistribution,
    scoreTrend,
    recentScans,
  };
}

const EMPTY_SNAPSHOT: KoshikDatabaseSnapshot = {
  verified_domains: [],
  connected_repos: [],
  scan_runs: [],
  scan_findings: [],
  patch_proposals: [],
};

/**
 * Determines whether Supabase server credentials are configured.
 * Automatically falls back to the local gitignored JSON store when absent.
 */
export function resolveStorageMode(
  env: Record<string, string | undefined> = process.env
): StorageBackendMode {
  const url = env.NEXT_PUBLIC_SUPABASE_URL?.trim();
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY?.trim();
  if (url && serviceKey) {
    return "supabase";
  }
  return "local-json";
}

function getDefaultLocalStorePath(): string {
  return path.join(process.cwd(), ".koshik-data", "store.json");
}

/**
 * Local file-backed persistence used when Supabase env vars are absent.
 * Protected by an in-process write mutex and atomic temp-file renames.
 */
class LocalJsonKoshikStore implements KoshikStore {
  public readonly mode: StorageBackendMode = "local-json";
  private readonly filePath: string;
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  private async withWriteLock<T>(fn: () => Promise<T>): Promise<T> {
    const previous = this.writeQueue;
    let release!: () => void;
    this.writeQueue = new Promise<void>((resolve) => {
      release = resolve;
    });

    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async readSnapshot(): Promise<KoshikDatabaseSnapshot> {
    try {
      const raw = await fs.readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<KoshikDatabaseSnapshot>;
      return {
        verified_domains: Array.isArray(parsed.verified_domains)
          ? parsed.verified_domains
          : [],
        connected_repos: Array.isArray(parsed.connected_repos)
          ? parsed.connected_repos
          : [],
        scan_runs: Array.isArray(parsed.scan_runs) ? parsed.scan_runs : [],
        scan_findings: Array.isArray(parsed.scan_findings)
          ? parsed.scan_findings
          : [],
        patch_proposals: Array.isArray(parsed.patch_proposals)
          ? parsed.patch_proposals
          : [],
      };
    } catch (error) {
      const nodeError = error as NodeJS.ErrnoException;
      if (nodeError.code === "ENOENT") {
        return {
          verified_domains: [],
          connected_repos: [],
          scan_runs: [],
          scan_findings: [],
          patch_proposals: [],
        };
      }
      throw error;
    }
  }

  private async writeSnapshot(snapshot: KoshikDatabaseSnapshot): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fs.mkdir(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${crypto.randomUUID()}.tmp`;
    await fs.writeFile(
      tmpPath,
      JSON.stringify(snapshot ?? EMPTY_SNAPSHOT, null, 2),
      { encoding: "utf8", mode: 0o600 }
    );
    await fs.rename(tmpPath, this.filePath);
  }

  async upsertDomainChallenge(
    input: UpsertDomainChallengeInput
  ): Promise<VerifiedDomainRecord> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const nowIso = new Date().toISOString();
      const existingIndex = snapshot.verified_domains.findIndex(
        (entry) =>
          entry.user_id === input.user_id && entry.domain === input.domain
      );

      if (existingIndex >= 0) {
        const current = snapshot.verified_domains[existingIndex];
        const updated: VerifiedDomainRecord = {
          ...current,
          method: input.method,
          token: input.token,
          status: "pending",
          verified_at: null,
          expires_at: input.expires_at,
        };
        snapshot.verified_domains[existingIndex] = updated;
        await this.writeSnapshot(snapshot);
        return updated;
      }

      const created: VerifiedDomainRecord = {
        id: crypto.randomUUID(),
        user_id: input.user_id,
        domain: input.domain,
        method: input.method,
        token: input.token,
        status: "pending",
        verified_at: null,
        expires_at: input.expires_at,
        created_at: nowIso,
      };
      snapshot.verified_domains.unshift(created);
      await this.writeSnapshot(snapshot);
      return created;
    });
  }

  async listDomains(userId: string): Promise<VerifiedDomainRecord[]> {
    const snapshot = await this.readSnapshot();
    return snapshot.verified_domains
      .filter((entry) => entry.user_id === userId)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  async getDomainById(
    id: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null> {
    const snapshot = await this.readSnapshot();
    return (
      snapshot.verified_domains.find(
        (entry) => entry.id === id && entry.user_id === userId
      ) ?? null
    );
  }

  async getDomainByName(
    domain: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null> {
    const snapshot = await this.readSnapshot();
    return (
      snapshot.verified_domains.find(
        (entry) => entry.domain === domain && entry.user_id === userId
      ) ?? null
    );
  }

  async updateDomainVerification(
    id: string,
    userId: string,
    update: UpdateDomainVerificationInput
  ): Promise<VerifiedDomainRecord | null> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const index = snapshot.verified_domains.findIndex(
        (entry) => entry.id === id && entry.user_id === userId
      );
      if (index < 0) {
        return null;
      }
      const updated: VerifiedDomainRecord = {
        ...snapshot.verified_domains[index],
        method: update.method,
        status: update.status,
        verified_at: update.verified_at,
        ...(update.expires_at ? { expires_at: update.expires_at } : {}),
      };
      snapshot.verified_domains[index] = updated;
      await this.writeSnapshot(snapshot);
      return updated;
    });
  }

  async upsertConnectedRepo(
    input: UpsertConnectedRepoInput
  ): Promise<ConnectedRepoRecord> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const nowIso = new Date().toISOString();
      const index = snapshot.connected_repos.findIndex(
        (entry) =>
          entry.user_id === input.user_id &&
          entry.provider === input.provider &&
          entry.repo_full_name_or_path === input.repo_full_name_or_path
      );

      if (index >= 0) {
        const updated: ConnectedRepoRecord = {
          ...snapshot.connected_repos[index],
          default_branch: input.default_branch,
          permission_level: input.permission_level,
          verified_at: nowIso,
        };
        snapshot.connected_repos[index] = updated;
        await this.writeSnapshot(snapshot);
        return updated;
      }

      const created: ConnectedRepoRecord = {
        id: crypto.randomUUID(),
        user_id: input.user_id,
        provider: input.provider,
        repo_full_name_or_path: input.repo_full_name_or_path,
        default_branch: input.default_branch,
        permission_level: input.permission_level,
        verified_at: nowIso,
        created_at: nowIso,
      };
      snapshot.connected_repos.unshift(created);
      await this.writeSnapshot(snapshot);
      return created;
    });
  }

  async listConnectedRepos(userId: string): Promise<ConnectedRepoRecord[]> {
    const snapshot = await this.readSnapshot();
    return snapshot.connected_repos
      .filter((entry) => entry.user_id === userId)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  async getConnectedRepoById(
    id: string,
    userId: string
  ): Promise<ConnectedRepoRecord | null> {
    const snapshot = await this.readSnapshot();
    return (
      snapshot.connected_repos.find(
        (entry) => entry.id === id && entry.user_id === userId
      ) ?? null
    );
  }

  async createScanRun(
    run: Omit<ScanRunRecord, "id" | "created_at">
  ): Promise<ScanRunRecord> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const created: ScanRunRecord = {
        ...run,
        id: crypto.randomUUID(),
        created_at: new Date().toISOString(),
      };
      snapshot.scan_runs.unshift(created);
      await this.writeSnapshot(snapshot);
      return created;
    });
  }

  async getScanRunById(
    id: string,
    userId: string
  ): Promise<ScanRunRecord | null> {
    const snapshot = await this.readSnapshot();
    return (
      snapshot.scan_runs.find(
        (entry) => entry.id === id && entry.user_id === userId
      ) ?? null
    );
  }

  async updateScanRun(
    id: string,
    userId: string,
    update: UpdateScanRunInput
  ): Promise<ScanRunRecord | null> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const index = snapshot.scan_runs.findIndex(
        (entry) => entry.id === id && entry.user_id === userId
      );
      if (index < 0) {
        return null;
      }
      const updated: ScanRunRecord = {
        ...snapshot.scan_runs[index],
        ...update,
      };
      snapshot.scan_runs[index] = updated;
      await this.writeSnapshot(snapshot);
      return updated;
    });
  }

  async listScanRuns(userId: string): Promise<ScanRunRecord[]> {
    const snapshot = await this.readSnapshot();
    return snapshot.scan_runs
      .filter((entry) => entry.user_id === userId)
      .sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  async insertFindings(
    findings: Omit<ScanFindingRecord, "id">[]
  ): Promise<ScanFindingRecord[]> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const created = findings.map((item) => ({
        ...item,
        id: crypto.randomUUID(),
      }));
      snapshot.scan_findings.push(...created);
      await this.writeSnapshot(snapshot);
      return created;
    });
  }

  async listFindingsByRunId(
    scanRunId: string,
    userId: string
  ): Promise<ScanFindingRecord[]> {
    const snapshot = await this.readSnapshot();
    const ownsRun = snapshot.scan_runs.some(
      (run) => run.id === scanRunId && run.user_id === userId
    );
    if (!ownsRun) {
      return [];
    }
    return snapshot.scan_findings.filter(
      (finding) => finding.scan_run_id === scanRunId
    );
  }

  async updateFindingStatus(
    userId: string,
    findingId: string,
    status: FindingTriageStatus
  ): Promise<FindingTriageResult | null> {
    if (!VALID_TRIAGE_STATUSES.has(status)) {
      throw new Error(`Invalid finding triage status: ${status}`);
    }

    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const findingIndex = snapshot.scan_findings.findIndex(
        (item) => item.id === findingId
      );
      if (findingIndex < 0) {
        return null;
      }

      const targetFinding = snapshot.scan_findings[findingIndex];
      const runIndex = snapshot.scan_runs.findIndex(
        (run) => run.id === targetFinding.scan_run_id && run.user_id === userId
      );
      if (runIndex < 0) {
        return null;
      }

      const updatedFinding: ScanFindingRecord = {
        ...targetFinding,
        status,
      };
      snapshot.scan_findings[findingIndex] = updatedFinding;

      const runFindings = snapshot.scan_findings.filter(
        (f) => f.scan_run_id === targetFinding.scan_run_id
      );
      const scoreSummary = computeScoreFromFindingRecords(runFindings);
      const currentRun = snapshot.scan_runs[runIndex];
      const updatedRun: ScanRunRecord = {
        ...currentRun,
        score: scoreSummary.score,
        summary_json: {
          ...currentRun.summary_json,
          scoreSummary,
        },
      };
      snapshot.scan_runs[runIndex] = updatedRun;

      await this.writeSnapshot(snapshot);
      return {
        finding: updatedFinding,
        scanRun: updatedRun,
        scoreSummary,
      };
    });
  }

  async getDashboardSummary(userId: string): Promise<DashboardSummaryData> {
    const snapshot = await this.readSnapshot();
    const domains = snapshot.verified_domains.filter(
      (entry) => entry.user_id === userId
    );
    const repos = snapshot.connected_repos.filter(
      (entry) => entry.user_id === userId
    );
    const runs = snapshot.scan_runs.filter((entry) => entry.user_id === userId);
    const runIdSet = new Set(runs.map((r) => r.id));

    const findingsByRunId = new Map<string, ScanFindingRecord[]>();
    for (const finding of snapshot.scan_findings) {
      if (!runIdSet.has(finding.scan_run_id)) continue;
      const list = findingsByRunId.get(finding.scan_run_id) ?? [];
      list.push(finding);
      findingsByRunId.set(finding.scan_run_id, list);
    }

    return buildDashboardSummaryData({
      storageMode: this.mode,
      domains,
      repos,
      runs,
      findingsByRunId,
    });
  }

  async createPatchProposal(
    proposal: Omit<PatchProposalRecord, "id" | "created_at">
  ): Promise<PatchProposalRecord> {
    return this.withWriteLock(async () => {
      const snapshot = await this.readSnapshot();
      const created: PatchProposalRecord = {
        ...proposal,
        id: crypto.randomUUID(),
        created_at: new Date().toISOString(),
      };
      snapshot.patch_proposals.unshift(created);
      await this.writeSnapshot(snapshot);
      return created;
    });
  }
}

/**
 * Supabase REST (PostgREST) persistence adapter used when `NEXT_PUBLIC_SUPABASE_URL`
 * and `SUPABASE_SERVICE_ROLE_KEY` are configured on the server.
 */
class SupabaseKoshikStore implements KoshikStore {
  public readonly mode: StorageBackendMode = "supabase";
  private readonly baseUrl: string;
  private readonly serviceRoleKey: string;

  constructor(supabaseUrl: string, serviceRoleKey: string) {
    const parsed = new URL(supabaseUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Invalid NEXT_PUBLIC_SUPABASE_URL protocol.");
    }
    this.baseUrl = parsed.toString().replace(/\/+$/, "");
    this.serviceRoleKey = serviceRoleKey;
  }

  private async request<T>(
    table: string,
    init: {
      method: "GET" | "POST" | "PATCH";
      query?: Record<string, string>;
      body?: unknown;
      prefer?: string;
    }
  ): Promise<T> {
    const url = new URL(`${this.baseUrl}/rest/v1/${table}`);
    if (init.query) {
      for (const [key, value] of Object.entries(init.query)) {
        url.searchParams.set(key, value);
      }
    }

    const headers: Record<string, string> = {
      apikey: this.serviceRoleKey,
      Authorization: `Bearer ${this.serviceRoleKey}`,
      "Content-Type": "application/json",
    };
    if (init.prefer) {
      headers.Prefer = init.prefer;
    }

    const response = await fetch(url.toString(), {
      method: init.method,
      headers,
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      cache: "no-store",
    });

    if (!response.ok) {
      const detail = await response.text().catch(() => "");
      throw new Error(
        `Supabase request failed (${response.status} on ${table}): ${detail.slice(0, 200)}`
      );
    }

    return (await response.json()) as T;
  }

  async upsertDomainChallenge(
    input: UpsertDomainChallengeInput
  ): Promise<VerifiedDomainRecord> {
    const rows = await this.request<VerifiedDomainRecord[]>("verified_domains", {
      method: "POST",
      query: { on_conflict: "user_id,domain" },
      prefer: "resolution=merge-duplicates,return=representation",
      body: {
        user_id: input.user_id,
        domain: input.domain,
        method: input.method,
        token: input.token,
        status: "pending",
        verified_at: null,
        expires_at: input.expires_at,
      },
    });
    return rows[0];
  }

  async listDomains(userId: string): Promise<VerifiedDomainRecord[]> {
    return this.request<VerifiedDomainRecord[]>("verified_domains", {
      method: "GET",
      query: {
        user_id: `eq.${userId}`,
        order: "created_at.desc",
      },
    });
  }

  async getDomainById(
    id: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null> {
    const rows = await this.request<VerifiedDomainRecord[]>("verified_domains", {
      method: "GET",
      query: {
        id: `eq.${id}`,
        user_id: `eq.${userId}`,
        limit: "1",
      },
    });
    return rows[0] ?? null;
  }

  async getDomainByName(
    domain: string,
    userId: string
  ): Promise<VerifiedDomainRecord | null> {
    const rows = await this.request<VerifiedDomainRecord[]>("verified_domains", {
      method: "GET",
      query: {
        domain: `eq.${domain}`,
        user_id: `eq.${userId}`,
        limit: "1",
      },
    });
    return rows[0] ?? null;
  }

  async updateDomainVerification(
    id: string,
    userId: string,
    update: UpdateDomainVerificationInput
  ): Promise<VerifiedDomainRecord | null> {
    const rows = await this.request<VerifiedDomainRecord[]>("verified_domains", {
      method: "PATCH",
      query: {
        id: `eq.${id}`,
        user_id: `eq.${userId}`,
      },
      prefer: "return=representation",
      body: update,
    });
    return rows[0] ?? null;
  }

  async upsertConnectedRepo(
    input: UpsertConnectedRepoInput
  ): Promise<ConnectedRepoRecord> {
    const rows = await this.request<ConnectedRepoRecord[]>("connected_repos", {
      method: "POST",
      query: { on_conflict: "user_id,provider,repo_full_name_or_path" },
      prefer: "resolution=merge-duplicates,return=representation",
      body: {
        ...input,
        verified_at: new Date().toISOString(),
      },
    });
    return rows[0];
  }

  async listConnectedRepos(userId: string): Promise<ConnectedRepoRecord[]> {
    return this.request<ConnectedRepoRecord[]>("connected_repos", {
      method: "GET",
      query: {
        user_id: `eq.${userId}`,
        order: "created_at.desc",
      },
    });
  }

  async getConnectedRepoById(
    id: string,
    userId: string
  ): Promise<ConnectedRepoRecord | null> {
    const rows = await this.request<ConnectedRepoRecord[]>("connected_repos", {
      method: "GET",
      query: {
        id: `eq.${id}`,
        user_id: `eq.${userId}`,
        limit: "1",
      },
    });
    return rows[0] ?? null;
  }

  async createScanRun(
    run: Omit<ScanRunRecord, "id" | "created_at">
  ): Promise<ScanRunRecord> {
    const rows = await this.request<ScanRunRecord[]>("scan_runs", {
      method: "POST",
      prefer: "return=representation",
      body: run,
    });
    return rows[0];
  }

  async getScanRunById(
    id: string,
    userId: string
  ): Promise<ScanRunRecord | null> {
    const rows = await this.request<ScanRunRecord[]>("scan_runs", {
      method: "GET",
      query: {
        id: `eq.${id}`,
        user_id: `eq.${userId}`,
        limit: "1",
      },
    });
    return rows[0] ?? null;
  }

  async updateScanRun(
    id: string,
    userId: string,
    update: UpdateScanRunInput
  ): Promise<ScanRunRecord | null> {
    const rows = await this.request<ScanRunRecord[]>("scan_runs", {
      method: "PATCH",
      query: {
        id: `eq.${id}`,
        user_id: `eq.${userId}`,
      },
      prefer: "return=representation",
      body: update,
    });
    return rows[0] ?? null;
  }

  async listScanRuns(userId: string): Promise<ScanRunRecord[]> {
    return this.request<ScanRunRecord[]>("scan_runs", {
      method: "GET",
      query: {
        user_id: `eq.${userId}`,
        order: "created_at.desc",
      },
    });
  }

  async insertFindings(
    findings: Omit<ScanFindingRecord, "id">[]
  ): Promise<ScanFindingRecord[]> {
    if (findings.length === 0) return [];
    return this.request<ScanFindingRecord[]>("scan_findings", {
      method: "POST",
      prefer: "return=representation",
      body: findings,
    });
  }

  async listFindingsByRunId(
    scanRunId: string,
    userId: string
  ): Promise<ScanFindingRecord[]> {
    const run = await this.getScanRunById(scanRunId, userId);
    if (!run) {
      return [];
    }
    return this.request<ScanFindingRecord[]>("scan_findings", {
      method: "GET",
      query: {
        scan_run_id: `eq.${scanRunId}`,
      },
    });
  }

  async updateFindingStatus(
    userId: string,
    findingId: string,
    status: FindingTriageStatus
  ): Promise<FindingTriageResult | null> {
    if (!VALID_TRIAGE_STATUSES.has(status)) {
      throw new Error(`Invalid finding triage status: ${status}`);
    }

    const findingRows = await this.request<ScanFindingRecord[]>("scan_findings", {
      method: "GET",
      query: {
        id: `eq.${findingId}`,
        limit: "1",
      },
    });
    const existing = findingRows[0];
    if (!existing) {
      return null;
    }

    const parentRun = await this.getScanRunById(existing.scan_run_id, userId);
    if (!parentRun) {
      return null;
    }

    const updatedRows = await this.request<ScanFindingRecord[]>(
      "scan_findings",
      {
        method: "PATCH",
        query: {
          id: `eq.${findingId}`,
          scan_run_id: `eq.${parentRun.id}`,
        },
        prefer: "return=representation",
        body: { status },
      }
    );
    const updatedFinding = updatedRows[0];
    if (!updatedFinding) {
      return null;
    }

    const runFindings = await this.listFindingsByRunId(parentRun.id, userId);
    const scoreSummary = computeScoreFromFindingRecords(runFindings);
    const updatedRun =
      (await this.updateScanRun(parentRun.id, userId, {
        score: scoreSummary.score,
        summary_json: {
          ...parentRun.summary_json,
          scoreSummary,
        },
      })) ?? {
        ...parentRun,
        score: scoreSummary.score,
        summary_json: {
          ...parentRun.summary_json,
          scoreSummary,
        },
      };

    return {
      finding: updatedFinding,
      scanRun: updatedRun,
      scoreSummary,
    };
  }

  async getDashboardSummary(userId: string): Promise<DashboardSummaryData> {
    const [domains, repos, runs] = await Promise.all([
      this.listDomains(userId),
      this.listConnectedRepos(userId),
      this.listScanRuns(userId),
    ]);

    const findingsByRunId = new Map<string, ScanFindingRecord[]>();
    if (runs.length > 0) {
      const runIds = runs.map((r) => r.id).join(",");
      const allFindings = await this.request<ScanFindingRecord[]>(
        "scan_findings",
        {
          method: "GET",
          query: {
            scan_run_id: `in.(${runIds})`,
          },
        }
      );
      for (const finding of allFindings) {
        const list = findingsByRunId.get(finding.scan_run_id) ?? [];
        list.push(finding);
        findingsByRunId.set(finding.scan_run_id, list);
      }
    }

    return buildDashboardSummaryData({
      storageMode: this.mode,
      domains,
      repos,
      runs,
      findingsByRunId,
    });
  }

  async createPatchProposal(
    proposal: Omit<PatchProposalRecord, "id" | "created_at">
  ): Promise<PatchProposalRecord> {
    const rows = await this.request<PatchProposalRecord[]>("patch_proposals", {
      method: "POST",
      prefer: "return=representation",
      body: proposal,
    });
    return rows[0];
  }
}

let cachedLocalStore: LocalJsonKoshikStore | null = null;

/**
 * Factory returning the active persistence store (Supabase when server keys exist,
 * otherwise atomic local JSON store in `.koshik-data/store.json`).
 */
export function createKoshikStore(options?: {
  env?: Record<string, string | undefined>;
  localFilePath?: string;
}): KoshikStore {
  const env = options?.env ?? process.env;
  if (!options?.localFilePath && resolveStorageMode(env) === "supabase") {
    return new SupabaseKoshikStore(
      env.NEXT_PUBLIC_SUPABASE_URL!.trim(),
      env.SUPABASE_SERVICE_ROLE_KEY!.trim()
    );
  }

  const targetPath = options?.localFilePath ?? getDefaultLocalStorePath();
  if (!options?.localFilePath) {
    cachedLocalStore ??= new LocalJsonKoshikStore(targetPath);
    return cachedLocalStore;
  }
  return new LocalJsonKoshikStore(targetPath);
}
