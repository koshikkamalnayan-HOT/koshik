import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import readline from "node:readline/promises";
import { promisify } from "node:util";
import { resolveSafeWorkspaceFilePath } from "../lib/autofix/diff";
import {
  generateAllPatchPlans,
  generatePatchPlanForFinding,
} from "../lib/autofix/patchers";
import { applyAndVerifyPatch } from "../lib/autofix/verify-loop";
import {
  DEFAULT_LOCAL_USER_ID,
  createKoshikStore,
  type KoshikStore,
} from "../lib/db/store";
import {
  RepoAuthorizationError,
  validateLocalWorkspacePath,
} from "../lib/github/index";
import { redactSecretsInText } from "../lib/reports/export";
import {
  auditWorkspaceFiles,
  isWatchableWorkspaceFile,
  loadKoshikIgnorePatterns,
  type BuiltinAuditResult,
} from "../lib/scanners/code/builtin-auditor";
import {
  runCodeScanOrchestrator,
  type CodeScanOrchestratorResult,
} from "../lib/scanners/code/orchestrator";
import { persistCodeScanResult } from "../lib/scanners/code/report-adapter";
import {
  detectAvailableTools,
  type ToolAvailabilityInfo,
} from "../lib/scanners/code/runners/detect";
import { computeSecurityScore } from "../lib/scanners/score";
import type { SeverityLevel } from "../lib/types/security";
import { startMcpStdioServer } from "../mcp/server";
import {
  formatToolsInventory,
  meetsFailThreshold,
  renderFormattedScanOutput,
  type CliOutputFormat,
  type FailOnThreshold,
} from "./format";
import {
  VALID_INIT_TARGETS,
  runKoshikInit,
  type InitTarget,
} from "./init";
import { startWorkspaceWatch } from "./watch";

const execFileAsync = promisify(execFile);

export const KOSHIK_CLI_VERSION = "0.1.0";

export type GitExecFn = (
  args: readonly string[],
  cwd: string
) => Promise<{ stdout: string; stderr: string }>;

export interface KoshikCliDeps {
  cwd?: string;
  userId?: string;
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  store?: KoshikStore;
  confirmFn?: (question: string) => Promise<boolean>;
  orchestratorFn?: (input: {
    workspacePath: string;
    includeTests?: boolean;
  }) => Promise<CodeScanOrchestratorResult>;
  auditFilesFn?: (
    workspacePath: string,
    files: readonly string[]
  ) => Promise<BuiltinAuditResult>;
  detectToolsFn?: () => Promise<ToolAvailabilityInfo[]>;
  execGitFn?: GitExecFn;
}

class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliUsageError";
  }
}

const VALID_FORMATS = new Set<CliOutputFormat>(["table", "md", "sarif", "json"]);
const VALID_FAIL_ON = new Set<FailOnThreshold>(["critical", "high", "none"]);

export function getCliHelpText(): string {
  return [
    `Koshik CLI v${KOSHIK_CLI_VERSION} — Defensive Security Scanner (Zero AI API Key Required)`,
    ``,
    `Usage:`,
    `  koshik <command> [options]`,
    ``,
    `Commands:`,
    `  scan [targetDir]   Run full defensive code scan (secrets, SAST, RLS, SCA, external CLIs)`,
    `  fix [targetDir]    Preview (--dry-run) or apply (--apply) approval-gated patches with verification`,
    `  guard              Single-file IDE post-edit security gate (--file <path>)`,
    `  init               Install Koshik skills, MCP configs & rules for Antigravity/Claude/Cursor/Windsurf/Copilot/Codex`,
    `  mcp                Start native MCP JSON-RPC 2.0 stdio server`,
    `  watch [targetDir]  Real-time debounced recursive file watcher for instant security feedback`,
    `  diff [targetDir]   Scan only git modified/untracked or --staged files (for hooks & CI)`,
    `  tools              Inspect built-in & external free-stack scanner availability`,
    ``,
    `Scan & Diff Options:`,
    `  --format <fmt>     Output format: table | md | sarif | json (default: table)`,
    `  --out <file>       Write formatted report cleanly to disk`,
    `  --save             Persist scan & findings to local store (.koshik-data/store.json) for /dashboard`,
    `  --include-tests    (scan only) Include test/spec/fixture directories in pattern checks`,
    `  --fail-on <level>  Exit 1 on findings >= level: critical | high | none`,
    `                     (defaults: none for scan, high for diff)`,
    `  --staged           (diff only) Inspect git index staged changes instead of working tree`,
    ``,
    `Fix, Guard & Init Options:`,
    `  --dry-run          Preview patches or init actions without modifying files`,
    `  --apply            Apply patches after explicit confirmation and run closed-loop re-scan`,
    `  --id <id>          Apply or preview only a specific findingId or proposalId`,
    `  --yes, -y          Non-interactive approval for \`koshik fix --apply\``,
    `  --file <path>      (guard) File path to inspect inside workspace`,
    `  --workspace <dir>  (guard) Workspace root directory (defaults to cwd)`,
    `  --target <ide>     (init) antigravity | claude | cursor | windsurf | copilot | codex | all`,
    `  --dir <dir>        (init) Target project directory (defaults to cwd)`,
    `  --force            (init) Overwrite existing integration files`,
    `  -h, --help         Show this help message`,
    `  -v, --version      Show CLI version`,
    ``,
  ].join("\n");
}

function defaultExecGit(args: readonly string[], cwd: string) {
  return execFileAsync("git", [...args], {
    cwd,
    windowsHide: true,
    timeout: 15_000,
    maxBuffer: 5 * 1024 * 1024,
    encoding: "utf8",
  });
}

function splitNulPaths(rawOutput: string): string[] {
  return rawOutput
    .split("\0")
    .map((entry) => entry.trim().replace(/\\/g, "/"))
    .filter((entry) => entry.length > 0);
}

/**
 * Filters raw changed file paths to deduplicated, normalized watchable files
 * outside excluded VCS/build/artifact directories.
 */
export function filterDiffTargetFiles(
  rawPaths: readonly string[],
  koshikIgnorePatterns?: readonly string[]
): string[] {
  const seen = new Set<string>();
  const filtered: string[] = [];
  for (const raw of rawPaths) {
    const normalized = raw.replace(/\\/g, "/").replace(/^\.\//, "");
    if (!normalized || seen.has(normalized)) continue;
    if (!isWatchableWorkspaceFile(normalized, koshikIgnorePatterns)) continue;
    seen.add(normalized);
    filtered.push(normalized);
  }
  return filtered;
}

/**
 * Uses shell-free `execFile("git", ...)` to list staged or working-tree changed
 * and untracked files cleanly on Windows, macOS, and Linux.
 */
export async function getGitChangedFiles(
  workspacePath: string,
  options: { staged?: boolean; execGitFn?: GitExecFn } = {}
): Promise<string[]> {
  const runGit = options.execGitFn ?? defaultExecGit;
  const koshikIgnorePatterns = await loadKoshikIgnorePatterns(workspacePath);

  if (options.staged) {
    const res = await runGit(
      ["diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z"],
      workspacePath
    );
    return filterDiffTargetFiles(splitNulPaths(res.stdout), koshikIgnorePatterns);
  }

  let trackedChanged: string[] = [];
  try {
    const diffHead = await runGit(
      ["diff", "--name-only", "--diff-filter=ACMRT", "-z", "HEAD"],
      workspacePath
    );
    trackedChanged = splitNulPaths(diffHead.stdout);
  } catch {
    // Repository without an initial HEAD commit yet: fall back to staged index.
    const diffCached = await runGit(
      ["diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z"],
      workspacePath
    );
    trackedChanged = splitNulPaths(diffCached.stdout);
  }

  let untracked: string[] = [];
  try {
    const lsFiles = await runGit(
      ["ls-files", "--others", "--exclude-standard", "-z"],
      workspacePath
    );
    untracked = splitNulPaths(lsFiles.stdout);
  } catch {
    untracked = [];
  }

  return filterDiffTargetFiles(
    [...trackedChanged, ...untracked],
    koshikIgnorePatterns
  );
}

interface ParsedScanDiffFlags {
  targetDir: string;
  format: CliOutputFormat;
  outPath?: string;
  save: boolean;
  staged: boolean;
  includeTests: boolean;
  failOn: FailOnThreshold;
  help: boolean;
}

function parseValueFlag(
  args: readonly string[],
  index: number,
  flagName: string
): { value: string; nextIndex: number } {
  const token = args[index];
  const eqPrefix = `${flagName}=`;
  if (token.startsWith(eqPrefix)) {
    const val = token.slice(eqPrefix.length);
    if (!val) {
      throw new CliUsageError(`Flag ${flagName} requires a non-empty value.`);
    }
    return { value: val, nextIndex: index };
  }

  const next = args[index + 1];
  if (!next || next.startsWith("-")) {
    throw new CliUsageError(`Flag ${flagName} requires a value.`);
  }
  return { value: next, nextIndex: index + 1 };
}

function parseScanOrDiffArgs(
  args: readonly string[],
  mode: "scan" | "diff"
): ParsedScanDiffFlags {
  let targetDir: string | undefined;
  let format: CliOutputFormat = "table";
  let outPath: string | undefined;
  let save = false;
  let staged = false;
  let includeTests = false;
  let failOn: FailOnThreshold = mode === "diff" ? "high" : "none";
  let help = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "-h" || token === "--help") {
      help = true;
      continue;
    }
    if (token === "--save") {
      if (mode !== "scan") {
        throw new CliUsageError("Flag --save is only supported on `koshik scan`.");
      }
      save = true;
      continue;
    }
    if (token === "--staged") {
      if (mode !== "diff") {
        throw new CliUsageError("Flag --staged is only supported on `koshik diff`.");
      }
      staged = true;
      continue;
    }
    if (token === "--include-tests") {
      if (mode !== "scan") {
        throw new CliUsageError(
          "Flag --include-tests is only supported on `koshik scan`."
        );
      }
      includeTests = true;
      continue;
    }
    if (token === "--format" || token.startsWith("--format=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--format");
      i = nextIndex;
      if (!VALID_FORMATS.has(value as CliOutputFormat)) {
        throw new CliUsageError(
          `Invalid --format "${value}". Expected: table | md | sarif | json.`
        );
      }
      format = value as CliOutputFormat;
      continue;
    }
    if (token === "--out" || token.startsWith("--out=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--out");
      i = nextIndex;
      outPath = value;
      continue;
    }
    if (token === "--fail-on" || token.startsWith("--fail-on=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--fail-on");
      i = nextIndex;
      if (!VALID_FAIL_ON.has(value as FailOnThreshold)) {
        throw new CliUsageError(
          `Invalid --fail-on "${value}". Expected: critical | high | none.`
        );
      }
      failOn = value as FailOnThreshold;
      continue;
    }
    if (token.startsWith("-")) {
      throw new CliUsageError(`Unknown option "${token}". Run \`koshik --help\`.`);
    }
    if (targetDir !== undefined) {
      throw new CliUsageError(
        `Unexpected extra positional argument "${token}". Pass at most one targetDir.`
      );
    }
    targetDir = token;
  }

  return {
    targetDir: targetDir ?? ".",
    format,
    outPath,
    save,
    staged,
    includeTests,
    failOn,
    help,
  };
}

async function writeSafeReportFile(
  rawOutPath: string,
  cwd: string,
  content: string
): Promise<string> {
  if (!rawOutPath || rawOutPath.includes("\0")) {
    throw new CliUsageError("Invalid --out file path.");
  }
  const resolved = path.isAbsolute(rawOutPath)
    ? path.normalize(rawOutPath)
    : path.resolve(cwd, rawOutPath);

  const normalizedSlashes = resolved.replace(/\\/g, "/").toLowerCase();
  if (
    normalizedSlashes.includes("/.git/") ||
    normalizedSlashes.endsWith("/.git")
  ) {
    throw new CliUsageError("Refusing to write report inside .git directory.");
  }

  await fs.mkdir(path.dirname(resolved), { recursive: true });
  await fs.writeFile(resolved, content, "utf8");
  return resolved;
}

async function handleScanCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "userId" | "stdout" | "stderr">> &
    KoshikCliDeps
): Promise<number> {
  const parsed = parseScanOrDiffArgs(args, "scan");
  if (parsed.help) {
    deps.stdout(getCliHelpText());
    return 0;
  }

  const candidateDir = path.isAbsolute(parsed.targetDir)
    ? parsed.targetDir
    : path.resolve(deps.cwd, parsed.targetDir);

  const validated = await validateLocalWorkspacePath(candidateDir);
  const orchestrate = deps.orchestratorFn ?? runCodeScanOrchestrator;
  const result = await orchestrate({
    workspacePath: validated.resolvedPath,
    includeTests: parsed.includeTests,
  });

  let persistedRecords:
    | Awaited<ReturnType<typeof persistCodeScanResult>>
    | undefined;

  if (parsed.save) {
    const store = deps.store ?? createKoshikStore();
    const repoRecord = await store.upsertConnectedRepo({
      user_id: deps.userId,
      provider: "local",
      repo_full_name_or_path: validated.resolvedPath,
      default_branch: validated.defaultBranch,
      permission_level: "local-owner",
    });
    persistedRecords = await persistCodeScanResult(store, {
      userId: deps.userId,
      repoRecordId: repoRecord.id,
      repoLabel: validated.resolvedPath,
      defaultBranch: validated.defaultBranch,
      result,
    });
  }

  const rendered = renderFormattedScanOutput({
    format: parsed.format,
    title: "Defensive Code Security Audit",
    targetLabel: validated.resolvedPath,
    defaultBranch: validated.defaultBranch,
    result,
    persistedRecords,
  });

  if (parsed.outPath) {
    const outFile = await writeSafeReportFile(
      parsed.outPath,
      deps.cwd,
      rendered
    );
    deps.stdout(
      `Koshik scan completed: ${result.scoreSummary.score}/100 (Grade ${result.scoreSummary.grade}), ${result.findings.length} finding(s) across ${result.filesScanned} file(s).\n` +
        `Wrote ${parsed.format.toUpperCase()} report -> ${outFile}\n`
    );
    if (persistedRecords) {
      deps.stdout(
        `Saved scan ${persistedRecords.scanRun.id} -> /scans/${persistedRecords.scanRun.id}\n`
      );
    }
  } else {
    if (persistedRecords && parsed.format !== "table") {
      deps.stderr(
        `[koshik] Saved scan ${persistedRecords.scanRun.id} to store.\n`
      );
    }
    deps.stdout(rendered);
  }

  return meetsFailThreshold(result.findings, parsed.failOn) ? 1 : 0;
}

async function handleDiffCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "userId" | "stdout" | "stderr">> &
    KoshikCliDeps
): Promise<number> {
  const parsed = parseScanOrDiffArgs(args, "diff");
  if (parsed.help) {
    deps.stdout(getCliHelpText());
    return 0;
  }

  const candidateDir = path.isAbsolute(parsed.targetDir)
    ? parsed.targetDir
    : path.resolve(deps.cwd, parsed.targetDir);
  const validated = await validateLocalWorkspacePath(candidateDir);

  const changedFiles = await getGitChangedFiles(validated.resolvedPath, {
    staged: parsed.staged,
    execGitFn: deps.execGitFn,
  });

  const auditFiles =
    deps.auditFilesFn ??
    ((workspacePath, files) =>
      auditWorkspaceFiles(workspacePath, files, {
        ignoreAgentsDir: true,
        resolveWorkspaceSqlContext: true,
      }));

  const started = Date.now();
  const auditRes =
    changedFiles.length > 0
      ? await auditFiles(validated.resolvedPath, changedFiles)
      : { filesScanned: 0, findings: [] };

  const durationMs = Date.now() - started;
  const scoreSummary = computeSecurityScore(auditRes.findings);

  const orchestratorLike: CodeScanOrchestratorResult = {
    workspacePath: validated.resolvedPath,
    scannedAtIso: new Date().toISOString(),
    filesScanned: auditRes.filesScanned,
    rawFindingsCount: auditRes.findings.length,
    findings: auditRes.findings,
    scoreSummary,
    toolStatuses: [
      {
        tool: "koshik-builtin",
        status: "completed",
        version: "1.0.0",
        findingsCount: auditRes.findings.length,
        durationMs,
        note: `Targeted ${parsed.staged ? "staged " : ""}diff scan (${changedFiles.length} changed candidate file(s)).`,
      },
    ],
  };

  const rendered = renderFormattedScanOutput({
    format: parsed.format,
    title: parsed.staged ? "Staged Diff Security Check" : "Git Diff Security Check",
    targetLabel: validated.resolvedPath,
    defaultBranch: validated.defaultBranch,
    result: orchestratorLike,
  });

  if (parsed.outPath) {
    const outFile = await writeSafeReportFile(
      parsed.outPath,
      deps.cwd,
      rendered
    );
    deps.stdout(
      `Koshik diff check completed: ${auditRes.findings.length} finding(s) across ${auditRes.filesScanned} file(s).\n` +
        `Wrote ${parsed.format.toUpperCase()} report -> ${outFile}\n`
    );
  } else {
    deps.stdout(rendered);
  }

  return meetsFailThreshold(auditRes.findings, parsed.failOn) ? 1 : 0;
}

async function handleWatchCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "stdout" | "stderr">>
): Promise<number> {
  let targetDir: string | undefined;
  for (const token of args) {
    if (token === "-h" || token === "--help") {
      deps.stdout(getCliHelpText());
      return 0;
    }
    if (token.startsWith("-")) {
      throw new CliUsageError(`Unknown option "${token}" for \`koshik watch\`.`);
    }
    if (targetDir !== undefined) {
      throw new CliUsageError(`Unexpected extra argument "${token}".`);
    }
    targetDir = token;
  }

  const candidateDir = path.isAbsolute(targetDir ?? ".")
    ? (targetDir ?? ".")
    : path.resolve(deps.cwd, targetDir ?? ".");

  const session = await startWorkspaceWatch(candidateDir, {
    stdout: deps.stdout,
    stderr: deps.stderr,
  });

  const onStop = () => {
    deps.stdout(`\n[koshik watch] Shutting down cleanly.\n`);
    session.close();
  };

  process.once("SIGINT", onStop);
  process.once("SIGTERM", onStop);

  try {
    await session.waitUntilClosed();
  } finally {
    process.removeListener("SIGINT", onStop);
    process.removeListener("SIGTERM", onStop);
  }

  return 0;
}

async function promptYesNo(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) {
    return false;
  }
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    const answer = await rl.question(`${question} [y/N]: `);
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

async function handleFixCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "stdout" | "stderr">> &
    KoshikCliDeps
): Promise<number> {
  let targetDir: string | undefined;
  let apply = false;
  let dryRun = false;
  let yes = false;
  let includeTests = false;
  let filterId: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "-h" || token === "--help") {
      deps.stdout(getCliHelpText());
      return 0;
    }
    if (token === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (token === "--apply") {
      apply = true;
      continue;
    }
    if (token === "--yes" || token === "-y") {
      yes = true;
      continue;
    }
    if (token === "--include-tests") {
      includeTests = true;
      continue;
    }
    if (token === "--id" || token.startsWith("--id=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--id");
      i = nextIndex;
      filterId = value;
      continue;
    }
    if (token.startsWith("-")) {
      throw new CliUsageError(`Unknown option "${token}" for \`koshik fix\`.`);
    }
    if (targetDir !== undefined) {
      throw new CliUsageError(`Unexpected extra argument "${token}".`);
    }
    targetDir = token;
  }

  if (apply && dryRun) {
    throw new CliUsageError("Cannot combine --dry-run and --apply.");
  }

  const candidateDir = path.isAbsolute(targetDir ?? ".")
    ? (targetDir ?? ".")
    : path.resolve(deps.cwd, targetDir ?? ".");
  const validated = await validateLocalWorkspacePath(candidateDir);

  const orchestrate = deps.orchestratorFn ?? runCodeScanOrchestrator;
  const beforeResult = await orchestrate({
    workspacePath: validated.resolvedPath,
    includeTests,
  });

  const allPlans = await generateAllPatchPlans({
    workspacePath: validated.resolvedPath,
    findings: beforeResult.findings,
    repository: path.basename(validated.resolvedPath) || "local",
    targetBranch: validated.defaultBranch,
  });

  const selectedPlans = filterId
    ? allPlans.filter(
        (plan) =>
          plan.proposal.findingId === filterId ||
          plan.proposal.proposalId === filterId
      )
    : allPlans;

  deps.stdout(
    `Koshik Auto-Fix (${apply ? "APPLY MODE — Approval-Gated" : "DRY-RUN PREVIEW"})\n` +
      `Workspace: ${validated.resolvedPath}\n` +
      `Before:    ${beforeResult.scoreSummary.score}/100 (Grade ${beforeResult.scoreSummary.grade}) · ${beforeResult.findings.length} total finding(s), ${selectedPlans.length} auto-fixable\n\n`
  );

  if (selectedPlans.length === 0) {
    deps.stdout(
      filterId
        ? `No auto-fixable patch matched --id "${filterId}".\n`
        : `No auto-fixable findings detected.\n`
    );
    return 0;
  }

  if (!apply) {
    for (const plan of selectedPlans) {
      deps.stdout(
        `[${plan.ruleId}] ${plan.filePath} (finding: ${plan.proposal.findingId}, proposal: ${plan.proposal.proposalId})\n` +
          `Summary: ${plan.summary}\n` +
          `${plan.proposal.unifiedDiff}\n`
      );
    }
    deps.stdout(
      `Dry-run complete: 0 bytes written. Run with \`--apply\` to approve and verify patches.\n`
    );
    return 0;
  }

  if (!yes && !deps.confirmFn && !process.stdin.isTTY) {
    deps.stderr(
      `Error: \`koshik fix --apply\` requires interactive TTY confirmation or explicit \`--yes\`.\n`
    );
    return 2;
  }

  const findingById = new Map(beforeResult.findings.map((f) => [f.id, f]));
  const confirm = deps.confirmFn ?? promptYesNo;
  let appliedCount = 0;
  let verifiedCount = 0;

  for (const plan of selectedPlans) {
    deps.stdout(
      `\nProposal ${plan.proposal.proposalId} (${plan.ruleId}) -> ${plan.filePath}\n` +
        `Summary: ${plan.summary}\n` +
        `${plan.proposal.unifiedDiff}`
    );

    const approved = yes
      ? true
      : await confirm(`Apply patch ${plan.proposal.proposalId} to ${plan.filePath}?`);

    if (!approved) {
      deps.stdout(`Skipped ${plan.proposal.proposalId} (not approved).\n`);
      continue;
    }

    const originalFinding = findingById.get(plan.proposal.findingId);
    const freshPlan = originalFinding
      ? ((await generatePatchPlanForFinding({
          workspacePath: validated.resolvedPath,
          finding: originalFinding,
          repository: plan.proposal.repository,
          targetBranch: plan.proposal.targetBranch,
        })) ?? plan)
      : plan;

    const loopResult = await applyAndVerifyPatch({
      workspacePath: validated.resolvedPath,
      plan: freshPlan,
      approvedBy: yes ? "cli:--yes" : "cli:interactive",
      includeTests,
    });
    appliedCount += 1;
    if (loopResult.targetResolved) {
      verifiedCount += 1;
    }

    deps.stdout(
      `Applied (${loopResult.bytesWritten} bytes) · Closed-loop check: ${
        loopResult.targetResolved
          ? "VERIFIED RESOLVED"
          : `REMAINING (${loopResult.remainingFindingsOnFile.length} finding(s) on file)`
      }\n`
    );
  }

  if (appliedCount > 0) {
    const afterResult = await orchestrate({
      workspacePath: validated.resolvedPath,
      includeTests,
    });
    deps.stdout(
      `\nSummary: ${appliedCount} patch(es) applied, ${verifiedCount} verified resolved.\n` +
        `Score:   ${beforeResult.scoreSummary.score}/100 (Grade ${beforeResult.scoreSummary.grade}) -> ${afterResult.scoreSummary.score}/100 (Grade ${afterResult.scoreSummary.grade})\n`
    );
  } else {
    deps.stdout(`\nNo patches were approved or applied.\n`);
  }

  return 0;
}

const GUARD_FAIL_SEVERITIES: Record<
  "critical" | "high" | "medium",
  ReadonlySet<SeverityLevel>
> = {
  critical: new Set<SeverityLevel>(["critical"]),
  high: new Set<SeverityLevel>(["critical", "high"]),
  medium: new Set<SeverityLevel>(["critical", "high", "medium"]),
};

async function handleGuardCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "stdout" | "stderr">>
): Promise<number> {
  let fileArg: string | undefined;
  let workspaceArg: string | undefined;
  let failOn: "critical" | "high" | "medium" = "high";
  let format: "text" | "json" = "text";

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "-h" || token === "--help") {
      deps.stdout(getCliHelpText());
      return 0;
    }
    if (token === "--file" || token.startsWith("--file=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--file");
      i = nextIndex;
      fileArg = value;
      continue;
    }
    if (token === "--workspace" || token.startsWith("--workspace=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--workspace");
      i = nextIndex;
      workspaceArg = value;
      continue;
    }
    if (token === "--fail-on" || token.startsWith("--fail-on=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--fail-on");
      i = nextIndex;
      if (value !== "critical" && value !== "high" && value !== "medium") {
        throw new CliUsageError(
          `Invalid --fail-on "${value}" for \`koshik guard\`. Expected: critical | high | medium.`
        );
      }
      failOn = value;
      continue;
    }
    if (token === "--format" || token.startsWith("--format=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--format");
      i = nextIndex;
      if (value !== "text" && value !== "json") {
        throw new CliUsageError(
          `Invalid --format "${value}" for \`koshik guard\`. Expected: text | json.`
        );
      }
      format = value;
      continue;
    }
    throw new CliUsageError(`Unknown option "${token}" for \`koshik guard\`.`);
  }

  if (!fileArg) {
    throw new CliUsageError(
      "Missing required `--file <path>` argument for `koshik guard`."
    );
  }

  const candidateWorkspace = workspaceArg
    ? path.isAbsolute(workspaceArg)
      ? workspaceArg
      : path.resolve(deps.cwd, workspaceArg)
    : deps.cwd;
  const validated = await validateLocalWorkspacePath(candidateWorkspace);

  const relFile = path.isAbsolute(fileArg)
    ? path.relative(validated.resolvedPath, path.resolve(fileArg))
    : fileArg;
  const resolvedTarget = await resolveSafeWorkspaceFilePath(
    validated.resolvedPath,
    relFile
  );
  const safeRel = path
    .relative(validated.resolvedPath, resolvedTarget)
    .replace(/\\/g, "/");

  const auditRes = await auditWorkspaceFiles(validated.resolvedPath, [safeRel], {
    ignoreAgentsDir: false,
    resolveWorkspaceSqlContext: true,
    includeTests: false,
  });

  const blockingSet = GUARD_FAIL_SEVERITIES[failOn];
  const blocked = auditRes.findings.some((f) => blockingSet.has(f.severity));

  if (format === "json") {
    deps.stdout(
      `${JSON.stringify(
        {
          blocked,
          file: safeRel,
          threshold: failOn,
          filesScanned: auditRes.filesScanned,
          findings: auditRes.findings.map((f) => ({
            ...f,
            title: redactSecretsInText(f.title),
            description: redactSecretsInText(f.description),
            ...(f.maskedSnippet
              ? { maskedSnippet: redactSecretsInText(f.maskedSnippet) }
              : {}),
          })),
        },
        null,
        2
      )}\n`
    );
  } else if (auditRes.findings.length === 0) {
    deps.stdout(`[koshik guard] OK ${safeRel} (0 findings)\n`);
  } else {
    deps.stdout(
      `[koshik guard] ${blocked ? "BLOCKED" : "WARN"} ${safeRel} (${auditRes.findings.length} finding(s), fail-on=${failOn})\n`
    );
    for (const f of auditRes.findings) {
      deps.stdout(
        `  [${f.severity.toUpperCase()}] ${f.location.file}:${f.location.startLine} (${f.ruleId}) — ${redactSecretsInText(f.title)}\n`
      );
      if (f.remediationSummary) {
        deps.stdout(`    Fix: ${redactSecretsInText(f.remediationSummary)}\n`);
      }
    }
  }

  return blocked ? 2 : 0;
}

async function handleInitCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "cwd" | "stdout">>
): Promise<number> {
  let target: InitTarget = "all";
  let targetDir = deps.cwd;
  let dryRun = false;
  let force = false;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "-h" || token === "--help") {
      deps.stdout(getCliHelpText());
      return 0;
    }
    if (token === "--dry-run") {
      dryRun = true;
      continue;
    }
    if (token === "--force") {
      force = true;
      continue;
    }
    if (token === "--target" || token.startsWith("--target=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--target");
      i = nextIndex;
      if (!VALID_INIT_TARGETS.has(value as InitTarget)) {
        throw new CliUsageError(
          `Invalid --target "${value}". Expected: antigravity | claude | cursor | windsurf | copilot | codex | all.`
        );
      }
      target = value as InitTarget;
      continue;
    }
    if (token === "--dir" || token.startsWith("--dir=")) {
      const { value, nextIndex } = parseValueFlag(args, i, "--dir");
      i = nextIndex;
      targetDir = path.isAbsolute(value) ? value : path.resolve(deps.cwd, value);
      continue;
    }
    throw new CliUsageError(`Unknown option "${token}" for \`koshik init\`.`);
  }

  const res = await runKoshikInit({
    target,
    targetDir,
    dryRun,
    force,
  });

  deps.stdout(
    `Koshik Init (${res.dryRun ? "DRY-RUN" : "APPLIED"}) · target=${res.target} · dir=${res.workspacePath}\n`
  );
  for (const action of res.actions) {
    deps.stdout(
      `  [${action.status.toUpperCase()}] ${action.filePath}${
        action.detail ? ` — ${action.detail}` : ""
      }\n`
    );
  }
  return 0;
}

async function handleMcpCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "stdout">>
): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    deps.stdout(getCliHelpText());
    return 0;
  }
  await startMcpStdioServer();
  return 0;
}

async function handleToolsCommand(
  args: readonly string[],
  deps: Required<Pick<KoshikCliDeps, "stdout">> & KoshikCliDeps
): Promise<number> {
  if (args.includes("-h") || args.includes("--help")) {
    deps.stdout(getCliHelpText());
    return 0;
  }
  const detectFn = deps.detectToolsFn ?? detectAvailableTools;
  const tools = await detectFn();
  deps.stdout(formatToolsInventory(tools));
  return 0;
}

/**
 * Main entrypoint for the Koshik defensive CLI.
 */
export async function runKoshikCli(
  argv: readonly string[],
  providedDeps: KoshikCliDeps = {}
): Promise<number> {
  const deps = {
    ...providedDeps,
    cwd: providedDeps.cwd ?? process.cwd(),
    userId: providedDeps.userId ?? DEFAULT_LOCAL_USER_ID,
    stdout: providedDeps.stdout ?? ((text: string) => process.stdout.write(text)),
    stderr: providedDeps.stderr ?? ((text: string) => process.stderr.write(text)),
  };

  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "-h" || subcommand === "--help" || subcommand === "help") {
    deps.stdout(getCliHelpText());
    return 0;
  }
  if (subcommand === "-v" || subcommand === "--version") {
    deps.stdout(`koshik v${KOSHIK_CLI_VERSION}\n`);
    return 0;
  }

  try {
    switch (subcommand) {
      case "scan":
        return await handleScanCommand(rest, deps);
      case "fix":
        return await handleFixCommand(rest, deps);
      case "guard":
        return await handleGuardCommand(rest, deps);
      case "init":
        return await handleInitCommand(rest, deps);
      case "mcp":
        return await handleMcpCommand(rest, deps);
      case "diff":
        return await handleDiffCommand(rest, deps);
      case "watch":
        return await handleWatchCommand(rest, deps);
      case "tools":
        return await handleToolsCommand(rest, deps);
      default:
        deps.stderr(
          `Unknown command "${subcommand}". Run \`koshik --help\` for usage.\n`
        );
        return 2;
    }
  } catch (err) {
    if (err instanceof CliUsageError || err instanceof RepoAuthorizationError) {
      deps.stderr(`Error: ${err.message}\n`);
      return 2;
    }
    deps.stderr(`Error: ${(err as Error).message || "Unexpected CLI error."}\n`);
    return 2;
  }
}
