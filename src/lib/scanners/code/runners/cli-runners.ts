import { execFile } from "node:child_process";
import type { NormalizedFinding } from "../../../types/security";
import {
  maskSensitiveValue,
  normalizeSarifToFindings,
  normalizeSarifUri,
  type SarifLog210,
  type SupportedCodeScanner,
} from "../index";
import {
  detectAvailableTools,
  type ExecFileLike,
  type ToolAvailabilityInfo,
} from "./detect";

export const CLI_RUNNER_TIMEOUT_MS = 60_000;
export const CLI_RUNNER_MAX_BUFFER = 10 * 1024 * 1024; // 10 MB

export type CliRunnerStatus = "completed" | "skipped" | "error";

export interface CliToolRunResult {
  tool: SupportedCodeScanner | "koshik-builtin";
  status: CliRunnerStatus;
  version?: string;
  findings: NormalizedFinding[];
  findingsCount: number;
  durationMs: number;
  installHint?: string;
  note?: string;
}

interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

function defaultExecFileWithExitCode(
  file: string,
  args: readonly string[],
  options: {
    timeout: number;
    maxBuffer: number;
    windowsHide: boolean;
    env: NodeJS.ProcessEnv;
  }
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    execFile(file, [...args], { ...options, encoding: "utf8" }, (err, stdout, stderr) => {
      if (!err) {
        resolve({ exitCode: 0, stdout: stdout ?? "", stderr: stderr ?? "" });
        return;
      }

      const nodeErr = err as NodeJS.ErrnoException & {
        code?: number | string;
        killed?: boolean;
      };
      if (typeof nodeErr.code === "number") {
        resolve({
          exitCode: nodeErr.code,
          stdout: stdout ?? "",
          stderr: stderr ?? "",
        });
        return;
      }

      reject(err);
    });
  });
}

function wrapExecLikeToResult(
  execFileFn: ExecFileLike
): (
  file: string,
  args: readonly string[],
  options: {
    timeout: number;
    maxBuffer: number;
    windowsHide: boolean;
    env: NodeJS.ProcessEnv;
  }
) => Promise<ExecResult> {
  return async (file, args, options) => {
    try {
      const res = await execFileFn(file, args, options);
      return { exitCode: 0, stdout: res.stdout, stderr: res.stderr };
    } catch (err) {
      const e = err as { code?: number | string; stdout?: string; stderr?: string };
      if (typeof e.code === "number") {
        return {
          exitCode: e.code,
          stdout: e.stdout ?? "",
          stderr: e.stderr ?? "",
        };
      }
      throw err;
    }
  };
}

interface GitleaksJsonFinding {
  RuleID?: string;
  Description?: string;
  StartLine?: number;
  EndLine?: number;
  File?: string;
  Match?: string;
  Secret?: string;
}

const EXCLUDED_PATH_SEGMENT_RE =
  /(^|\/)(\.git|node_modules|\.next|dist|build|\.koshik-data)(\/|$)/i;

/**
 * Maps Gitleaks JSON output into NormalizedFindings while enforcing strict
 * secret masking so raw secrets never reach persistence or UI.
 */
export function parseGitleaksJsonReport(
  rawJson: string,
  workspacePath: string
): NormalizedFinding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) return [];

  const parsed = JSON.parse(trimmed) as unknown;
  if (!Array.isArray(parsed)) return [];

  const findings: NormalizedFinding[] = [];
  for (const [index, entry] of parsed.entries()) {
    const item = entry as GitleaksJsonFinding;
    const file = normalizeSarifUri(item.File, workspacePath);
    if (EXCLUDED_PATH_SEGMENT_RE.test(file)) {
      continue;
    }

    const ruleId = item.RuleID || "gitleaks-secret";
    const startLine =
      typeof item.StartLine === "number" && item.StartLine >= 1
        ? item.StartLine
        : 1;
    const masked = maskSensitiveValue(item.Secret || item.Match || "secret");

    findings.push({
      id: `gitleaks:${ruleId}:${file}:${startLine}:${index}`,
      tool: "gitleaks",
      ruleId,
      title: `Potential hardcoded secret (${ruleId}: ${masked})`,
      description:
        item.Description ||
        `Gitleaks detected a potential credential matching ${ruleId} (${masked}).`,
      severity: "critical",
      owasp2025: "A02:2025",
      cweId: "CWE-798",
      location: {
        file,
        startLine,
        ...(typeof item.EndLine === "number" ? { endLine: item.EndLine } : {}),
      },
      verificationStatus: "candidate",
      maskedSnippet: masked,
      remediationSummary:
        "Rotate the credential at the provider immediately, remove it from source/history, and load via server-only environment variables.",
    });
  }

  return findings;
}

function buildCliArgs(
  tool: SupportedCodeScanner,
  workspacePath: string
): string[] {
  switch (tool) {
    case "opengrep":
      return [
        "scan",
        "--config=auto",
        "--sarif",
        "--metrics=off",
        "--exclude=node_modules",
        "--exclude=.next",
        "--exclude=.git",
        "--exclude=.koshik-data",
        "--quiet",
        workspacePath,
      ];
    case "semgrep":
      return [
        "--config=auto",
        "--sarif",
        "--metrics=off",
        "--exclude=node_modules",
        "--exclude=.next",
        "--exclude=.git",
        "--exclude=.koshik-data",
        "--quiet",
        workspacePath,
      ];
    case "gitleaks":
      return [
        "detect",
        "--source",
        workspacePath,
        "--no-git",
        "--redact",
        "--report-format",
        "json",
        "--report-path",
        "-",
      ];
    case "osv-scanner":
      return ["--format=sarif", workspacePath];
    case "trivy":
      return [
        "fs",
        "--format",
        "sarif",
        "--scanners",
        "vuln,misconfig,secret",
        "--skip-dirs",
        "node_modules,.next,.git,.koshik-data",
        "--quiet",
        workspacePath,
      ];
  }
}

async function runSingleCliScanner(
  toolInfo: ToolAvailabilityInfo,
  workspacePath: string,
  execFn: (
    file: string,
    args: readonly string[],
    options: {
      timeout: number;
      maxBuffer: number;
      windowsHide: boolean;
      env: NodeJS.ProcessEnv;
    }
  ) => Promise<ExecResult>
): Promise<CliToolRunResult> {
  const startedAt = Date.now();

  if (!toolInfo.available) {
    return {
      tool: toolInfo.tool,
      status: "skipped",
      findings: [],
      findingsCount: 0,
      durationMs: Date.now() - startedAt,
      installHint: toolInfo.installHint,
      note: `${toolInfo.tool} binary is not installed on PATH.`,
    };
  }

  if (toolInfo.tool === "trivy" && toolInfo.versionWarning) {
    return {
      tool: "trivy",
      status: "skipped",
      version: toolInfo.version,
      findings: [],
      findingsCount: 0,
      durationMs: Date.now() - startedAt,
      installHint: toolInfo.installHint,
      note: toolInfo.versionWarning,
    };
  }

  const args = buildCliArgs(toolInfo.tool, workspacePath);

  try {
    const result = await execFn(toolInfo.binary, args, {
      timeout: CLI_RUNNER_TIMEOUT_MS,
      maxBuffer: CLI_RUNNER_MAX_BUFFER,
      windowsHide: true,
      env: {
        ...process.env,
        SEMGREP_SEND_METRICS: "off",
        DO_NOT_TRACK: "1",
      },
    });

    // osv-scanner exits 128 when no dependency manifests are found
    if (toolInfo.tool === "osv-scanner" && result.exitCode === 128) {
      return {
        tool: "osv-scanner",
        status: "completed",
        version: toolInfo.version,
        findings: [],
        findingsCount: 0,
        durationMs: Date.now() - startedAt,
        note: "No lockfiles or supported dependency manifests detected.",
      };
    }

    if (toolInfo.tool === "gitleaks") {
      if (result.exitCode !== 0 && result.exitCode !== 1) {
        return {
          tool: "gitleaks",
          status: "error",
          version: toolInfo.version,
          findings: [],
          findingsCount: 0,
          durationMs: Date.now() - startedAt,
          note: result.stderr.slice(0, 240) || `Gitleaks exited with code ${result.exitCode}.`,
        };
      }
      const findings = parseGitleaksJsonReport(result.stdout, workspacePath);
      return {
        tool: "gitleaks",
        status: "completed",
        version: toolInfo.version,
        findings,
        findingsCount: findings.length,
        durationMs: Date.now() - startedAt,
      };
    }

    // Semgrep, OSV-Scanner, and Trivy emit SARIF 2.1.0 JSON on stdout
    const trimmedStdout = result.stdout.trim();
    if (!trimmedStdout) {
      if (result.exitCode !== 0 && result.exitCode !== 1) {
        return {
          tool: toolInfo.tool,
          status: "error",
          version: toolInfo.version,
          findings: [],
          findingsCount: 0,
          durationMs: Date.now() - startedAt,
          note: result.stderr.slice(0, 240) || `Exited with code ${result.exitCode}.`,
        };
      }
      return {
        tool: toolInfo.tool,
        status: "completed",
        version: toolInfo.version,
        findings: [],
        findingsCount: 0,
        durationMs: Date.now() - startedAt,
      };
    }

    const sarif = JSON.parse(trimmedStdout) as SarifLog210;
    const rawFindings = normalizeSarifToFindings(
      sarif,
      toolInfo.tool,
      workspacePath
    );
    const findings = rawFindings.filter(
      (f) => !EXCLUDED_PATH_SEGMENT_RE.test(f.location.file)
    );

    return {
      tool: toolInfo.tool,
      status: "completed",
      version: toolInfo.version,
      findings,
      findingsCount: findings.length,
      durationMs: Date.now() - startedAt,
    };
  } catch (error) {
    return {
      tool: toolInfo.tool,
      status: "error",
      version: toolInfo.version,
      findings: [],
      findingsCount: 0,
      durationMs: Date.now() - startedAt,
      installHint: toolInfo.installHint,
      note: ((error as Error).message || "CLI execution failed.").slice(0, 240),
    };
  }
}

/**
 * Runs all available free-stack external CLI scanners in parallel using
 * shell-free `execFile` with 60s timeouts and strict secret redaction.
 */
export async function runExternalCliScanners(
  workspacePath: string,
  deps: {
    detectToolsFn?: () => Promise<ToolAvailabilityInfo[]>;
    execFileFn?: ExecFileLike;
  } = {}
): Promise<CliToolRunResult[]> {
  const toolInventory = await (deps.detectToolsFn ?? (() => detectAvailableTools()))();
  const execFn = deps.execFileFn
    ? wrapExecLikeToResult(deps.execFileFn)
    : defaultExecFileWithExitCode;

  const settled = await Promise.allSettled(
    toolInventory.map((info) => runSingleCliScanner(info, workspacePath, execFn))
  );

  return settled.map((res, idx) => {
    if (res.status === "fulfilled") {
      return res.value;
    }
    const toolInfo = toolInventory[idx];
    return {
      tool: toolInfo.tool,
      status: "error",
      version: toolInfo.version,
      findings: [],
      findingsCount: 0,
      durationMs: 0,
      installHint: toolInfo.installHint,
      note: (res.reason as Error)?.message?.slice(0, 240) ?? "Runner rejected.",
    };
  });
}
