import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { SupportedCodeScanner } from "../index";

const execFileAsync = promisify(execFile);

export type ExecFileLike = (
  file: string,
  args: readonly string[],
  options: {
    timeout?: number;
    maxBuffer?: number;
    windowsHide?: boolean;
    env?: NodeJS.ProcessEnv;
  }
) => Promise<{ stdout: string; stderr: string }>;

export interface ToolAvailabilityInfo {
  tool: SupportedCodeScanner;
  binary: string;
  available: boolean;
  version?: string;
  versionWarning?: string;
  installHint: string;
}

interface ToolSpec {
  tool: SupportedCodeScanner;
  envVar: string;
  defaultBinary: string;
  versionArgs: readonly string[];
  installHint: string;
}

const TOOL_SPECS: readonly ToolSpec[] = [
  {
    tool: "opengrep",
    envVar: "OPENGREP_BIN",
    defaultBinary: "opengrep",
    versionArgs: ["--version"],
    installHint:
      "brew install opengrep (or download binary from https://github.com/opengrep/opengrep/releases)",
  },
  {
    tool: "semgrep",
    envVar: "SEMGREP_BIN",
    defaultBinary: "semgrep",
    versionArgs: ["--version"],
    installHint: "pip install semgrep (or: brew install semgrep)",
  },
  {
    tool: "gitleaks",
    envVar: "GITLEAKS_BIN",
    defaultBinary: "gitleaks",
    versionArgs: ["version"],
    installHint: "winget install Gitleaks.Gitleaks (or: brew install gitleaks)",
  },
  {
    tool: "osv-scanner",
    envVar: "OSV_SCANNER_BIN",
    defaultBinary: "osv-scanner",
    versionArgs: ["--version"],
    installHint: "winget install Google.OSVScanner (or: brew install osv-scanner)",
  },
  {
    tool: "trivy",
    envVar: "TRIVY_BIN",
    defaultBinary: "trivy",
    versionArgs: ["--version"],
    installHint:
      "Install Trivy >= 0.70 from https://github.com/aquasecurity/trivy/releases (or: brew install trivy)",
  },
];

/**
 * Validates that a configured CLI binary path contains no shell metacharacters
 * or leading argument flags.
 */
export function resolveSafeBinary(
  configuredValue: string | undefined,
  defaultBinary: string
): string {
  const candidate = configuredValue?.trim() || defaultBinary;
  if (
    !candidate ||
    candidate.startsWith("-") ||
    /[;&|`$><\r\n\0]/.test(candidate)
  ) {
    throw new Error(`Unsafe scanner binary configuration: ${candidate}`);
  }
  return candidate;
}

function parseVersionString(output: string): string | undefined {
  const match = /(\d+\.\d+\.\d+(?:[-+.\w]+)?)/.exec(output);
  return match?.[1];
}

function checkTrivyVersionWarning(version?: string): string | undefined {
  if (!version) return undefined;
  const parts = version.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length >= 2 && !Number.isNaN(parts[0]) && !Number.isNaN(parts[1])) {
    if (parts[0] === 0 && parts[1] < 70) {
      return `Trivy ${version} is below the recommended 0.70+ safety floor (CVE-2026-33634). Upgrade to >= 0.70.`;
    }
  }
  return undefined;
}

export async function probeSingleTool(
  spec: ToolSpec,
  options: {
    env?: Record<string, string | undefined>;
    execFileFn?: ExecFileLike;
  } = {}
): Promise<ToolAvailabilityInfo> {
  const env = options.env ?? process.env;
  const execFn = options.execFileFn ?? execFileAsync;

  let binary: string;
  try {
    binary = resolveSafeBinary(env[spec.envVar], spec.defaultBinary);
  } catch {
    return {
      tool: spec.tool,
      binary: spec.defaultBinary,
      available: false,
      versionWarning: "Configured binary override failed safety validation.",
      installHint: spec.installHint,
    };
  }

  try {
    const { stdout, stderr } = await execFn(binary, spec.versionArgs, {
      timeout: 5_000,
      maxBuffer: 512 * 1024,
      windowsHide: true,
      env: {
        ...process.env,
        SEMGREP_SEND_METRICS: "off",
        DO_NOT_TRACK: "1",
      },
    });
    const version = parseVersionString(`${stdout}\n${stderr}`);
    const versionWarning =
      spec.tool === "trivy" ? checkTrivyVersionWarning(version) : undefined;

    return {
      tool: spec.tool,
      binary,
      available: true,
      ...(version ? { version } : {}),
      ...(versionWarning ? { versionWarning } : {}),
      installHint: spec.installHint,
    };
  } catch {
    return {
      tool: spec.tool,
      binary,
      available: false,
      installHint: spec.installHint,
    };
  }
}

/**
 * Probes PATH for Semgrep CE, Gitleaks, OSV-Scanner, and Trivy in parallel
 * using shell-free `execFile`. Never throws if binaries are absent.
 */
export async function detectAvailableTools(options?: {
  env?: Record<string, string | undefined>;
  execFileFn?: ExecFileLike;
}): Promise<ToolAvailabilityInfo[]> {
  return Promise.all(TOOL_SPECS.map((spec) => probeSingleTool(spec, options)));
}
