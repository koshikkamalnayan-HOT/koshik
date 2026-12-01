import path from "node:path";
import readline from "node:readline";
import { resolveSafeWorkspaceFilePath } from "../lib/autofix/diff";
import { generateAllPatchPlans } from "../lib/autofix/patchers";
import { validateLocalWorkspacePath } from "../lib/github/index";
import { redactSecretsInText } from "../lib/reports/export";
import { auditWorkspaceFiles } from "../lib/scanners/code/builtin-auditor";
import {
  runCodeScanOrchestrator,
  type CodeScanOrchestratorResult,
} from "../lib/scanners/code/orchestrator";
import {
  detectAvailableTools,
  type ToolAvailabilityInfo,
} from "../lib/scanners/code/runners/detect";
import { computeSecurityScore } from "../lib/scanners/score";
import type { NormalizedFinding } from "../lib/types/security";
import { getGitChangedFiles } from "../cli/index";

export const KOSHIK_MCP_PROTOCOL_VERSION = "2024-11-05";
export const KOSHIK_MCP_SERVER_VERSION = "0.1.0";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpServerDeps {
  orchestratorFn?: (input: {
    workspacePath: string;
    includeTests?: boolean;
  }) => Promise<CodeScanOrchestratorResult>;
  detectToolsFn?: () => Promise<ToolAvailabilityInfo[]>;
  getChangedFilesFn?: (
    workspacePath: string,
    staged: boolean
  ) => Promise<string[]>;
}

const MCP_TOOLS = [
  {
    name: "koshik_scan",
    description:
      "Run a strictly defensive, local static code, secret, SQL RLS, and SCA scan on an authorized workspace directory. Returns score, grade, and redacted findings.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: {
          type: "string",
          description: "Absolute or relative path to the project directory.",
        },
        includeTests: {
          type: "boolean",
          description: "Optional. Include test/fixture paths in pattern checks.",
        },
      },
      required: ["workspaceDir"],
      additionalProperties: false,
    },
  },
  {
    name: "koshik_scan_file",
    description:
      "Run a fast incremental defensive audit on a single file (secrets, unsafe sinks, SQL RLS, AI/MCP config risks) inside an authorized workspace.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: {
          type: "string",
          description: "Project root directory.",
        },
        filePath: {
          type: "string",
          description: "Relative or in-workspace file path to audit.",
        },
      },
      required: ["workspaceDir", "filePath"],
      additionalProperties: false,
    },
  },
  {
    name: "koshik_diff",
    description:
      "Audit only git modified/untracked or staged files in an authorized git repository.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: {
          type: "string",
          description: "Git repository root directory.",
        },
        staged: {
          type: "boolean",
          description: "When true, inspect staged index changes only.",
        },
      },
      required: ["workspaceDir"],
      additionalProperties: false,
    },
  },
  {
    name: "koshik_fix_preview",
    description:
      "Generate read-only unified diff patch previews for auto-fixable findings. Never mutates files on disk.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: {
          type: "string",
          description: "Project root directory.",
        },
        includeTests: {
          type: "boolean",
          description: "Optional. Include test/fixture files.",
        },
      },
      required: ["workspaceDir"],
      additionalProperties: false,
    },
  },
  {
    name: "koshik_tools",
    description:
      "List built-in and external local security scanner engines (Opengrep, Semgrep CE, Gitleaks, OSV-Scanner, Trivy) and their install status.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
] as const;

function sanitizeFinding(finding: NormalizedFinding): NormalizedFinding {
  return {
    ...finding,
    title: redactSecretsInText(finding.title),
    description: redactSecretsInText(finding.description),
    location: {
      ...finding.location,
      file: redactSecretsInText(finding.location.file),
    },
    ...(finding.maskedSnippet
      ? { maskedSnippet: redactSecretsInText(finding.maskedSnippet) }
      : {}),
    ...(finding.remediationSummary
      ? { remediationSummary: redactSecretsInText(finding.remediationSummary) }
      : {}),
  };
}

function mcpTextResult(payload: unknown, isError = false) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload, null, 2),
      },
    ],
    ...(isError ? { isError: true } : {}),
  };
}

function requireStringArg(
  args: Record<string, unknown>,
  key: string
): string {
  const value = args[key];
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`Missing or invalid required string argument "${key}".`);
  }
  return value.trim();
}

async function executeMcpToolCall(
  name: string,
  args: Record<string, unknown>,
  deps: McpServerDeps
) {
  switch (name) {
    case "koshik_tools": {
      const detect = deps.detectToolsFn ?? detectAvailableTools;
      const tools = await detect();
      return mcpTextResult({
        builtin: {
          tool: "koshik-builtin",
          available: true,
          version: "1.0.0",
        },
        tools,
      });
    }

    case "koshik_scan": {
      const rawDir = requireStringArg(args, "workspaceDir");
      const includeTests = Boolean(args.includeTests);
      const validated = await validateLocalWorkspacePath(path.resolve(rawDir));
      const orchestrate = deps.orchestratorFn ?? runCodeScanOrchestrator;
      const res = await orchestrate({
        workspacePath: validated.resolvedPath,
        includeTests,
      });
      return mcpTextResult({
        workspacePath: res.workspacePath,
        scannedAtIso: res.scannedAtIso,
        filesScanned: res.filesScanned,
        scoreSummary: res.scoreSummary,
        toolStatuses: res.toolStatuses,
        findings: res.findings.map(sanitizeFinding),
      });
    }

    case "koshik_scan_file": {
      const rawDir = requireStringArg(args, "workspaceDir");
      const rawFile = requireStringArg(args, "filePath");
      const validated = await validateLocalWorkspacePath(path.resolve(rawDir));
      const relPath = path.isAbsolute(rawFile)
        ? path.relative(validated.resolvedPath, path.resolve(rawFile))
        : rawFile;
      const resolvedFile = await resolveSafeWorkspaceFilePath(
        validated.resolvedPath,
        relPath
      );
      const safeRel = path
        .relative(validated.resolvedPath, resolvedFile)
        .replace(/\\/g, "/");

      const audit = await auditWorkspaceFiles(validated.resolvedPath, [safeRel], {
        ignoreAgentsDir: false,
        resolveWorkspaceSqlContext: true,
        includeTests: true,
      });
      return mcpTextResult({
        workspacePath: validated.resolvedPath,
        file: safeRel,
        filesScanned: audit.filesScanned,
        findings: audit.findings.map(sanitizeFinding),
      });
    }

    case "koshik_diff": {
      const rawDir = requireStringArg(args, "workspaceDir");
      const staged = Boolean(args.staged);
      const validated = await validateLocalWorkspacePath(path.resolve(rawDir));
      const changed = deps.getChangedFilesFn
        ? await deps.getChangedFilesFn(validated.resolvedPath, staged)
        : await getGitChangedFiles(validated.resolvedPath, { staged });

      const audit =
        changed.length > 0
          ? await auditWorkspaceFiles(validated.resolvedPath, changed, {
              ignoreAgentsDir: true,
              resolveWorkspaceSqlContext: true,
            })
          : { filesScanned: 0, findings: [] };

      const findings = audit.findings.map(sanitizeFinding);
      return mcpTextResult({
        workspacePath: validated.resolvedPath,
        staged,
        changedFiles: changed,
        filesScanned: audit.filesScanned,
        scoreSummary: computeSecurityScore(findings),
        findings,
      });
    }

    case "koshik_fix_preview": {
      const rawDir = requireStringArg(args, "workspaceDir");
      const includeTests = Boolean(args.includeTests);
      const validated = await validateLocalWorkspacePath(path.resolve(rawDir));
      const orchestrate = deps.orchestratorFn ?? runCodeScanOrchestrator;
      const res = await orchestrate({
        workspacePath: validated.resolvedPath,
        includeTests,
      });
      const plans = await generateAllPatchPlans({
        workspacePath: validated.resolvedPath,
        findings: res.findings,
        repository: path.basename(validated.resolvedPath) || "local",
        targetBranch: validated.defaultBranch,
      });

      return mcpTextResult({
        workspacePath: validated.resolvedPath,
        readOnly: true,
        totalFindings: res.findings.length,
        previewCount: plans.length,
        previews: plans.map((plan) => ({
          proposalId: plan.proposal.proposalId,
          findingId: plan.proposal.findingId,
          ruleId: plan.ruleId,
          filePath: plan.filePath,
          summary: plan.summary,
          unifiedDiff: redactSecretsInText(plan.proposal.unifiedDiff),
          applyCommand: `npx koshik fix "${validated.resolvedPath}" --apply --id ${plan.proposal.proposalId}`,
        })),
      });
    }

    default:
      return null;
  }
}

/**
 * Handles a single JSON-RPC 2.0 MCP message. Returns `null` for notifications
 * (which have no `id`).
 */
export async function handleMcpJsonRpcMessage(
  rawMessage: unknown,
  deps: McpServerDeps = {}
): Promise<JsonRpcResponse | null> {
  if (!rawMessage || typeof rawMessage !== "object") {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid JSON-RPC request." },
    };
  }

  const msg = rawMessage as Partial<JsonRpcRequest>;
  const hasId = msg.id !== undefined && msg.id !== null;
  const id = hasId ? (msg.id as string | number) : null;

  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (!hasId) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 envelope." },
    };
  }

  // Notifications without an id must not receive a response
  if (!hasId && msg.method.startsWith("notifications/")) {
    return null;
  }

  switch (msg.method) {
    case "initialize":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: KOSHIK_MCP_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: {
            name: "koshik-mcp",
            version: KOSHIK_MCP_SERVER_VERSION,
          },
        },
      };

    case "ping":
      return {
        jsonrpc: "2.0",
        id,
        result: {},
      };

    case "tools/list":
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOLS },
      };

    case "tools/call": {
      const params = (msg.params ?? {}) as Record<string, unknown>;
      const toolName = typeof params.name === "string" ? params.name : "";
      const args =
        params.arguments && typeof params.arguments === "object"
          ? (params.arguments as Record<string, unknown>)
          : {};

      if (!toolName) {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32602, message: "Missing tool name in tools/call." },
        };
      }

      try {
        const result = await executeMcpToolCall(toolName, args, deps);
        if (!result) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown MCP tool: ${toolName}` },
          };
        }
        return { jsonrpc: "2.0", id, result };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: mcpTextResult(
            { error: (err as Error).message || "Tool execution failed." },
            true
          ),
        };
      }
    }

    default:
      if (!hasId) return null;
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method not found: ${msg.method}` },
      };
  }
}

/**
 * Starts the zero-dependency MCP JSON-RPC 2.0 server over stdio.
 * Writes ONLY protocol frames to `stdout`; diagnostics go strictly to `stderr`.
 */
export async function startMcpStdioServer(
  deps: McpServerDeps & {
    stdin?: NodeJS.ReadableStream;
    writeStdoutLine?: (line: string) => void;
    writeStderr?: (text: string) => void;
  } = {}
): Promise<void> {
  const stdin = deps.stdin ?? process.stdin;
  const writeStdoutLine =
    deps.writeStdoutLine ?? ((line: string) => process.stdout.write(`${line}\n`));
  const writeStderr =
    deps.writeStderr ?? ((text: string) => process.stderr.write(text));

  const rl = readline.createInterface({
    input: stdin,
    crlfDelay: Infinity,
  });

  for await (const rawLine of rl) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      const errResp: JsonRpcResponse = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      };
      writeStdoutLine(JSON.stringify(errResp));
      continue;
    }

    try {
      const response = await handleMcpJsonRpcMessage(parsed, deps);
      if (response) {
        writeStdoutLine(JSON.stringify(response));
      }
    } catch (err) {
      writeStderr(`[koshik-mcp] Unexpected error: ${(err as Error).message}\n`);
    }
  }
}
