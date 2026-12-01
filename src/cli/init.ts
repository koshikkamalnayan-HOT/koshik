import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateLocalWorkspacePath } from "../lib/github/index";

export type InitTarget =
  | "antigravity"
  | "claude"
  | "cursor"
  | "windsurf"
  | "copilot"
  | "codex"
  | "all";

export const VALID_INIT_TARGETS: ReadonlySet<InitTarget> = new Set([
  "antigravity",
  "claude",
  "cursor",
  "windsurf",
  "copilot",
  "codex",
  "all",
]);

export interface InitActionItem {
  filePath: string;
  status:
    | "created"
    | "updated"
    | "skipped"
    | "would-create"
    | "would-overwrite"
    | "would-skip";
  detail?: string;
}

export interface KoshikInitResult {
  workspacePath: string;
  target: InitTarget;
  dryRun: boolean;
  actions: InitActionItem[];
}

const DEFAULT_SKILL_SOURCE_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../skills/koshik"
);

const KOSHIK_CURSOR_MDC = `---
description: Koshik strictly defensive security review, MCP/AI config audit, and approval-gated remediation rules
globs:
alwaysApply: true
---

# Koshik Defensive Security Guard

When writing, editing, or reviewing code, SQL migrations, or MCP/AI configs:

1. **Access Control & Tenant Scoping**: Derive \`userId\` / tenant IDs exclusively from verified server sessions—never from request bodies or query parameters. Enforce ownership predicates in every query and \`ENABLE\` + \`FORCE ROW LEVEL SECURITY\` on Supabase/Postgres tables.
2. **Secret Hygiene**: Never hardcode credentials, tokens, or \`SERVICE_ROLE\` keys, and never expose privileged secrets under \`NEXT_PUBLIC_\`, \`VITE_\`, or \`REACT_APP_\` prefixes.
3. **Safe Execution & Transport**: Use \`execFile\` (never \`exec\` / \`shell: true\`), avoid \`eval\` / dynamic \`Function\` compilation / unsanitized HTML injection, never disable TLS certificate validation, and never pair wildcard/reflected CORS with \`credentials: true\`.
4. **Live Verification**: Use the \`koshik\` MCP server (\`koshik_scan_file\`, \`koshik_scan\`, \`koshik_fix_preview\`) or \`npx koshik guard --file <path>\` after edits. Never apply fixes or modify code without explicit human confirmation.
`;

const KOSHIK_WINDSURF_RULE = `# Koshik Defensive Security Rules

- Enforce server-derived authentication and per-user/tenant ownership checks on every API route and database query.
- Require \`ENABLE ROW LEVEL SECURITY\` and \`FORCE ROW LEVEL SECURITY\` on all SQL migrations.
- Never hardcode secrets or expose privileged env vars to client bundles (\`NEXT_PUBLIC_\`, \`VITE_\`).
- Reject \`exec\`, \`eval\`, dynamic \`Function\` compilation, disabled TLS verification, and wildcard CORS with credentials.
- Audit AI/MCP configs for hidden BiDi Unicode characters, hardcoded env tokens, \`curl | sh\`, and plaintext remote \`http://\` endpoints.
- Always run \`npx koshik scan .\` or \`npx koshik fix --dry-run\` and request explicit developer approval before applying patches.
`;

const KOSHIK_COPILOT_INSTRUCTIONS = `# Koshik Defensive Security Instructions

Follow these strictly defensive security guardrails across all edits and code reviews:

1. **Verify Ownership & Auth Server-Side**: Never trust client-supplied \`userId\`, \`role\`, prices, or workflow state.
2. **Zero Command/Code Injection**: Use \`execFile\` with validated argument arrays (\`shell: false\`); avoid \`eval\`, dynamic \`Function\` compilation, and unsanitized HTML injection.
3. **Database & RLS**: Parameterize all SQL queries and enforce \`ENABLE\` + \`FORCE ROW LEVEL SECURITY\` with \`auth.uid()\` predicates.
4. **Secrets & MCP Hygiene**: Store secrets in server-only environment variables; never commit \`.env\` files or literal tokens in \`.mcp.json\`.
5. **Local Verification**: Run \`npx koshik diff\` or \`npx koshik scan .\` and preview patches with \`npx koshik fix --dry-run\` before requesting approval.
`;

const KOSHIK_AGENTS_MD = `# Koshik Security Instructions (AGENTS.md)

<!-- BEGIN:koshik-security -->
This repository uses **Koshik** (100% free, zero-API-key, strictly defensive security guard).

## Mandatory Guardrails
- **Auth & IDOR (A01:2025)**: Derive user/tenant identity from verified server sessions only; enforce ownership in every query and \`FORCE ROW LEVEL SECURITY\` in SQL migrations.
- **Secrets & Config (A02:2025)**: Never hardcode secrets or expose privileged keys via client prefixes (\`NEXT_PUBLIC_\`, \`VITE_\`, \`REACT_APP_\`).
- **Injection & Sinks (A05:2025)**: Use \`execFile\` (\`shell: false\`), avoid \`eval\` / dynamic \`Function\` compilation, sanitize HTML, and never disable TLS certificate validation.
- **AI & MCP Safety**: Keep MCP servers pinned, use \`https://\` for remote endpoints, and never embed literal tokens in MCP JSON files.

## Local Commands & MCP
- Live single-file guard: \`npx koshik guard --file <path>\`
- Full scan: \`npx koshik scan .\`
- Safe patch preview: \`npx koshik fix . --dry-run\`
- MCP stdio server: \`npx koshik mcp\`
<!-- END:koshik-security -->
`;

const KOSHIK_CLAUDE_HOOKS_EXAMPLE = {
  hooks: {
    PostToolUse: [
      {
        matcher: "Write|Edit|MultiEdit",
        hooks: [
          {
            type: "command",
            command:
              "node ./bin/koshik.mjs guard --file \"$TOOL_INPUT_FILE_PATH\" --fail-on high",
          },
        ],
      },
    ],
  },
};

async function fileExists(targetPath: string): Promise<boolean> {
  try {
    await fs.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

async function listRelativeFiles(rootDir: string): Promise<string[]> {
  const results: string[] = [];
  async function walk(dir: string) {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        results.push(path.relative(rootDir, full).replace(/\\/g, "/"));
      }
    }
  }
  await walk(rootDir);
  return results;
}

async function writeManagedFile(params: {
  workspacePath: string;
  relPath: string;
  content: string;
  dryRun: boolean;
  force: boolean;
}): Promise<InitActionItem> {
  const fullPath = path.join(params.workspacePath, params.relPath);
  const exists = await fileExists(fullPath);

  if (exists && !params.force) {
    return {
      filePath: params.relPath,
      status: params.dryRun ? "would-skip" : "skipped",
      detail: "Already exists (pass --force to overwrite)",
    };
  }

  if (params.dryRun) {
    return {
      filePath: params.relPath,
      status: exists ? "would-overwrite" : "would-create",
    };
  }

  await fs.mkdir(path.dirname(fullPath), { recursive: true });
  await fs.writeFile(fullPath, params.content, "utf8");
  return {
    filePath: params.relPath,
    status: exists ? "updated" : "created",
  };
}

async function mergeMcpConfigFile(params: {
  workspacePath: string;
  relPath: string;
  rootKey: "mcpServers" | "servers";
  serverEntry: Record<string, unknown>;
  dryRun: boolean;
  force: boolean;
}): Promise<InitActionItem> {
  const fullPath = path.join(params.workspacePath, params.relPath);
  const exists = await fileExists(fullPath);

  let parsed: Record<string, unknown> = {};
  if (exists) {
    try {
      const raw = await fs.readFile(fullPath, "utf8");
      const json = JSON.parse(raw) as unknown;
      if (json && typeof json === "object" && !Array.isArray(json)) {
        parsed = json as Record<string, unknown>;
      }
    } catch {
      if (!params.force) {
        return {
          filePath: params.relPath,
          status: params.dryRun ? "would-skip" : "skipped",
          detail: "Existing JSON could not be parsed (pass --force to overwrite)",
        };
      }
    }
  }

  const existingServers =
    parsed[params.rootKey] && typeof parsed[params.rootKey] === "object"
      ? (parsed[params.rootKey] as Record<string, unknown>)
      : {};

  if (existingServers.koshik && !params.force) {
    return {
      filePath: params.relPath,
      status: params.dryRun ? "would-skip" : "skipped",
      detail: "Koshik MCP server already configured (pass --force to update)",
    };
  }

  if (params.dryRun) {
    return {
      filePath: params.relPath,
      status: exists ? "would-overwrite" : "would-create",
    };
  }

  const nextJson = {
    ...parsed,
    [params.rootKey]: {
      ...existingServers,
      koshik: params.serverEntry,
    },
  };

  await fs.mkdir(path.dirname(fullPath), { recursive: true });
  await fs.writeFile(
    fullPath,
    `${JSON.stringify(nextJson, null, 2)}\n`,
    "utf8"
  );

  return {
    filePath: params.relPath,
    status: exists ? "updated" : "created",
  };
}

async function copySkillTree(params: {
  workspacePath: string;
  skillSourceDir: string;
  destRelBase: string;
  dryRun: boolean;
  force: boolean;
}): Promise<InitActionItem[]> {
  const files = await listRelativeFiles(params.skillSourceDir);
  const actions: InitActionItem[] = [];
  for (const rel of files) {
    const content = await fs.readFile(
      path.join(params.skillSourceDir, rel),
      "utf8"
    );
    actions.push(
      await writeManagedFile({
        workspacePath: params.workspacePath,
        relPath: path.posix.join(params.destRelBase, rel),
        content,
        dryRun: params.dryRun,
        force: params.force,
      })
    );
  }
  return actions;
}

/**
 * Installs native Koshik skills, MCP configs, and security rules for Antigravity,
 * Claude Code, Cursor, Windsurf, VS Code Copilot, and Codex/AGENTS.md.
 */
export async function runKoshikInit(options: {
  target: InitTarget;
  targetDir: string;
  dryRun?: boolean;
  force?: boolean;
  skillSourceDir?: string;
}): Promise<KoshikInitResult> {
  const validated = await validateLocalWorkspacePath(
    path.resolve(options.targetDir)
  );
  const workspacePath = validated.resolvedPath;
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);
  const skillSourceDir = options.skillSourceDir ?? DEFAULT_SKILL_SOURCE_DIR;

  const targets = new Set<Exclude<InitTarget, "all">>(
    options.target === "all"
      ? ["antigravity", "claude", "cursor", "windsurf", "copilot", "codex"]
      : [options.target]
  );

  const actions: InitActionItem[] = [];

  if (targets.has("antigravity")) {
    actions.push(
      ...(await copySkillTree({
        workspacePath,
        skillSourceDir,
        destRelBase: ".agents/skills/koshik",
        dryRun,
        force,
      }))
    );
  }

  if (targets.has("claude")) {
    actions.push(
      ...(await copySkillTree({
        workspacePath,
        skillSourceDir,
        destRelBase: ".claude/skills/koshik",
        dryRun,
        force,
      }))
    );
    actions.push(
      await mergeMcpConfigFile({
        workspacePath,
        relPath: ".mcp.json",
        rootKey: "mcpServers",
        serverEntry: {
          command: "npx",
          args: ["-y", "koshik@0.1.0", "mcp"],
        },
        dryRun,
        force,
      })
    );
    actions.push(
      await writeManagedFile({
        workspacePath,
        relPath: ".claude/koshik-hooks.example.json",
        content: `${JSON.stringify(KOSHIK_CLAUDE_HOOKS_EXAMPLE, null, 2)}\n`,
        dryRun,
        force,
      })
    );
  }

  if (targets.has("cursor")) {
    actions.push(
      await writeManagedFile({
        workspacePath,
        relPath: ".cursor/rules/koshik-security.mdc",
        content: KOSHIK_CURSOR_MDC,
        dryRun,
        force,
      })
    );
    actions.push(
      await mergeMcpConfigFile({
        workspacePath,
        relPath: ".cursor/mcp.json",
        rootKey: "mcpServers",
        serverEntry: {
          command: "npx",
          args: ["-y", "koshik@0.1.0", "mcp"],
        },
        dryRun,
        force,
      })
    );
  }

  if (targets.has("windsurf")) {
    actions.push(
      await writeManagedFile({
        workspacePath,
        relPath: ".windsurf/rules/koshik-security.md",
        content: KOSHIK_WINDSURF_RULE,
        dryRun,
        force,
      })
    );
  }

  if (targets.has("copilot")) {
    actions.push(
      await writeManagedFile({
        workspacePath,
        relPath: ".github/copilot-instructions.md",
        content: KOSHIK_COPILOT_INSTRUCTIONS,
        dryRun,
        force,
      })
    );
    actions.push(
      await mergeMcpConfigFile({
        workspacePath,
        relPath: ".vscode/mcp.json",
        rootKey: "servers",
        serverEntry: {
          type: "stdio",
          command: "npx",
          args: ["-y", "koshik@0.1.0", "mcp"],
        },
        dryRun,
        force,
      })
    );
  }

  if (targets.has("codex")) {
    actions.push(
      await writeManagedFile({
        workspacePath,
        relPath: "AGENTS.md",
        content: KOSHIK_AGENTS_MD,
        dryRun,
        force,
      })
    );
  }

  return {
    workspacePath,
    target: options.target,
    dryRun,
    actions,
  };
}
