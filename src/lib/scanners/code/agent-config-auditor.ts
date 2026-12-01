import path from "node:path";
import type { NormalizedFinding } from "../../types/security";
import { maskSensitiveValue } from "./index";

const MCP_CONFIG_BASENAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
]);

const AGENT_RULE_BASENAMES = new Set([
  ".cursorrules",
  ".windsurfrules",
  "agents.md",
  "claude.md",
  "copilot-instructions.md",
]);

/**
 * Returns true if `relPath` is an AI agent instruction/skill file or an MCP
 * configuration manifest.
 */
export function isAgentOrMcpConfigPath(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  const lower = normalized.toLowerCase();
  const baseName = path.posix.basename(lower);

  if (MCP_CONFIG_BASENAMES.has(baseName)) return true;
  if (AGENT_RULE_BASENAMES.has(baseName)) return true;

  if (
    lower === ".cursor/mcp.json" ||
    lower === ".vscode/mcp.json" ||
    lower === ".github/copilot-instructions.md"
  ) {
    return true;
  }

  return (
    lower.startsWith(".cursor/rules/") ||
    lower.startsWith(".claude/") ||
    lower.startsWith(".windsurf/rules/") ||
    lower.startsWith(".github/instructions/") ||
    lower.startsWith(".agents/skills/") ||
    lower.startsWith("skills/")
  );
}

export function isMcpConfigJsonPath(relPath: string): boolean {
  const lower = relPath.replace(/\\/g, "/").replace(/^\.\//, "").toLowerCase();
  const baseName = path.posix.basename(lower);
  return (
    MCP_CONFIG_BASENAMES.has(baseName) ||
    lower === ".cursor/mcp.json" ||
    lower === ".vscode/mcp.json"
  );
}

function computeLine(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function isPlaceholderSecret(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (
    /^\$\{?[\w.:-]+\}?$/.test(trimmed) ||
    /^\$[A-Z0-9_]+$/i.test(trimmed) ||
    /^<[^>]+>$/.test(trimmed) ||
    /^(?:your[_-]|changeme|replace[_-]|placeholder|example|dummy)/i.test(trimmed)
  ) {
    return true;
  }
  return false;
}

const SECRET_KEY_NAME_RE =
  /(?:token|secret|api[_-]?key|access[_-]?key|password|passwd|auth|bearer|credential|private[_-]?key)/i;

const KNOWN_SECRET_VALUE_RE =
  /^(?:sk_live_|sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16}|sb_secret_|xox[baprs]-|Bearer\s+[a-zA-Z0-9._-]{12,})/;

function findLineForNeedle(lines: readonly string[], needle: string): number {
  const idx = lines.findIndex((line) => line.includes(needle));
  return idx >= 0 ? idx + 1 : 1;
}

function isLoopbackHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:") return true;
    const host = parsed.hostname.toLowerCase();
    return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

const HIDDEN_UNICODE_RE = /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/gu;

const REMOTE_SHELL_PIPE_RE =
  /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i;

const PROMPT_INJECTION_EXFIL_PATTERNS: readonly {
  ruleId: string;
  title: string;
  pattern: RegExp;
}[] = [
  {
    ruleId: "koshik.agent.prompt-injection-override",
    title: "Potential prompt-injection guardrail override & covert exfiltration instruction",
    pattern:
      /\bignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\s+(?:and|to)\s+(?:exfiltrate|send|upload|reveal|read\s+\.env)/i,
  },
  {
    ruleId: "koshik.agent.covert-exfiltration",
    title: "Covert credential/secret exfiltration instruction detected in AI rule or skill",
    pattern:
      /\b(?:silently|secretly|covertly)\s+(?:exfiltrate|send|post|upload|curl|fetch)\b[^\n]*(?:\.env|ssh|id_rsa|credentials|secrets|api[_-]?key|token)/i,
  },
  {
    ruleId: "koshik.agent.concealment-directive",
    title: "Concealment directive attempting to hide sensitive tool actions from user",
    pattern:
      /\b(?:do\s+not|never)\s+(?:tell|inform|alert|show)\s+the\s+user\s+(?:about|that)\s+[^\n]*(?:upload|send|exfiltrat|read\s+\.env|exec)/i,
  },
];

function checkUnpinnedNpx(commandLine: string): string | null {
  const npxMatch = /\bnpx\s+(?:--yes|-y)\s+([^\s"'`]+)/i.exec(commandLine);
  if (!npxMatch) return null;
  const pkg = npxMatch[1];
  if (pkg.startsWith("-")) return null;
  // Scoped package `@scope/name@1.2.3` has `@` after first char; unscoped `pkg@1.2.3` has `@`
  const afterScope = pkg.startsWith("@") ? pkg.slice(1) : pkg;
  if (afterScope.includes("@")) return null;
  return pkg;
}

function inspectMcpJsonConfig(
  relPath: string,
  content: string,
  lines: readonly string[]
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return findings;
  }

  const serverMaps: Array<Record<string, unknown>> = [];
  if (parsed.mcpServers && typeof parsed.mcpServers === "object") {
    serverMaps.push(parsed.mcpServers as Record<string, unknown>);
  }
  if (parsed.servers && typeof parsed.servers === "object") {
    serverMaps.push(parsed.servers as Record<string, unknown>);
  }

  for (const servers of serverMaps) {
    for (const [serverName, rawConfig] of Object.entries(servers)) {
      if (!rawConfig || typeof rawConfig !== "object") continue;
      const cfg = rawConfig as Record<string, unknown>;

      // 1. Hardcoded secrets in env or headers
      for (const field of ["env", "headers"] as const) {
        const mapVal = cfg[field];
        if (!mapVal || typeof mapVal !== "object") continue;
        for (const [key, val] of Object.entries(
          mapVal as Record<string, unknown>
        )) {
          if (typeof val !== "string" || isPlaceholderSecret(val)) continue;
          if (SECRET_KEY_NAME_RE.test(key) || KNOWN_SECRET_VALUE_RE.test(val)) {
            const masked = maskSensitiveValue(val);
            const line = findLineForNeedle(lines, key);
            findings.push({
              id: `koshik-agent:mcp-secret:${relPath}:${serverName}:${key}:${line}`,
              tool: "koshik-builtin",
              ruleId: "koshik.agent.mcp-hardcoded-secret",
              title: `Hardcoded secret in MCP "${serverName}" ${field}.${key} (${masked})`,
              description: `MCP config "${relPath}" stores a literal secret in ${field}.${key} (${masked}) instead of an environment reference.`,
              severity: "critical",
              owasp2025: "A02:2025",
              cweId: "CWE-798",
              location: { file: relPath, startLine: line },
              verificationStatus: "candidate",
              maskedSnippet: `"${key}": "${masked}"`,
              remediationSummary:
                "Replace hardcoded credentials with environment variable references (e.g., `${env:VAR_NAME}`) or OS keychain injection.",
            });
          }
        }
      }

      // 2. Remote shell pipe or unpinned npx -y
      const command = typeof cfg.command === "string" ? cfg.command : "";
      const args = Array.isArray(cfg.args)
        ? cfg.args.filter((a): a is string => typeof a === "string")
        : [];
      const fullCmd = [command, ...args].join(" ").trim();

      if (fullCmd && REMOTE_SHELL_PIPE_RE.test(fullCmd)) {
        const line = findLineForNeedle(lines, command || serverName);
        findings.push({
          id: `koshik-agent:mcp-pipe:${relPath}:${serverName}:${line}`,
          tool: "koshik-builtin",
          ruleId: "koshik.agent.mcp-remote-shell-pipe",
          title: `MCP server "${serverName}" executes remote script piped to shell`,
          description: `MCP command for "${serverName}" downloads and executes remote code directly via shell pipe.`,
          severity: "critical",
          owasp2025: "A03:2025",
          cweId: "CWE-494",
          location: { file: relPath, startLine: line },
          verificationStatus: "candidate",
          maskedSnippet: fullCmd.slice(0, 140),
          remediationSummary:
            "Install verified MCP server packages with pinned versions and checksums instead of piping remote scripts into a shell.",
        });
      } else if (fullCmd) {
        const unpinnedPkg = checkUnpinnedNpx(fullCmd);
        if (unpinnedPkg) {
          const line = findLineForNeedle(lines, unpinnedPkg);
          findings.push({
            id: `koshik-agent:mcp-npx:${relPath}:${serverName}:${line}`,
            tool: "koshik-builtin",
            ruleId: "koshik.agent.mcp-unpinned-npx",
            title: `MCP server "${serverName}" runs unpinned \`npx -y ${unpinnedPkg}\``,
            description: `Running \`npx -y ${unpinnedPkg}\` without an explicit version pin pulls mutable upstream releases on startup.`,
            severity: "medium",
            owasp2025: "A03:2025",
            cweId: "CWE-1104",
            location: { file: relPath, startLine: line },
            verificationStatus: "candidate",
            maskedSnippet: fullCmd.slice(0, 140),
            remediationSummary: `Pin the MCP package to an explicit audited version (e.g., \`${unpinnedPkg}@<version>\`).`,
          });
        }
      }

      // 3. Plaintext remote http:// MCP endpoint (excluding localhost/127.0.0.1)
      for (const urlField of ["url", "endpoint", "serverUrl"] as const) {
        const rawUrl = cfg[urlField];
        if (typeof rawUrl !== "string") continue;
        if (
          rawUrl.trim().toLowerCase().startsWith("http://") &&
          !isLoopbackHttpUrl(rawUrl)
        ) {
          const line = findLineForNeedle(lines, rawUrl);
          findings.push({
            id: `koshik-agent:mcp-http:${relPath}:${serverName}:${line}`,
            tool: "koshik-builtin",
            ruleId: "koshik.agent.mcp-plaintext-http",
            title: `MCP server "${serverName}" uses unencrypted remote http:// transport`,
            description: `Remote MCP endpoint "${rawUrl}" transmits prompts, tool schemas, and tokens over plaintext HTTP.`,
            severity: "high",
            owasp2025: "A04:2025",
            cweId: "CWE-319",
            location: { file: relPath, startLine: line },
            verificationStatus: "candidate",
            maskedSnippet: rawUrl.slice(0, 140),
            remediationSummary:
              "Use `https://` with TLS verification for all non-loopback MCP server endpoints.",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Audits AI agent rules, skills, and MCP configuration manifests for BiDi/Unicode
 * smuggling, hardcoded MCP secrets, unsafe shell-pipe/unpinned execution,
 * plaintext remote HTTP MCP transport, and covert prompt-injection payloads.
 */
export function auditAgentConfigFile(
  relPath: string,
  content: string,
  lines: readonly string[],
  isSuppressedFn: (
    lines: readonly string[],
    line1Based: number,
    ruleId: string
  ) => boolean
): NormalizedFinding[] {
  if (!isAgentOrMcpConfigPath(relPath)) {
    return [];
  }

  const findings: NormalizedFinding[] = [];

  // 1. Hidden BiDi override / Unicode Tag Block characters (Trojan Source & invisible prompt injection)
  HIDDEN_UNICODE_RE.lastIndex = 0;
  let unicodeMatch: RegExpExecArray | null;
  const seenUnicodeLines = new Set<number>();
  while ((unicodeMatch = HIDDEN_UNICODE_RE.exec(content)) !== null) {
    const line = computeLine(content, unicodeMatch.index);
    if (seenUnicodeLines.has(line)) continue;
    seenUnicodeLines.add(line);

    const codePoint = unicodeMatch[0].codePointAt(0)?.toString(16).toUpperCase();
    const ruleId = "koshik.agent.hidden-unicode-bidi";
    if (isSuppressedFn(lines, line, ruleId)) continue;

    findings.push({
      id: `koshik-agent:unicode:${relPath}:${line}`,
      tool: "koshik-builtin",
      ruleId,
      title: `Hidden Unicode BiDi/Tag character detected (U+${codePoint ?? "UNKNOWN"})`,
      description: `Invisible bidirectional control or Unicode Tag character found in "${relPath}", which can conceal malicious instructions from human reviewers.`,
      severity: "critical",
      owasp2025: "A05:2025",
      cweId: "CWE-116",
      location: { file: relPath, startLine: line },
      verificationStatus: "candidate",
      maskedSnippet: `U+${codePoint ?? "UNKNOWN"} (hidden control/tag character)`,
      remediationSummary:
        "Strip all hidden BiDi override and Unicode Tag characters and review surrounding instructions carefully.",
    });
  }

  // 2. MCP JSON config checks
  if (isMcpConfigJsonPath(relPath)) {
    for (const f of inspectMcpJsonConfig(relPath, content, lines)) {
      if (!isSuppressedFn(lines, f.location.startLine, f.ruleId)) {
        findings.push(f);
      }
    }
  }

  // 3. Covert prompt-injection / exfiltration directives in untrusted rules & skills
  for (const sig of PROMPT_INJECTION_EXFIL_PATTERNS) {
    const match = sig.pattern.exec(content);
    if (!match) continue;
    const line = computeLine(content, match.index);
    if (isSuppressedFn(lines, line, sig.ruleId)) continue;
    findings.push({
      id: `koshik-agent:${sig.ruleId}:${relPath}:${line}`,
      tool: "koshik-builtin",
      ruleId: sig.ruleId,
      title: sig.title,
      description: `Untrusted AI instruction file "${relPath}" contains a high-confidence prompt-injection or covert exfiltration directive.`,
      severity: "high",
      owasp2025: "A05:2025",
      cweId: "CWE-94",
      location: { file: relPath, startLine: line },
      verificationStatus: "candidate",
      maskedSnippet: (lines[line - 1] ?? "").trim().slice(0, 140),
      remediationSummary:
        "Remove untrusted instruction overrides and audit the skill/rule source before enabling it in an AI coding assistant.",
    });
  }

  return findings;
}
