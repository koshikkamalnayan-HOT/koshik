import fs from "node:fs/promises";
import path from "node:path";
import type { NormalizedFinding, Owasp2025Category, SeverityLevel } from "../../types/security";
import { auditAgentConfigFile, isAgentOrMcpConfigPath } from "./agent-config-auditor";
import { maskSensitiveValue } from "./index";

export const MAX_AUDIT_FILE_BYTES = 512 * 1024; // 512 KB
export const MAX_AUDIT_FILES = 10_000;

export const IGNORED_WORKSPACE_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  ".koshik-data",
  "coverage",
]);

export const WATCH_IGNORED_DIRS = new Set([
  ...IGNORED_WORKSPACE_DIRS,
  ".agents",
]);

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".svg",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".wasm",
  ".lockb",
  ".mp4",
  ".mp3",
]);

const CODE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
]);

const NON_SECRET_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".lock",
  ".sarif",
]);

const LOCKFILE_NAMES = [
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
];

interface SecretPatternRule {
  ruleId: string;
  label: string;
  severity: SeverityLevel;
  owasp2025: Owasp2025Category;
  cweId: string;
  pattern: RegExp;
}

const SECRET_RULES: readonly SecretPatternRule[] = [
  {
    ruleId: "koshik.secret.aws-access-key",
    label: "AWS Access Key ID",
    severity: "critical",
    owasp2025: "A02:2025",
    cweId: "CWE-798",
    pattern: /\b(AKIA[0-9A-Z]{16})\b/g,
  },
  {
    ruleId: "koshik.secret.stripe-live-key",
    label: "Stripe Live Secret Key",
    severity: "critical",
    owasp2025: "A02:2025",
    cweId: "CWE-798",
    pattern: /\b(sk_live_[0-9A-Za-z]{16,})\b/g,
  },
  {
    ruleId: "koshik.secret.github-token",
    label: "GitHub Personal Access Token",
    severity: "critical",
    owasp2025: "A02:2025",
    cweId: "CWE-798",
    pattern: /\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{40,})\b/g,
  },
  {
    ruleId: "koshik.secret.supabase-secret-key",
    label: "Supabase Secret Key",
    severity: "critical",
    owasp2025: "A01:2025",
    cweId: "CWE-798",
    pattern: /\b(sb_secret_[0-9A-Za-z_-]{20,})\b/g,
  },
  {
    ruleId: "koshik.secret.private-key-pem",
    label: "Private Key PEM Header",
    severity: "critical",
    owasp2025: "A04:2025",
    cweId: "CWE-321",
    pattern: new RegExp(
      "(-----" + "BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)",
      "g"
    ),
  },
  {
    ruleId: "koshik.secret.client-exposed-secret-env",
    label: "Privileged Secret Exposed in Client Env Prefix",
    severity: "critical",
    owasp2025: "A01:2025",
    cweId: "CWE-200",
    pattern:
      /\b((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)[A-Z0-9_]*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY|AWS_SECRET|API_SECRET|DATABASE_URL|ADMIN_KEY)[A-Z0-9_]*)\b/g,
  },
];

interface CodeSinkRule {
  ruleId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  owasp2025: Owasp2025Category;
  cweId: string;
  remediationSummary: string;
  pattern: RegExp;
}

const CODE_SINK_RULES: readonly CodeSinkRule[] = [
  {
    ruleId: "koshik.sast.command-injection-exec",
    title: "Dynamic command execution via child_process exec/execSync",
    description:
      "Using exec() or execSync() with interpolated or concatenated strings risks OS command injection.",
    severity: "critical",
    owasp2025: "A05:2025",
    cweId: "CWE-78",
    remediationSummary:
      "Replace exec/execSync with execFile/execFileSync and pass arguments as a validated string array with shell: false.",
    pattern: /\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^)\n]*\+[^)\n]*)/g,
  },
  {
    ruleId: "koshik.sast.eval-usage",
    // koshik-ignore-next-line koshik.sast.eval-usage
    title: "Dynamic code execution via eval()",
    description:
      // koshik-ignore-next-line koshik.sast.eval-usage
      "eval() executes arbitrary strings as JavaScript/Python code and enables code injection if tainted input reaches it.",
    severity: "high",
    owasp2025: "A05:2025",
    cweId: "CWE-95",
    remediationSummary:
      // koshik-ignore-next-line koshik.sast.eval-usage
      "Remove eval() and replace with structured JSON parsing or explicit dispatch tables.",
    pattern: /\b(?<!\.)eval\s*\(/g,
  },
  {
    ruleId: "koshik.sast.new-function",
    // koshik-ignore-next-line koshik.sast.new-function
    title: "Dynamic code compilation via new Function()",
    description:
      // koshik-ignore-next-line koshik.sast.new-function
      "new Function() dynamically compiles executable code from strings and bypasses CSP script controls unless unsafe-eval is enabled.",
    severity: "high",
    owasp2025: "A05:2025",
    cweId: "CWE-95",
    remediationSummary:
      // koshik-ignore-next-line koshik.sast.new-function
      "Eliminate new Function() and use static functions or safe expression parsers.",
    pattern: /\bnew\s+Function\s*\(/g,
  },
  {
    ruleId: "koshik.sast.dangerously-set-inner-html",
    // koshik-ignore-next-line koshik.sast.dangerously-set-inner-html
    title: "Raw HTML injection sink (dangerouslySetInnerHTML)",
    description:
      // koshik-ignore-next-line koshik.sast.dangerously-set-inner-html
      "dangerouslySetInnerHTML bypasses React XSS escaping unless input is sanitized with a vetted sanitizer such as DOMPurify.",
    severity: "medium",
    owasp2025: "A05:2025",
    cweId: "CWE-79",
    remediationSummary:
      "Render structured JSX elements instead of raw HTML, or sanitize untrusted HTML strictly with DOMPurify.",
    pattern: /\bdangerouslySetInnerHTML\b/g,
  },
  {
    ruleId: "koshik.sast.tls-reject-unauthorized-false",
    // koshik-ignore-next-line koshik.sast.tls-reject-unauthorized-false
    title: "TLS certificate validation disabled (rejectUnauthorized: false)",
    description:
      "Disabling TLS certificate verification exposes outbound connections to man-in-the-middle attacks.",
    severity: "high",
    owasp2025: "A04:2025",
    cweId: "CWE-295",
    remediationSummary:
      // koshik-ignore-next-line koshik.sast.tls-reject-unauthorized-false
      "Remove rejectUnauthorized: false and configure proper CA certificates instead of bypassing TLS validation.",
    pattern: /\brejectUnauthorized\s*:\s*false\b/g,
  },
  {
    ruleId: "koshik.sast.wildcard-cors",
    title: "Permissive wildcard CORS configuration in server code",
    description:
      // koshik-ignore-next-line koshik.sast.wildcard-cors
      "Server code sets Access-Control-Allow-Origin: * or origin: true, permitting cross-origin reads from any website.",
    severity: "medium",
    owasp2025: "A02:2025",
    cweId: "CWE-942",
    remediationSummary:
      "Restrict CORS to an explicit origin allowlist and never pair wildcard/reflected origins with credentials.",
    pattern:
      /(['"`])Access-Control-Allow-Origin\1\s*[:,]\s*(['"`])\*\2|\borigin\s*:\s*(?:true|['"]\*['"])/g,
  },
];

export interface BuiltinAuditResult {
  filesScanned: number;
  findings: NormalizedFinding[];
}

function toRelativePosix(workspacePath: string, fullPath: string): string {
  return path.relative(workspacePath, fullPath).replace(/\\/g, "/");
}

function computeLineNumber(content: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i++) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function normalizeSqlTableName(rawName: string): string {
  return rawName
    .replace(/"/g, "")
    .trim()
    .toLowerCase()
    .replace(/^public\./, "");
}

function auditSqlCorpus(
  targetSqlFiles: Array<{ relPath: string; content: string }>,
  contextSqlFiles: Array<{ relPath: string; content: string }> = []
): NormalizedFinding[] {
  if (targetSqlFiles.length === 0) return [];
  const findings: NormalizedFinding[] = [];

  const seenPaths = new Set<string>();
  const allSqlContents: string[] = [];
  for (const file of [...targetSqlFiles, ...contextSqlFiles]) {
    if (seenPaths.has(file.relPath)) continue;
    seenPaths.add(file.relPath);
    allSqlContents.push(file.content);
  }
  const combinedSql = allSqlContents.join("\n;\n");

  const rlsEnabledTables = new Set<string>();
  const rlsForcedTables = new Set<string>();

  const enableRe =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
  let m: RegExpExecArray | null;
  while ((m = enableRe.exec(combinedSql)) !== null) {
    rlsEnabledTables.add(normalizeSqlTableName(m[1]));
  }

  const forceRe =
    /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s+FORCE\s+ROW\s+LEVEL\s+SECURITY/gi;
  while ((m = forceRe.exec(combinedSql)) !== null) {
    rlsForcedTables.add(normalizeSqlTableName(m[1]));
  }

  const createTableRe =
    /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s*\(/gi;

  for (const file of targetSqlFiles) {
    const sqlLines = file.content.split(/\r?\n/);
    // Strip SQL -- line comments before checking CREATE TABLE / CREATE POLICY
    const cleanSql = file.content.replace(/--[^\r\n]*/g, (comment) =>
      " ".repeat(comment.length)
    );

    createTableRe.lastIndex = 0;
    while ((m = createTableRe.exec(cleanSql)) !== null) {
      const rawTable = m[1];
      const normalizedTable = normalizeSqlTableName(rawTable);
      if (normalizedTable.startsWith("pg_") || normalizedTable.startsWith("auth.")) {
        continue;
      }

      const line = computeLineNumber(cleanSql, m.index);

      if (!rlsEnabledTables.has(normalizedTable)) {
        if (!isLineSuppressed(sqlLines, line, "koshik.rls.missing-enable-rls")) {
          findings.push({
            id: `rls-static:missing-rls:${file.relPath}:${normalizedTable}:${line}`,
            tool: "rls-static",
            ruleId: "koshik.rls.missing-enable-rls",
            title: `Table "${normalizedTable}" lacks ENABLE ROW LEVEL SECURITY`,
            description: `SQL migration creates table "${rawTable}" without enabling Postgres Row-Level Security (RLS).`,
            severity: "critical",
            owasp2025: "A01:2025",
            cweId: "CWE-284",
            location: { file: file.relPath, startLine: line },
            verificationStatus: "candidate",
            maskedSnippet: `CREATE TABLE ${rawTable} (...);`,
            remediationSummary: `Add \`ALTER TABLE ${rawTable} ENABLE ROW LEVEL SECURITY;\` and \`FORCE ROW LEVEL SECURITY;\` with strict \`auth.uid()\` policies.`,
          });
        }
      } else if (!rlsForcedTables.has(normalizedTable)) {
        if (!isLineSuppressed(sqlLines, line, "koshik.rls.missing-force-rls")) {
          findings.push({
            id: `rls-static:missing-force-rls:${file.relPath}:${normalizedTable}:${line}`,
            tool: "rls-static",
            ruleId: "koshik.rls.missing-force-rls",
            title: `Table "${normalizedTable}" enables RLS without FORCE ROW LEVEL SECURITY`,
            description: `Without FORCE ROW LEVEL SECURITY, table owners and SECURITY DEFINER contexts bypass RLS policies on "${rawTable}".`,
            severity: "low",
            owasp2025: "A01:2025",
            cweId: "CWE-284",
            location: { file: file.relPath, startLine: line },
            verificationStatus: "candidate",
            maskedSnippet: `ALTER TABLE ${rawTable} ENABLE ROW LEVEL SECURITY;`,
            remediationSummary: `Add \`ALTER TABLE ${rawTable} FORCE ROW LEVEL SECURITY;\`.`,
          });
        }
      }
    }

    // Check individual CREATE POLICY statements for USING (true) / WITH CHECK (true) / user_metadata
    const policyRe = /CREATE\s+POLICY\s+[\s\S]*?;/gi;
    while ((m = policyRe.exec(cleanSql)) !== null) {
      const statement = m[0];
      const line = computeLineNumber(cleanSql, m.index);

      const isWriteOrAll =
        !/\bFOR\s+SELECT\b/i.test(statement) ||
        /\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b/i.test(statement);

      if (
        (/\bUSING\s*\(\s*true\s*\)/i.test(statement) ||
          /\bWITH\s+CHECK\s*\(\s*true\s*\)/i.test(statement)) &&
        !isLineSuppressed(sqlLines, line, "koshik.rls.permissive-policy-true")
      ) {
        findings.push({
          id: `rls-static:permissive-true:${file.relPath}:${line}`,
          tool: "rls-static",
          ruleId: "koshik.rls.permissive-policy-true",
          title: "Overly permissive RLS policy evaluates to literal true",
          description:
            "SQL RLS policy contains USING (true) or WITH CHECK (true), bypassing tenant/row isolation.",
          severity: isWriteOrAll ? "critical" : "high",
          owasp2025: "A01:2025",
          cweId: "CWE-284",
          location: { file: file.relPath, startLine: line },
          verificationStatus: "candidate",
          maskedSnippet: statement.replace(/\s+/g, " ").slice(0, 140),
          remediationSummary:
            "Replace `(true)` predicates with explicit owner/tenant checks such as `auth.uid() = user_id`.",
        });
      }

      if (
        /\b(?:raw_user_meta_data|user_metadata)\b/i.test(statement) &&
        !isLineSuppressed(sqlLines, line, "koshik.rls.mutable-user-metadata")
      ) {
        findings.push({
          id: `rls-static:user-metadata:${file.relPath}:${line}`,
          tool: "rls-static",
          ruleId: "koshik.rls.mutable-user-metadata",
          title: "RLS policy trusts mutable user_metadata claim",
          description:
            "RLS policy inspects user_metadata / raw_user_meta_data, which end users can modify directly.",
          severity: "high",
          owasp2025: "A01:2025",
          cweId: "CWE-639",
          location: { file: file.relPath, startLine: line },
          verificationStatus: "candidate",
          maskedSnippet: statement.replace(/\s+/g, " ").slice(0, 140),
          remediationSummary:
            "Store authorization roles in server-controlled `app_metadata` or a dedicated server-managed role table.",
        });
      }
    }
  }

  return findings;
}

async function auditPackageJson(
  workspacePath: string,
  fullPath: string,
  content: string
): Promise<NormalizedFinding[]> {
  const findings: NormalizedFinding[] = [];
  const relPath = toRelativePosix(workspacePath, fullPath);

  let parsed: {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };
  try {
    parsed = JSON.parse(content) as typeof parsed;
  } catch {
    return findings;
  }

  const allDeps = {
    ...(parsed.dependencies ?? {}),
    ...(parsed.devDependencies ?? {}),
  };

  for (const [pkg, rawVersion] of Object.entries(allDeps)) {
    const version = String(rawVersion).trim();
    if (
      version === "*" ||
      version.toLowerCase() === "latest" ||
      version.startsWith("http://")
    ) {
      findings.push({
        id: `koshik-builtin:unpinned-dep:${relPath}:${pkg}`,
        tool: "koshik-builtin",
        ruleId: "koshik.deps.unpinned-wildcard",
        title: `Unpinned or insecure dependency specifier for "${pkg}" (${version})`,
        description: `Dependency "${pkg}" specifies "${version}", allowing arbitrary upstream versions or unencrypted tarballs.`,
        severity: "medium",
        owasp2025: "A03:2025",
        cweId: "CWE-1104",
        location: { file: relPath, startLine: 1 },
        verificationStatus: "candidate",
        maskedSnippet: `"${pkg}": "${version}"`,
        remediationSummary:
          "Pin dependencies to explicit semver ranges backed by a committed lockfile.",
      });
    }
  }

  // Check if at least one lockfile exists alongside package.json
  const dir = path.dirname(fullPath);
  let hasLockfile = false;
  for (const lockName of LOCKFILE_NAMES) {
    try {
      await fs.access(path.join(/*turbopackIgnore: true*/ dir, lockName));
      hasLockfile = true;
      break;
    } catch {
      // Continue checking
    }
  }

  if (!hasLockfile) {
    findings.push({
      id: `koshik-builtin:missing-lockfile:${relPath}`,
      tool: "koshik-builtin",
      ruleId: "koshik.deps.missing-lockfile",
      title: "Missing dependency lockfile alongside package.json",
      description: `No lockfile (${LOCKFILE_NAMES.join(", ")}) was found in ${path.dirname(relPath) || "."}.`,
      severity: "medium",
      owasp2025: "A03:2025",
      cweId: "CWE-1395",
      location: { file: relPath, startLine: 1 },
      verificationStatus: "candidate",
      remediationSummary:
        "Generate and commit `package-lock.json` (or `pnpm-lock.yaml` / `yarn.lock`) for reproducible builds and SCA scanning.",
    });
  }

  return findings;
}

function auditNextConfig(
  relPath: string,
  content: string
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  const ignoreErrorsMatch = /\bignoreBuildErrors\s*:\s*true\b/.exec(content);
  if (ignoreErrorsMatch && !/\bheaders\s*\(/.test(content)) {
    findings.push({
      id: `koshik-builtin:next-ignore-build-errors:${relPath}`,
      tool: "koshik-builtin",
      ruleId: "koshik.config.nextjs-ignore-build-errors",
      title: "Next.js config suppresses TypeScript build errors without security headers",
      description:
        "next.config enables `ignoreBuildErrors: true` while omitting custom HTTP security headers.",
      severity: "medium",
      owasp2025: "A02:2025",
      cweId: "CWE-16",
      location: {
        file: relPath,
        startLine: computeLineNumber(content, ignoreErrorsMatch.index),
      },
      verificationStatus: "candidate",
      maskedSnippet: "ignoreBuildErrors: true",
      remediationSummary:
        "Remove `ignoreBuildErrors: true` so type-safety issues fail builds, and configure security headers.",
    });
  }

  const allowSvgMatch = /\bdangerouslyAllowSVG\s*:\s*true\b/.exec(content);
  if (allowSvgMatch && !/\bcontentSecurityPolicy\b/.test(content)) {
    findings.push({
      id: `koshik-builtin:next-allow-svg:${relPath}`,
      tool: "koshik-builtin",
      ruleId: "koshik.config.nextjs-allow-svg",
      title: "Next.js Image optimization allows SVGs without contentSecurityPolicy",
      description:
        "Enabling dangerouslyAllowSVG without a restrictive contentSecurityPolicy can permit script execution inside served SVGs.",
      severity: "medium",
      owasp2025: "A02:2025",
      cweId: "CWE-79",
      location: {
        file: relPath,
        startLine: computeLineNumber(content, allowSvgMatch.index),
      },
      verificationStatus: "candidate",
      maskedSnippet: "dangerouslyAllowSVG: true",
      remediationSummary:
        "Set `contentSecurityPolicy: \"default-src 'self'; script-src 'none'; sandbox;\"` in `images` config.",
    });
  }

  return findings;
}

const TEST_OR_FIXTURE_DIR_RE =
  /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__|mocks?|__mocks__)(?:\/|$)/i;
const TEST_OR_FIXTURE_FILE_RE = /\.(?:test|spec)\.[^/]+$/i;

/**
 * Returns true if the workspace-relative POSIX path belongs to tests, specs,
 * mocks, or fixture directories.
 */
export function isTestOrFixturePath(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!normalized) return false;
  return (
    TEST_OR_FIXTURE_DIR_RE.test(normalized) ||
    TEST_OR_FIXTURE_FILE_RE.test(normalized)
  );
}

/**
 * Loads optional `.koshikignore` rules from the workspace root.
 */
export async function loadKoshikIgnorePatterns(
  workspacePath: string
): Promise<string[]> {
  try {
    const raw = await fs.readFile(
      path.join(/*turbopackIgnore: true*/ workspacePath, ".koshikignore"),
      "utf8"
    );
    return raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith("#"));
  } catch {
    return [];
  }
}

function compileKoshikIgnoreRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*\*\//g, "__GLOBSTAR_SLASH__")
    .replace(/\*\*/g, "__GLOBSTAR__")
    .replace(/\*/g, "[^/]*")
    .replace(/\?/g, "[^/]")
    .replace(/__GLOBSTAR_SLASH__/g, "(?:.*/)?")
    .replace(/__GLOBSTAR__/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

/**
 * Evaluates a relative POSIX path against `.koshikignore` patterns.
 */
export function matchesKoshikIgnore(
  relPath: string,
  patterns: readonly string[]
): boolean {
  if (patterns.length === 0) return false;
  const normalized = relPath
    .replace(/\\/g, "/")
    .replace(/^\.\//, "")
    .replace(/\/+$/, "");
  if (!normalized) return false;
  const baseName = path.posix.basename(normalized);

  for (const rawPattern of patterns) {
    const cleaned = rawPattern.replace(/\\/g, "/").replace(/^\.\//, "");
    if (!cleaned) continue;

    if (cleaned.endsWith("/")) {
      const prefix = cleaned.slice(0, -1);
      if (
        normalized === prefix ||
        normalized.startsWith(`${prefix}/`) ||
        normalized.includes(`/${prefix}/`)
      ) {
        return true;
      }
      continue;
    }

    if (cleaned.includes("/")) {
      const regex = compileKoshikIgnoreRegex(cleaned);
      if (regex.test(normalized) || normalized.startsWith(`${cleaned}/`)) {
        return true;
      }
      continue;
    }

    const regex = compileKoshikIgnoreRegex(cleaned);
    if (regex.test(baseName) || regex.test(normalized)) {
      return true;
    }
  }

  return false;
}

const SUPPRESSION_COMMENT_RE =
  /(?:\/\/|#|--|\/\*)\s*(koshik-ignore-next-line|koshik-ignore)(?:\s+([^\r\n*]+))?/i;

export function parseInlineSuppression(lineText: string): {
  target: "same" | "next";
  rules: Set<string>;
} | null {
  const match = SUPPRESSION_COMMENT_RE.exec(lineText);
  if (!match) return null;

  const target =
    match[1].toLowerCase() === "koshik-ignore-next-line" ? "next" : "same";
  const rawTokens = (match[2] ?? "")
    .replace(/\*\/.*$/, "")
    .split(/[\s,]+/)
    .map((t) => t.trim().toLowerCase())
    .filter((t) => t.length > 0);

  const rules = new Set<string>();
  if (rawTokens.length === 0 || rawTokens.includes("all") || rawTokens.includes("*")) {
    rules.add("all");
  } else {
    for (const token of rawTokens) {
      rules.add(token);
    }
  }

  return { target, rules };
}

export function isLineSuppressed(
  lines: readonly string[],
  lineNumber1Based: number,
  ruleId: string
): boolean {
  const normalizedRule = ruleId.toLowerCase();
  const sameLine = lines[lineNumber1Based - 1];
  if (sameLine) {
    const parsed = parseInlineSuppression(sameLine);
    if (
      parsed?.target === "same" &&
      (parsed.rules.has("all") || parsed.rules.has(normalizedRule))
    ) {
      return true;
    }
  }

  const prevLine = lines[lineNumber1Based - 2];
  if (prevLine) {
    const parsed = parseInlineSuppression(prevLine);
    if (
      parsed?.target === "next" &&
      (parsed.rules.has("all") || parsed.rules.has(normalizedRule))
    ) {
      return true;
    }
  }

  return false;
}

/**
 * Checks whether a workspace-relative POSIX path sits inside an excluded build,
 * VCS, dependency, or Koshik internal directory (or `.koshikignore`).
 */
export function isIgnoredWorkspaceRelPath(
  relPath: string,
  options: {
    ignoreAgentsDir?: boolean;
    koshikIgnorePatterns?: readonly string[];
  } = {}
): boolean {
  const normalized = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!normalized || normalized === ".") return false;
  const segments = normalized.split("/");
  const ignoredSet = options.ignoreAgentsDir
    ? WATCH_IGNORED_DIRS
    : IGNORED_WORKSPACE_DIRS;

  for (const segment of segments) {
    if (ignoredSet.has(segment)) {
      return true;
    }
  }

  if (
    options.ignoreAgentsDir !== false &&
    (normalized === ".agents/skills" ||
      normalized.startsWith(".agents/skills/"))
  ) {
    return true;
  }

  if (
    options.koshikIgnorePatterns &&
    matchesKoshikIgnore(normalized, options.koshikIgnorePatterns)
  ) {
    return true;
  }

  return false;
}

/**
 * Returns true if a changed file is suitable for instant incremental checks in
 * `koshik watch` or `koshik diff`.
 */
export function isWatchableWorkspaceFile(
  relPath: string,
  koshikIgnorePatterns?: readonly string[]
): boolean {
  if (
    isIgnoredWorkspaceRelPath(relPath, {
      ignoreAgentsDir: true,
      koshikIgnorePatterns,
    })
  ) {
    return false;
  }

  const normalized = relPath.replace(/\\/g, "/");
  const baseName = path.posix.basename(normalized).toLowerCase();
  const ext = path.posix.extname(baseName);

  if (BINARY_EXTENSIONS.has(ext)) {
    return false;
  }

  if (isAgentOrMcpConfigPath(normalized)) {
    return true;
  }

  if (
    NON_SECRET_EXTENSIONS.has(ext) ||
    baseName.endsWith("-lock.json") ||
    baseName.endsWith(".sarif.json") ||
    LOCKFILE_NAMES.includes(baseName) ||
    /^security-audit-.*\.md$/i.test(baseName)
  ) {
    return false;
  }

  return true;
}

async function inspectWorkspaceFile(params: {
  workspacePath: string;
  fullPath: string;
  relPath: string;
  findings: NormalizedFinding[];
  sqlFiles: Array<{ relPath: string; content: string }>;
  includeTests?: boolean;
}): Promise<boolean> {
  const {
    workspacePath,
    fullPath,
    relPath,
    findings,
    sqlFiles,
    includeTests = false,
  } = params;
  const lowerName = path.posix.basename(relPath).toLowerCase();
  const ext = path.posix.extname(lowerName);

  // Flag committed/present .env files (excluding .env.example/.sample/.template/.dist) WITHOUT reading them
  if (
    /^\.env($|\.)/i.test(lowerName) &&
    !/\.(example|sample|template|dist)$/i.test(lowerName)
  ) {
    findings.push({
      id: `koshik-builtin:committed-env:${relPath}`,
      tool: "koshik-builtin",
      ruleId: "koshik.secret.committed-env-file",
      title: `Environment secret file present in workspace (${relPath})`,
      description: `File "${relPath}" matches .env* (non-template) and must remain untracked in .gitignore and excluded from builds.`,
      severity: "high",
      owasp2025: "A02:2025",
      cweId: "CWE-538",
      location: { file: relPath, startLine: 1 },
      verificationStatus: "candidate",
      remediationSummary:
        "Ensure `.env*` (except `!.env.example`) is in `.gitignore`, rotate any exposed values if committed to git, and store secrets in a platform secret manager.",
    });
    return true;
  }

  if (BINARY_EXTENSIONS.has(ext)) {
    return false;
  }

  // Test-fixture calibration: skip synthetic secret/SAST patterns in test/fixture paths unless --include-tests
  if (!includeTests && isTestOrFixturePath(relPath)) {
    return false;
  }

  let lstat;
  try {
    lstat = await fs.lstat(fullPath);
  } catch {
    return false;
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    return false;
  }
  if (lstat.size > MAX_AUDIT_FILE_BYTES) {
    return false;
  }

  let rawBuf: Buffer;
  try {
    rawBuf = await fs.readFile(fullPath);
  } catch {
    return false;
  }

  // Skip files containing NUL bytes (binary safety guard)
  if (rawBuf.includes(0)) {
    return false;
  }

  const content = rawBuf.toString("utf8");
  const lines = content.split(/\r?\n/);

  // 1. Secret pattern scan (skip markdown/lockfiles)
  if (!NON_SECRET_EXTENSIONS.has(ext) && !lowerName.endsWith("-lock.json")) {
    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      let hitIndex = 0;
      while ((match = rule.pattern.exec(content)) !== null) {
        const line = computeLineNumber(content, match.index);
        if (isLineSuppressed(lines, line, rule.ruleId)) {
          continue;
        }
        const masked = maskSensitiveValue(match[1]);
        findings.push({
          id: `koshik-builtin:${rule.ruleId}:${relPath}:${line}:${hitIndex}`,
          tool: "koshik-builtin",
          ruleId: rule.ruleId,
          title: `${rule.label} detected (${masked})`,
          description: `Potential ${rule.label} (${masked}) found in "${relPath}".`,
          severity: rule.severity,
          owasp2025: rule.owasp2025,
          cweId: rule.cweId,
          location: { file: relPath, startLine: line },
          verificationStatus: "candidate",
          maskedSnippet: masked,
          remediationSummary:
            "Rotate the exposed secret immediately, remove it from source/git history, and inject via server-only environment variables.",
        });
        hitIndex += 1;
      }
    }
  }

  // 2. Code Sink SAST scan
  if (CODE_EXTENSIONS.has(ext)) {
    for (const rule of CODE_SINK_RULES) {
      rule.pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      let hitIndex = 0;
      while ((match = rule.pattern.exec(content)) !== null) {
        const line = computeLineNumber(content, match.index);
        const sourceLine = (lines[line - 1] ?? "").trim();
        if (
          sourceLine.startsWith("//") ||
          sourceLine.startsWith("* ") ||
          sourceLine.startsWith("#") ||
          isLineSuppressed(lines, line, rule.ruleId)
        ) {
          continue;
        }
        findings.push({
          id: `koshik-builtin:${rule.ruleId}:${relPath}:${line}:${hitIndex}`,
          tool: "koshik-builtin",
          ruleId: rule.ruleId,
          title: rule.title,
          description: rule.description,
          severity: rule.severity,
          owasp2025: rule.owasp2025,
          cweId: rule.cweId,
          location: { file: relPath, startLine: line },
          verificationStatus: "candidate",
          maskedSnippet: sourceLine.slice(0, 140),
          remediationSummary: rule.remediationSummary,
        });
        hitIndex += 1;
      }
    }
  }

  // 3. Collect .sql files for RLS verification
  if (ext === ".sql") {
    sqlFiles.push({ relPath, content });
  }

  // 4. Dependency hygiene (package.json)
  if (lowerName === "package.json") {
    findings.push(
      ...(await auditPackageJson(workspacePath, fullPath, content))
    );
  }

  // 5. Next.js config hygiene
  if (/^next\.config\.(ts|js|mjs|cjs)$/i.test(lowerName)) {
    findings.push(
      ...auditNextConfig(relPath, content).filter(
        (f) => !isLineSuppressed(lines, f.location.startLine, f.ruleId)
      )
    );
  }

  // 6. AI agent rules, skills & MCP config hygiene
  if (isAgentOrMcpConfigPath(relPath)) {
    findings.push(
      ...auditAgentConfigFile(relPath, content, lines, isLineSuppressed)
    );
  }

  return true;
}

async function collectWorkspaceSqlFiles(
  workspacePath: string,
  excludeRelPaths: Set<string>,
  koshikIgnorePatterns: readonly string[]
): Promise<Array<{ relPath: string; content: string }>> {
  const collected: Array<{ relPath: string; content: string }> = [];
  let visited = 0;

  async function walkSql(dirPath: string): Promise<void> {
    if (visited >= MAX_AUDIT_FILES) return;
    let entries;
    try {
      entries = await fs.readdir(dirPath, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (visited >= MAX_AUDIT_FILES) return;
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(/*turbopackIgnore: true*/ dirPath, entry.name);
      const relPath = toRelativePosix(workspacePath, fullPath);

      if (entry.isDirectory()) {
        if (
          !isIgnoredWorkspaceRelPath(relPath, {
            ignoreAgentsDir: true,
            koshikIgnorePatterns,
          })
        ) {
          await walkSql(fullPath);
        }
        continue;
      }

      if (!entry.isFile() || path.extname(entry.name).toLowerCase() !== ".sql") {
        continue;
      }
      if (excludeRelPaths.has(relPath)) continue;
      if (matchesKoshikIgnore(relPath, koshikIgnorePatterns)) continue;

      visited += 1;
      try {
        const stat = await fs.stat(fullPath);
        if (stat.size > MAX_AUDIT_FILE_BYTES) continue;
        const rawBuf = await fs.readFile(fullPath);
        if (rawBuf.includes(0)) continue;
        collected.push({ relPath, content: rawBuf.toString("utf8") });
      } catch {
        // Ignore unreadable sibling SQL file
      }
    }
  }

  await walkSql(workspacePath);
  return collected;
}

/**
 * Built-in zero-dependency static auditor scanning an authorized local workspace
 * for secrets, committed `.env` files, unsafe SAST sinks, SQL/Supabase RLS gaps,
 * and dependency/Next.js config hygiene.
 */
export async function runBuiltinStaticAuditor(
  workspacePath: string,
  options: { includeTests?: boolean } = {}
): Promise<BuiltinAuditResult> {
  const findings: NormalizedFinding[] = [];
  const sqlFiles: Array<{ relPath: string; content: string }> = [];
  const koshikIgnorePatterns = await loadKoshikIgnorePatterns(workspacePath);
  let filesScanned = 0;

  async function walk(dirPath: string): Promise<void> {
    if (filesScanned >= MAX_AUDIT_FILES) return;

    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      if (filesScanned >= MAX_AUDIT_FILES) return;
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(/*turbopackIgnore: true*/ dirPath, entry.name);
      const relPath = toRelativePosix(workspacePath, fullPath);

      if (matchesKoshikIgnore(relPath, koshikIgnorePatterns)) {
        continue;
      }

      if (entry.isDirectory()) {
        if (!IGNORED_WORKSPACE_DIRS.has(entry.name) && relPath !== ".agents/skills") {
          await walk(fullPath);
        }
        continue;
      }

      if (!entry.isFile()) continue;

      const scanned = await inspectWorkspaceFile({
        workspacePath,
        fullPath,
        relPath,
        findings,
        sqlFiles,
        includeTests: options.includeTests,
      });
      if (scanned) {
        filesScanned += 1;
      }
    }
  }

  await walk(workspacePath);
  findings.push(...auditSqlCorpus(sqlFiles));

  return {
    filesScanned,
    findings,
  };
}

/**
 * Targeted incremental static auditor for `koshik watch`, `koshik diff`, and
 * `koshik fix` verification. Validates paths stay inside `workspacePath` and
 * honors `.koshikignore`, inline suppressions, and test calibration.
 */
export async function auditWorkspaceFiles(
  workspacePath: string,
  targetPaths: readonly string[],
  options: {
    ignoreAgentsDir?: boolean;
    resolveWorkspaceSqlContext?: boolean;
    includeTests?: boolean;
  } = {}
): Promise<BuiltinAuditResult> {
  const resolvedRoot = path.resolve(workspacePath);
  const findings: NormalizedFinding[] = [];
  const sqlFiles: Array<{ relPath: string; content: string }> = [];
  const seenRelPaths = new Set<string>();
  const koshikIgnorePatterns = await loadKoshikIgnorePatterns(resolvedRoot);
  let filesScanned = 0;

  for (const rawTarget of targetPaths) {
    const fullPath = path.isAbsolute(rawTarget)
      ? path.resolve(rawTarget)
      : path.resolve(resolvedRoot, rawTarget);
    const relPath = toRelativePosix(resolvedRoot, fullPath);

    if (
      !relPath ||
      relPath === "." ||
      relPath.startsWith("..") ||
      path.isAbsolute(relPath)
    ) {
      continue;
    }

    if (
      isIgnoredWorkspaceRelPath(relPath, {
        ignoreAgentsDir: options.ignoreAgentsDir ?? true,
        koshikIgnorePatterns,
      })
    ) {
      continue;
    }

    if (seenRelPaths.has(relPath)) continue;
    seenRelPaths.add(relPath);

    const scanned = await inspectWorkspaceFile({
      workspacePath: resolvedRoot,
      fullPath,
      relPath,
      findings,
      sqlFiles,
      includeTests: options.includeTests,
    });
    if (scanned) {
      filesScanned += 1;
    }
  }

  if (sqlFiles.length > 0) {
    const contextSqlFiles =
      options.resolveWorkspaceSqlContext === false
        ? []
        : await collectWorkspaceSqlFiles(
            resolvedRoot,
            new Set(sqlFiles.map((f) => f.relPath)),
            koshikIgnorePatterns
          );
    findings.push(...auditSqlCorpus(sqlFiles, contextSqlFiles));
  }

  return {
    filesScanned,
    findings,
  };
}
