import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { NormalizedFinding, PatchProposal } from "../types/security";
import { createUnifiedDiff, resolveSafeWorkspaceFilePath } from "./diff";

export interface GeneratedPatchPlan {
  proposal: PatchProposal;
  filePath: string;
  beforeContent: string;
  afterContent: string;
  summary: string;
  ruleId: string;
}

async function readFileIfExists(fullPath: string): Promise<string | null> {
  try {
    return await fs.readFile(fullPath, "utf8");
  } catch {
    return null;
  }
}

function buildPlan(params: {
  finding: NormalizedFinding;
  filePath: string;
  beforeContent: string;
  afterContent: string;
  summary: string;
  rationale: string;
  repository: string;
  targetBranch: string;
}): GeneratedPatchPlan | null {
  if (params.beforeContent === params.afterContent) {
    return null;
  }

  const unifiedDiff = createUnifiedDiff(
    params.filePath,
    params.beforeContent,
    params.afterContent
  );
  if (!unifiedDiff) {
    return null;
  }

  const proposalId = `patch-${crypto
    .createHash("sha256")
    .update(`${params.finding.id}:${params.filePath}`)
    .digest("hex")
    .slice(0, 12)}`;

  const proposal: PatchProposal = {
    proposalId,
    findingId: params.finding.id,
    repository: params.repository,
    targetBranch: params.targetBranch,
    filePath: params.filePath,
    unifiedDiff,
    rationale: params.rationale,
    requiresApproval: true,
    approved: false,
  };

  return {
    proposal,
    filePath: params.filePath,
    beforeContent: params.beforeContent,
    afterContent: params.afterContent,
    summary: params.summary,
    ruleId: params.finding.ruleId,
  };
}

function patchGitignore(beforeContent: string): string {
  const eol = beforeContent.includes("\r\n") ? "\r\n" : "\n";
  const lines = beforeContent.length > 0 ? beforeContent.split(/\r?\n/) : [];
  const trimmedSet = new Set(lines.map((l) => l.trim()));

  const additions: string[] = [];
  if (!trimmedSet.has(".env*") && !trimmedSet.has(".env")) {
    additions.push(".env*");
  }
  if (!trimmedSet.has("!.env.example")) {
    additions.push("!.env.example");
  }
  if (!trimmedSet.has(".koshik-data/") && !trimmedSet.has(".koshik-data")) {
    additions.push(".koshik-data/");
  }

  if (additions.length === 0) return beforeContent;

  const trimmedEnd = beforeContent.replace(/\s+$/, "");
  const header =
    trimmedEnd.length > 0
      ? `${trimmedEnd}${eol}${eol}# Koshik Secret & Local State Hygiene${eol}`
      : `# Koshik Secret & Local State Hygiene${eol}`;
  return `${header}${additions.join(eol)}${eol}`;
}

function patchRejectUnauthorized(
  content: string,
  targetLine1Based: number
): string {
  const lines = content.split(/\r?\n/);
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const idx = Math.max(0, Math.min(lines.length - 1, targetLine1Based - 1));
  const line = lines[idx];
  if (!/\brejectUnauthorized\s*:\s*false\b/.test(line)) {
    return content;
  }
  lines[idx] = line.replace(
    /\brejectUnauthorized\s*:\s*false\b/,
    "rejectUnauthorized: true"
  );
  return lines.join(eol);
}

function extractSqlTableFromFinding(finding: NormalizedFinding): string | null {
  const titleMatch = /Table "([^"]+)"/.exec(finding.title);
  if (titleMatch?.[1]) return titleMatch[1];

  const snippetMatch =
    /(?:CREATE|ALTER)\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?([a-zA-Z0-9_."]+)/i.exec(
      finding.maskedSnippet ?? ""
    );
  return snippetMatch?.[1] ?? null;
}

function patchSqlRls(content: string, finding: NormalizedFinding): string {
  const rawTable = extractSqlTableFromFinding(finding);
  if (!rawTable) return content;

  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const safeTable = rawTable.replace(/[^a-zA-Z0-9_."]/g, "");
  if (!safeTable) return content;

  const enableStmt = `ALTER TABLE ${safeTable} ENABLE ROW LEVEL SECURITY;`;
  const forceStmt = `ALTER TABLE ${safeTable} FORCE ROW LEVEL SECURITY;`;

  const additions: string[] = [];
  const enableRe = new RegExp(
    `ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:public\\.)?${safeTable.replace(/^public\./i, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`,
    "i"
  );
  const forceRe = new RegExp(
    `ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:public\\.)?${safeTable.replace(/^public\./i, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s+FORCE\\s+ROW\\s+LEVEL\\s+SECURITY`,
    "i"
  );

  if (!enableRe.test(content)) {
    additions.push(enableStmt);
  }
  if (!forceRe.test(content)) {
    additions.push(forceStmt);
  }

  if (additions.length === 0) return content;

  if (!enableRe.test(content)) {
    additions.push(
      `-- TODO: Review and tailor least-privilege policy for ${safeTable}:`,
      `-- CREATE POLICY "${safeTable.replace(/[^a-zA-Z0-9_]/g, "_")}_owner_only" ON ${safeTable}`,
      `--   FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);`
    );
  }

  const trimmedEnd = content.replace(/\s+$/, "");
  return `${trimmedEnd}${eol}${eol}${additions.join(eol)}${eol}`;
}

function patchNextConfig(content: string, ruleId: string): string {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  if (ruleId === "koshik.config.nextjs-ignore-build-errors") {
    return content.replace(
      /\bignoreBuildErrors\s*:\s*true\b/,
      "ignoreBuildErrors: false"
    );
  }
  if (ruleId === "koshik.config.nextjs-allow-svg") {
    return content.replace(
      /(dangerouslyAllowSVG\s*:\s*true\s*,?)/,
      `$1${eol}    contentSecurityPolicy: "default-src 'self'; script-src 'none'; sandbox;",`
    );
  }
  return content;
}

async function patchPackageJson(
  workspacePath: string,
  relPath: string,
  content: string,
  finding: NormalizedFinding
): Promise<string> {
  const snippetMatch = /"([^"]+)"\s*:\s*"([^"]+)"/.exec(
    finding.maskedSnippet ?? ""
  );
  if (!snippetMatch) return content;
  const [, pkg, specifier] = snippetMatch;

  if (specifier.startsWith("http://")) {
    const upgraded = `https://${specifier.slice("http://".length)}`;
    return content.replace(
      `"${pkg}": "${specifier}"`,
      `"${pkg}": "${upgraded}"`
    );
  }

  // Try pinning from package-lock.json if present alongside package.json
  const lockPath = path.join(
    path.dirname(path.resolve(workspacePath, relPath)),
    "package-lock.json"
  );
  const lockRaw = await readFileIfExists(lockPath);
  if (lockRaw) {
    try {
      const lock = JSON.parse(lockRaw) as {
        packages?: Record<string, { version?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };
      const lockedVer =
        lock.packages?.[`node_modules/${pkg}`]?.version ??
        lock.dependencies?.[pkg]?.version;
      if (lockedVer && /^[0-9]+\.[0-9]+\.[0-9]+/.test(lockedVer)) {
        return content.replace(
          `"${pkg}": "${specifier}"`,
          `"${pkg}": "^${lockedVer}"`
        );
      }
    } catch {
      // Ignore malformed lockfile
    }
  }

  return content;
}

/**
 * Generates a deterministic, approval-gated patch plan for a supported finding.
 * Returns `null` when a finding requires manual code refactoring.
 */
export async function generatePatchPlanForFinding(params: {
  workspacePath: string;
  finding: NormalizedFinding;
  repository?: string;
  targetBranch?: string;
}): Promise<GeneratedPatchPlan | null> {
  const {
    workspacePath,
    finding,
    repository = path.basename(workspacePath) || "local",
    targetBranch = "main",
  } = params;

  const targetRelPath =
    finding.ruleId === "koshik.secret.committed-env-file"
      ? ".gitignore"
      : finding.location.file;

  let resolvedPath: string;
  try {
    resolvedPath = await resolveSafeWorkspaceFilePath(
      workspacePath,
      targetRelPath
    );
  } catch {
    return null;
  }

  const existingContent = await readFileIfExists(resolvedPath);

  if (finding.ruleId === "koshik.secret.committed-env-file") {
    const before = existingContent ?? "";
    const after = patchGitignore(before);
    return buildPlan({
      finding,
      filePath: ".gitignore",
      beforeContent: before,
      afterContent: after,
      summary: "Harden .gitignore to exclude .env* and .koshik-data/.",
      rationale:
        "Ensure environment files and local scan state remain untracked (while preserving .env.example).",
      repository,
      targetBranch,
    });
  }

  if (existingContent === null) {
    return null;
  }

  if (finding.ruleId === "koshik.sast.tls-reject-unauthorized-false") {
    const after = patchRejectUnauthorized(
      existingContent,
      finding.location.startLine
    );
    return buildPlan({
      finding,
      filePath: targetRelPath,
      beforeContent: existingContent,
      afterContent: after,
      summary: "Re-enable TLS certificate validation (rejectUnauthorized: true).",
      rationale:
        "Restores certificate chain and hostname verification to prevent MITM interception (CWE-295).",
      repository,
      targetBranch,
    });
  }

  if (
    finding.ruleId === "koshik.rls.missing-enable-rls" ||
    finding.ruleId === "koshik.rls.missing-force-rls"
  ) {
    const after = patchSqlRls(existingContent, finding);
    return buildPlan({
      finding,
      filePath: targetRelPath,
      beforeContent: existingContent,
      afterContent: after,
      summary: "Enable and force Postgres Row-Level Security (RLS).",
      rationale:
        "Enforces ENABLE ROW LEVEL SECURITY and FORCE ROW LEVEL SECURITY on the migration table (OWASP A01:2025).",
      repository,
      targetBranch,
    });
  }

  if (
    finding.ruleId === "koshik.config.nextjs-ignore-build-errors" ||
    finding.ruleId === "koshik.config.nextjs-allow-svg"
  ) {
    const after = patchNextConfig(existingContent, finding.ruleId);
    return buildPlan({
      finding,
      filePath: targetRelPath,
      beforeContent: existingContent,
      afterContent: after,
      summary: "Harden Next.js build/image security configuration.",
      rationale:
        "Removes unsafe build error suppression or adds strict sandboxed CSP for SVG image responses.",
      repository,
      targetBranch,
    });
  }

  if (finding.ruleId === "koshik.deps.unpinned-wildcard") {
    const after = await patchPackageJson(
      workspacePath,
      targetRelPath,
      existingContent,
      finding
    );
    return buildPlan({
      finding,
      filePath: targetRelPath,
      beforeContent: existingContent,
      afterContent: after,
      summary: "Pin or upgrade insecure dependency specifier in package.json.",
      rationale:
        "Replaces unencrypted http:// tarball URL or unpinned specifier using lockfile version.",
      repository,
      targetBranch,
    });
  }

  return null;
}

/**
 * Generates deterministic patch plans for all auto-fixable findings in a scan.
 */
export async function generateAllPatchPlans(params: {
  workspacePath: string;
  findings: readonly NormalizedFinding[];
  repository?: string;
  targetBranch?: string;
}): Promise<GeneratedPatchPlan[]> {
  const plans: GeneratedPatchPlan[] = [];
  const seenKeys = new Set<string>();

  for (const finding of params.findings) {
    const plan = await generatePatchPlanForFinding({
      workspacePath: params.workspacePath,
      finding,
      repository: params.repository,
      targetBranch: params.targetBranch,
    });
    if (!plan) continue;
    const dedupeKey = `${plan.filePath}::${plan.ruleId}::${finding.location.startLine}`;
    if (seenKeys.has(dedupeKey)) continue;
    seenKeys.add(dedupeKey);
    plans.push(plan);
  }

  return plans;
}
