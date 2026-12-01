import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { PatchProposal } from "../types/security";
import { assertPatchApproved } from "./index";

export class AutofixSafetyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AutofixSafetyError";
  }
}

/**
 * Resolves `targetRelPath` strictly inside `workspacePath`, rejecting absolute
 * paths, null bytes, `..` traversal, and symlinks.
 */
export async function resolveSafeWorkspaceFilePath(
  workspacePath: string,
  targetRelPath: string
): Promise<string> {
  const cleaned = targetRelPath.trim();
  if (!cleaned || cleaned.includes("\0") || path.isAbsolute(cleaned)) {
    throw new AutofixSafetyError(
      `Invalid relative file path for autofix: "${targetRelPath}".`
    );
  }

  const workspaceReal = await fs.realpath(workspacePath);
  const candidate = path.resolve(workspaceReal, cleaned);
  const rel = path.relative(workspaceReal, candidate);

  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new AutofixSafetyError(
      `Refusing to write outside authorized workspace: "${targetRelPath}".`
    );
  }

  try {
    const stat = await fs.lstat(candidate);
    if (stat.isSymbolicLink()) {
      throw new AutofixSafetyError(
        `Refusing to write through symbolic link: "${targetRelPath}".`
      );
    }
    const realFile = await fs.realpath(candidate);
    if (
      realFile !== workspaceReal &&
      !realFile.startsWith(`${workspaceReal}${path.sep}`)
    ) {
      throw new AutofixSafetyError(
        `Resolved target escapes authorized workspace: "${targetRelPath}".`
      );
    }
  } catch (err) {
    if (err instanceof AutofixSafetyError) throw err;
    // File does not exist yet (e.g. creating `.gitignore`): verify parent dir.
    const parentDir = path.dirname(candidate);
    const parentReal = await fs.realpath(parentDir);
    if (
      parentReal !== workspaceReal &&
      !parentReal.startsWith(`${workspaceReal}${path.sep}`)
    ) {
      throw new AutofixSafetyError(
        `Parent directory escapes authorized workspace: "${targetRelPath}".`
      );
    }
  }

  return candidate;
}

type DiffOp =
  | { type: "eq"; line: string }
  | { type: "del"; line: string }
  | { type: "add"; line: string };

function computeLineDiffOps(
  beforeLines: readonly string[],
  afterLines: readonly string[]
): DiffOp[] {
  const n = beforeLines.length;
  const m = afterLines.length;

  // Guard against quadratic memory on huge files: fall back to full hunk replace.
  if (n * m > 400_000) {
    return [
      ...beforeLines.map((line) => ({ type: "del" as const, line })),
      ...afterLines.map((line) => ({ type: "add" as const, line })),
    ];
  }

  const dp: Uint32Array[] = Array.from(
    { length: n + 1 },
    () => new Uint32Array(m + 1)
  );

  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (beforeLines[i] === afterLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const ops: DiffOp[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (beforeLines[i] === afterLines[j]) {
      ops.push({ type: "eq", line: beforeLines[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: "del", line: beforeLines[i] });
      i += 1;
    } else {
      ops.push({ type: "add", line: afterLines[j] });
      j += 1;
    }
  }
  while (i < n) {
    ops.push({ type: "del", line: beforeLines[i] });
    i += 1;
  }
  while (j < m) {
    ops.push({ type: "add", line: afterLines[j] });
    j += 1;
  }

  return ops;
}

/**
 * Generates a standard unified diff (`---` / `+++` / `@@`) for display and
 * PatchProposal storage.
 */
export function createUnifiedDiff(
  relPath: string,
  beforeText: string,
  afterText: string,
  contextLines = 3
): string {
  const normalizedRel = relPath.replace(/\\/g, "/");
  if (beforeText === afterText) return "";

  const isNewFile = beforeText.length === 0;
  const beforeLines = isNewFile ? [] : beforeText.replace(/\r\n/g, "\n").split("\n");
  const afterLines = afterText.replace(/\r\n/g, "\n").split("\n");
  const ops = computeLineDiffOps(beforeLines, afterLines);

  const changeIndices: number[] = [];
  for (let idx = 0; idx < ops.length; idx++) {
    if (ops[idx].type !== "eq") changeIndices.push(idx);
  }
  if (changeIndices.length === 0) return "";

  const hunks: Array<{ start: number; end: number }> = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    const last = hunks[hunks.length - 1];
    if (last && start <= last.end + 1) {
      last.end = Math.max(last.end, end);
    } else {
      hunks.push({ start, end });
    }
  }

  const out: string[] = [
    isNewFile ? "--- /dev/null" : `--- a/${normalizedRel}`,
    `+++ b/${normalizedRel}`,
  ];

  for (const hunk of hunks) {
    let beforeStart = 1;
    let afterStart = 1;
    for (let k = 0; k < hunk.start; k++) {
      if (ops[k].type !== "add") beforeStart += 1;
      if (ops[k].type !== "del") afterStart += 1;
    }

    let beforeCount = 0;
    let afterCount = 0;
    const body: string[] = [];
    for (let k = hunk.start; k <= hunk.end; k++) {
      const op = ops[k];
      if (op.type === "eq") {
        beforeCount += 1;
        afterCount += 1;
        body.push(` ${op.line}`);
      } else if (op.type === "del") {
        beforeCount += 1;
        body.push(`-${op.line}`);
      } else {
        afterCount += 1;
        body.push(`+${op.line}`);
      }
    }

    if (isNewFile) beforeStart = 0;
    out.push(`@@ -${beforeStart},${beforeCount} +${afterStart},${afterCount} @@`);
    out.push(...body);
  }

  return `${out.join("\n")}\n`;
}

/**
 * Atomically writes an approved patch to disk after enforcing `assertPatchApproved`
 * and strict workspace containment.
 */
export async function applyApprovedFileWrite(params: {
  workspacePath: string;
  proposal: PatchProposal;
  updatedContent: string;
}): Promise<{ resolvedPath: string; bytesWritten: number }> {
  assertPatchApproved(params.proposal);
  const resolvedPath = await resolveSafeWorkspaceFilePath(
    params.workspacePath,
    params.proposal.filePath
  );

  const dir = path.dirname(resolvedPath);
  await fs.mkdir(dir, { recursive: true });
  const tempPath = path.join(
    dir,
    `.koshik-tmp-${process.pid}-${crypto.randomUUID()}.tmp`
  );

  try {
    await fs.writeFile(tempPath, params.updatedContent, "utf8");
    await fs.rename(tempPath, resolvedPath);
  } catch (err) {
    await fs.rm(tempPath, { force: true }).catch(() => undefined);
    throw err;
  }

  return {
    resolvedPath,
    bytesWritten: Buffer.byteLength(params.updatedContent, "utf8"),
  };
}
