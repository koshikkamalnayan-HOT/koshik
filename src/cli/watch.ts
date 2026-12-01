import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { validateLocalWorkspacePath } from "../lib/github/index";
import {
  auditWorkspaceFiles,
  isWatchableWorkspaceFile,
  loadKoshikIgnorePatterns,
} from "../lib/scanners/code/builtin-auditor";
import { formatWatchFileReport } from "./format";

export const WATCH_DEBOUNCE_MS = 250;

export interface WatchSessionHandle {
  workspacePath: string;
  close: () => void;
  waitUntilClosed: () => Promise<void>;
}

/**
 * Runs an incremental audit against a single relative file path inside a
 * validated workspace. Used both by `koshik watch` and unit tests.
 */
export async function scanIncrementalChangedFile(
  workspacePath: string,
  relPath: string
) {
  const normalizedRel = relPath.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!isWatchableWorkspaceFile(normalizedRel)) {
    return { skipped: true as const, filesScanned: 0, findings: [] };
  }

  const fullPath = path.resolve(workspacePath, normalizedRel);
  let lstat;
  try {
    lstat = await fsp.lstat(fullPath);
  } catch {
    return {
      skipped: true as const,
      removed: true as const,
      filesScanned: 0,
      findings: [],
    };
  }

  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    return { skipped: true as const, filesScanned: 0, findings: [] };
  }

  const auditResult = await auditWorkspaceFiles(workspacePath, [normalizedRel], {
    ignoreAgentsDir: true,
    resolveWorkspaceSqlContext: true,
  });

  return {
    skipped: false as const,
    filesScanned: auditResult.filesScanned,
    findings: auditResult.findings,
  };
}

/**
 * Starts real-time recursive `fs.watch` monitoring on an authorized local
 * repository/workspace with 250ms per-file debouncing.
 */
export async function startWorkspaceWatch(
  rawTargetDir: string,
  io: {
    stdout: (text: string) => void;
    stderr: (text: string) => void;
    debounceMs?: number;
  }
): Promise<WatchSessionHandle> {
  const validated = await validateLocalWorkspacePath(
    path.resolve(rawTargetDir)
  );
  const workspacePath = validated.resolvedPath;
  const koshikIgnorePatterns = await loadKoshikIgnorePatterns(workspacePath);
  const debounceMs = io.debounceMs ?? WATCH_DEBOUNCE_MS;

  const timers = new Map<string, ReturnType<typeof setTimeout>>();
  let closed = false;
  let resolveClosed: (() => void) | undefined;
  const closedPromise = new Promise<void>((resolve) => {
    resolveClosed = resolve;
  });

  io.stdout(
    `Koshik Watch — Real-Time Defensive Code Auditor\n` +
      `Watching: ${workspacePath}\n` +
      `Ignoring: .git, node_modules, .next, dist, build, .koshik-data, .agents, coverage${
        koshikIgnorePatterns.length > 0 ? ", .koshikignore" : ""
      }\n` +
      `Debounce: ${debounceMs}ms (Press Ctrl+C to stop)\n\n`
  );

  const watcher = fs.watch(
    workspacePath,
    { recursive: true },
    (_eventType, rawFilename) => {
      if (closed || !rawFilename) return;
      const relPath = rawFilename.toString().replace(/\\/g, "/");
      if (!isWatchableWorkspaceFile(relPath, koshikIgnorePatterns)) return;

      const existing = timers.get(relPath);
      if (existing) clearTimeout(existing);

      const timer = setTimeout(() => {
        timers.delete(relPath);
        if (closed) return;

        void scanIncrementalChangedFile(workspacePath, relPath)
          .then((res) => {
            if (closed) return;
            if (res.skipped) {
              if ("removed" in res && res.removed) {
                io.stdout(
                  `[${new Date().toISOString().slice(11, 19)}] REMOVED  ${relPath}\n`
                );
              }
              return;
            }
            io.stdout(
              formatWatchFileReport({
                relPath,
                findings: res.findings,
                timestampIso: new Date().toISOString(),
              })
            );
          })
          .catch((err) => {
            io.stderr(
              `[koshik watch] Error auditing ${relPath}: ${(err as Error).message}\n`
            );
          });
      }, debounceMs);

      timers.set(relPath, timer);
    }
  );

  watcher.on("error", (err) => {
    io.stderr(`[koshik watch] Watcher error: ${err.message}\n`);
  });

  const close = () => {
    if (closed) return;
    closed = true;
    for (const timer of timers.values()) {
      clearTimeout(timer);
    }
    timers.clear();
    watcher.close();
    resolveClosed?.();
  };

  return {
    workspacePath,
    close,
    waitUntilClosed: () => closedPromise,
  };
}
