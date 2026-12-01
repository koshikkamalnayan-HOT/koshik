#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const KOSHIK_HOOK_MARKER = "# Koshik Pre-Commit Defensive Security Gate";

const HOOK_SCRIPT = `#!/bin/sh
${KOSHIK_HOOK_MARKER}
set -e

if [ -f "./bin/koshik.mjs" ]; then
  exec node ./bin/koshik.mjs diff --staged --fail-on high
elif [ -x "./node_modules/.bin/koshik" ]; then
  exec ./node_modules/.bin/koshik diff --staged --fail-on high
elif command -v koshik >/dev/null 2>&1; then
  exec koshik diff --staged --fail-on high
else
  exec npx --no-install koshik diff --staged --fail-on high
fi
`;

function main() {
  const args = new Set(process.argv.slice(2));
  const force = args.has("--force");
  const cwd = process.cwd();
  const gitDir = path.join(cwd, ".git");

  if (!fs.existsSync(gitDir)) {
    console.error(
      `Error: No .git directory found in "${cwd}". Initialize git (\`git init\`) before installing the Koshik pre-commit hook.`
    );
    process.exit(1);
  }

  const hooksDir = path.join(gitDir, "hooks");
  const hookPath = path.join(hooksDir, "pre-commit");
  fs.mkdirSync(hooksDir, { recursive: true });

  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, "utf8");
    if (!existing.includes(KOSHIK_HOOK_MARKER)) {
      if (!force) {
        console.error(
          `Refusing to overwrite existing custom hook at "${hookPath}".\n` +
            `Re-run with \`--force\` to back up the existing hook and install Koshik.`
        );
        process.exit(1);
      }
      const backupPath = `${hookPath}.bak-${Date.now()}`;
      fs.copyFileSync(hookPath, backupPath);
      console.log(`Backed up existing pre-commit hook -> ${backupPath}`);
    }
  }

  fs.writeFileSync(hookPath, HOOK_SCRIPT, "utf8");
  try {
    fs.chmodSync(hookPath, 0o755);
  } catch {
    // Windows filesystems ignore POSIX mode bits safely.
  }

  console.log(
    `Installed Koshik defensive pre-commit hook -> ${hookPath}\n` +
      `Staged commits will now run \`koshik diff --staged --fail-on high\`.`
  );
}

main();
