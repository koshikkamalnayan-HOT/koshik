import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  filterDiffTargetFiles,
  getGitChangedFiles,
  runKoshikCli,
} from "../src/cli/index";
import { scanIncrementalChangedFile } from "../src/cli/watch";
import { DEFAULT_LOCAL_USER_ID, createKoshikStore } from "../src/lib/db/store";
import { runCodeScanOrchestrator } from "../src/lib/scanners/code/orchestrator";

function makeSyntheticSecret(prefix: string, body: string): string {
  return `${prefix}${body}`;
}

async function createTempWorkspace(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  await fs.writeFile(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "temp-app", version: "1.0.0" }, null, 2),
    "utf8"
  );
  await fs.writeFile(path.join(dir, "package-lock.json"), "{}\n", "utf8");
  return dir;
}

describe("Phase 6 — Incremental File Scanner (Watch & Diff)", () => {
  it("detects secret, sink, and SQL RLS bugs incrementally and clears them once fixed", async () => {
    const tmpDir = await createTempWorkspace("koshik-watch-");
    try {
      const apiFile = path.join(tmpDir, "src", "handler.ts");
      const sqlFile = path.join(tmpDir, "supabase", "001_orders.sql");
      await fs.mkdir(path.dirname(apiFile), { recursive: true });
      await fs.mkdir(path.dirname(sqlFile), { recursive: true });

      const fakeStripe = makeSyntheticSecret(
        "sk_live_",
        "1234567890abcdef998877"
      );

      await fs.writeFile(
        apiFile,
        `export function run(raw: string) {\n  const token = "${fakeStripe}";\n  return eval(raw);\n}\n`,
        "utf8"
      );
      await fs.writeFile(
        sqlFile,
        `CREATE TABLE public.orders (\n  id uuid PRIMARY KEY\n);\n`,
        "utf8"
      );

      const badTs = await scanIncrementalChangedFile(tmpDir, "src/handler.ts");
      assert.equal(badTs.skipped, false);
      assert.equal(badTs.filesScanned, 1);
      assert.ok(
        badTs.findings.some((f) => f.ruleId === "koshik.secret.stripe-live-key")
      );
      assert.ok(badTs.findings.some((f) => f.ruleId === "koshik.sast.eval-usage"));
      for (const finding of badTs.findings) {
        assert.equal(JSON.stringify(finding).includes(fakeStripe), false);
      }

      const badSql = await scanIncrementalChangedFile(
        tmpDir,
        "supabase/001_orders.sql"
      );
      assert.equal(badSql.skipped, false);
      assert.ok(
        badSql.findings.some((f) => f.ruleId === "koshik.rls.missing-enable-rls")
      );

      // Fix both files cleanly and verify findings clear immediately
      await fs.writeFile(
        apiFile,
        `export function run(raw: string) {\n  const token = process.env.STRIPE_SECRET_KEY;\n  return JSON.parse(raw);\n}\n`,
        "utf8"
      );
      await fs.writeFile(
        sqlFile,
        `CREATE TABLE public.orders (\n  id uuid PRIMARY KEY\n);\nALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\nALTER TABLE public.orders FORCE ROW LEVEL SECURITY;\n`,
        "utf8"
      );

      const cleanTs = await scanIncrementalChangedFile(tmpDir, "src/handler.ts");
      assert.equal(cleanTs.skipped, false);
      assert.equal(cleanTs.findings.length, 0);

      const cleanSql = await scanIncrementalChangedFile(
        tmpDir,
        "supabase/001_orders.sql"
      );
      assert.equal(cleanSql.skipped, false);
      assert.equal(cleanSql.findings.length, 0);

      // Ignored internal directories must be skipped
      const ignored = await scanIncrementalChangedFile(
        tmpDir,
        ".agents/skills/koshik/SKILL.md"
      );
      assert.equal(ignored.skipped, true);
      const ignoredGit = await scanIncrementalChangedFile(
        tmpDir,
        ".git/config"
      );
      assert.equal(ignoredGit.skipped, true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("Phase 6 — CLI Scan, Diff, Tools, Exporters & --save", () => {
  it("exports redacted SARIF, Markdown, and JSON reports and persists --save scans for /dashboard", async () => {
    const tmpDir = await createTempWorkspace("koshik-cli-scan-");
    const storeFile = path.join(tmpDir, ".koshik-data", "store.json");
    try {
      const leakFile = path.join(tmpDir, "src", "secrets.ts");
      await fs.mkdir(path.dirname(leakFile), { recursive: true });
      const fakeAws = makeSyntheticSecret("AKIA", "IOSFODNN7EXAMPLE");
      await fs.writeFile(
        leakFile,
        `export const awsAccess = "${fakeAws}";\n`,
        "utf8"
      );

      const store = createKoshikStore({ localFilePath: storeFile });
      const sarifOut = path.join(tmpDir, "reports", "out.sarif");

      let outText = "";
      let errText = "";
      const exitCode = await runKoshikCli(
        [
          "scan",
          tmpDir,
          "--format",
          "sarif",
          "--out",
          sarifOut,
          "--save",
          "--fail-on",
          "none",
        ],
        {
          cwd: tmpDir,
          store,
          stdout: (t) => {
            outText += t;
          },
          stderr: (t) => {
            errText += t;
          },
          orchestratorFn: (input) =>
            runCodeScanOrchestrator(input, {
              externalRunnersFn: async () => [],
            }),
        }
      );

      assert.equal(exitCode, 0, `stderr=${errText}`);
      assert.match(outText, /Wrote SARIF report/);
      assert.match(outText, /Saved scan /);

      const sarifRaw = await fs.readFile(sarifOut, "utf8");
      assert.equal(sarifRaw.includes(fakeAws), false);
      assert.match(sarifRaw, /AKIAIOSF…\[REDACTED\]/);
      const sarifJson = JSON.parse(sarifRaw) as {
        version: string;
        runs: Array<{
          tool: { driver: { name: string } };
          results: Array<{ ruleId: string }>;
        }>;
      };
      assert.equal(sarifJson.version, "2.1.0");
      assert.equal(sarifJson.runs[0].tool.driver.name, "Koshik");
      assert.ok(
        sarifJson.runs[0].results.some(
          (r) => r.ruleId === "koshik.secret.aws-access-key"
        )
      );

      // Verify --save persisted cleanly into store for Command Center dashboard
      const dashboard = await store.getDashboardSummary(DEFAULT_LOCAL_USER_ID);
      assert.equal(dashboard.totalScansCount, 1);
      assert.equal(dashboard.connectedReposCount, 1);
      assert.ok(dashboard.openCriticalHighCount >= 1);

      // Check pure Markdown stdout export (no --out banner noise)
      let mdText = "";
      const mdCode = await runKoshikCli(
        ["scan", tmpDir, "--format", "md", "--fail-on", "critical"],
        {
          cwd: tmpDir,
          stdout: (t) => {
            mdText += t;
          },
          stderr: () => {},
          orchestratorFn: (input) =>
            runCodeScanOrchestrator(input, {
              externalRunnersFn: async () => [],
            }),
        }
      );
      assert.equal(mdCode, 1);
      assert.match(mdText, /^# Koshik Security Audit Report — /);
      assert.equal(mdText.includes(fakeAws), false);

      // Check pure JSON stdout export
      let jsonText = "";
      await runKoshikCli(["scan", tmpDir, "--format", "json"], {
        cwd: tmpDir,
        stdout: (t) => {
          jsonText += t;
        },
        stderr: () => {},
        orchestratorFn: (input) =>
          runCodeScanOrchestrator(input, {
            externalRunnersFn: async () => [],
          }),
      });
      const parsedJson = JSON.parse(jsonText) as { schemaVersion: string };
      assert.equal(parsedJson.schemaVersion, "koshik.report.v1");
      assert.equal(jsonText.includes(fakeAws), false);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("filters diff paths safely and enforces --fail-on exit codes", async () => {
    const filtered = filterDiffTargetFiles([
      "./src/app.ts",
      "src\\app.ts",
      "node_modules/pkg/index.js",
      ".next/server/app.js",
      ".koshik-data/store.json",
      ".agents/skills/koshik/SKILL.md",
      "public/logo.png",
      "package-lock.json",
      "supabase/001.sql",
    ]);
    assert.deepEqual(filtered, ["src/app.ts", "supabase/001.sql"]);

    const tmpDir = await createTempWorkspace("koshik-cli-diff-");
    try {
      const riskyFile = path.join(tmpDir, "src", "calc.ts");
      await fs.mkdir(path.dirname(riskyFile), { recursive: true });
      await fs.writeFile(
        riskyFile,
        `export function calc(x: string) {\n  return eval(x);\n}\n`,
        "utf8"
      );

      const mockGit = async (args: readonly string[]) => {
        if (args[0] === "diff") {
          return { stdout: "src/calc.ts\0node_modules/ignored.js\0", stderr: "" };
        }
        return { stdout: "", stderr: "" };
      };

      const changed = await getGitChangedFiles(tmpDir, {
        staged: true,
        execGitFn: mockGit,
      });
      assert.deepEqual(changed, ["src/calc.ts"]);

      // eval() is HIGH: --fail-on high (diff default) returns 1
      let diffOut = "";
      const exitHigh = await runKoshikCli(["diff", tmpDir, "--staged"], {
        cwd: tmpDir,
        stdout: (t) => {
          diffOut += t;
        },
        stderr: () => {},
        execGitFn: mockGit,
      });
      assert.equal(exitHigh, 1);
      assert.match(diffOut, /eval\(\)/);

      // eval() is HIGH: --fail-on critical passes with 0
      const exitCriticalOnly = await runKoshikCli(
        ["diff", tmpDir, "--staged", "--fail-on", "critical"],
        {
          cwd: tmpDir,
          stdout: () => {},
          stderr: () => {},
          execGitFn: mockGit,
        }
      );
      assert.equal(exitCriticalOnly, 0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("prints tooling inventory and rejects invalid CLI flags cleanly", async () => {
    let toolsOut = "";
    const okCode = await runKoshikCli(["tools"], {
      stdout: (t) => {
        toolsOut += t;
      },
      detectToolsFn: async () => [
        {
          tool: "semgrep",
          binary: "semgrep",
          available: false,
          installHint: "pipx install semgrep",
        },
        {
          tool: "gitleaks",
          binary: "gitleaks",
          available: true,
          version: "8.21.2",
          installHint: "brew install gitleaks",
        },
      ],
    });
    assert.equal(okCode, 0);
    assert.match(toolsOut, /koshik-builtin\s+READY/);
    assert.match(toolsOut, /semgrep\s+MISSING/);
    assert.match(toolsOut, /gitleaks\s+AVAILABLE\s+8\.21\.2/);

    let errOut = "";
    const badCmd = await runKoshikCli(["unknown-cmd"], {
      stderr: (t) => {
        errOut += t;
      },
    });
    assert.equal(badCmd, 2);
    assert.match(errOut, /Unknown command/);
  });
});

describe("Phase 6 — Distributable Skill Bundle & Automation Integrity", () => {
  it("verifies skills/koshik and mirrored .agents/skills/koshik files are complete and identical", async () => {
    const repoRoot = process.cwd();
    const expectedFiles = [
      "SKILL.md",
      path.join("references", "review-checklist.md"),
      path.join("references", "false-positive-gates.md"),
      path.join("references", "safe-fix-patterns.md"),
    ];

    for (const rel of expectedFiles) {
      const distPath = path.join(repoRoot, "skills", "koshik", rel);
      const localPath = path.join(repoRoot, ".agents", "skills", "koshik", rel);
      const [distContent, localContent] = await Promise.all([
        fs.readFile(distPath, "utf8"),
        fs.readFile(localPath, "utf8"),
      ]);
      assert.ok(distContent.trim().length > 100, `${rel} should be non-empty`);
      assert.equal(
        distContent,
        localContent,
        `skills/koshik/${rel} and .agents/skills/koshik/${rel} must match`
      );
    }

    const hookScript = await fs.readFile(
      path.join(repoRoot, "scripts", "install-hook.mjs"),
      "utf8"
    );
    assert.match(hookScript, /--force/);
    assert.match(hookScript, /diff --staged/);

    const workflowYaml = await fs.readFile(
      path.join(repoRoot, ".github", "workflows", "koshik-audit.yml"),
      "utf8"
    );
    assert.match(workflowYaml, /--format sarif/);
    assert.match(workflowYaml, /upload-sarif/);
  });
});
