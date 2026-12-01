import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { runKoshikCli } from "../src/cli/index";
import {
  AutofixSafetyError,
  applyApprovedFileWrite,
  createUnifiedDiff,
  resolveSafeWorkspaceFilePath,
} from "../src/lib/autofix/diff";
import { assertPatchApproved } from "../src/lib/autofix/index";
import { generatePatchPlanForFinding } from "../src/lib/autofix/patchers";
import {
  isLineSuppressed,
  isTestOrFixturePath,
  matchesKoshikIgnore,
  runBuiltinStaticAuditor,
} from "../src/lib/scanners/code/builtin-auditor";
import { runCodeScanOrchestrator } from "../src/lib/scanners/code/orchestrator";
import type { NormalizedFinding, PatchProposal } from "../src/lib/types/security";

function makeFakeSecret(prefix: string, body: string): string {
  return `${prefix}${body}`;
}

async function createTempProject(prefix: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
  await fs.writeFile(
    path.join(dir, "package.json"),
    JSON.stringify({ name: "autofix-fixture", version: "1.0.0" }, null, 2),
    "utf8"
  );
  await fs.writeFile(path.join(dir, "package-lock.json"), "{}\n", "utf8");
  return dir;
}

describe("Noise Elimination — .koshikignore, Inline Suppressions & Test Calibration", () => {
  it("honors .koshikignore, inline koshik-ignore comments, and --include-tests calibration", async () => {
    const tmpDir = await createTempProject("koshik-noise-");
    try {
      await fs.writeFile(
        path.join(tmpDir, ".koshikignore"),
        "# Ignore generated mocks\nsrc/generated/\n*.mock.ts\n",
        "utf8"
      );

      const genFile = path.join(tmpDir, "src", "generated", "client.ts");
      const mockFile = path.join(tmpDir, "src", "billing.mock.ts");
      const prodFile = path.join(tmpDir, "src", "server.ts");
      const testFile = path.join(tmpDir, "tests", "auth.test.ts");
      await fs.mkdir(path.dirname(genFile), { recursive: true });
      await fs.mkdir(path.dirname(testFile), { recursive: true });

      const fakeStripe = makeFakeSecret("sk_live_", "11223344556677889900");
      await fs.writeFile(genFile, `export const x = eval("1");\n`, "utf8");
      await fs.writeFile(mockFile, `export const k = "${fakeStripe}";\n`, "utf8");
      await fs.writeFile(
        prodFile,
        [
          "// koshik-ignore-next-line koshik.sast.eval-usage",
          `export const safeNote = "eval() mentioned in docs";`,
          `export const tls = { rejectUnauthorized: false }; // koshik-ignore koshik.sast.tls-reject-unauthorized-false`,
          `export function dangerous(input: string) { return eval(input); }`,
        ].join("\n"),
        "utf8"
      );
      await fs.writeFile(
        testFile,
        `export const testKey = "${fakeStripe}";\n`,
        "utf8"
      );

      assert.equal(isTestOrFixturePath("tests/auth.test.ts"), true);
      assert.equal(isTestOrFixturePath("src/server.ts"), false);
      assert.equal(
        matchesKoshikIgnore("src/generated/client.ts", ["src/generated/"]),
        true
      );
      assert.equal(
        isLineSuppressed(
          ["// koshik-ignore-next-line koshik.sast.eval-usage", "eval(x)"],
          2,
          "koshik.sast.eval-usage"
        ),
        true
      );

      // Default scan skips .koshikignore, inline suppressions, and test fixtures
      const defaultAudit = await runBuiltinStaticAuditor(tmpDir);
      assert.equal(defaultAudit.findings.length, 1);
      assert.equal(defaultAudit.findings[0].location.file, "src/server.ts");
      assert.equal(defaultAudit.findings[0].location.startLine, 4);

      // Opt-in --include-tests catches synthetic secrets inside tests/
      const withTests = await runBuiltinStaticAuditor(tmpDir, {
        includeTests: true,
      });
      assert.equal(withTests.findings.length, 2);
      assert.ok(
        withTests.findings.some((f) => f.location.file === "tests/auth.test.ts")
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("Approval-Gated Auto-Fix Engine & Path Safety", () => {
  it("blocks unapproved writes via assertPatchApproved and rejects traversal", async () => {
    const tmpDir = await createTempProject("koshik-guard-");
    try {
      const unapproved: PatchProposal = {
        proposalId: "patch-1",
        findingId: "f-1",
        repository: "local",
        targetBranch: "main",
        filePath: ".gitignore",
        unifiedDiff: "",
        rationale: "test",
        requiresApproval: true,
        approved: false,
      };

      assert.throws(() => assertPatchApproved(unapproved), /explicit human approval/i);
      await assert.rejects(
        () =>
          applyApprovedFileWrite({
            workspacePath: tmpDir,
            proposal: unapproved,
            updatedContent: ".env*\n",
          }),
        /explicit human approval/i
      );

      const approvedEscape: PatchProposal = {
        ...unapproved,
        filePath: "../outside.txt",
        approved: true,
        approvedBy: "tester",
        approvedAtIso: new Date().toISOString(),
      };
      await assert.rejects(
        () =>
          applyApprovedFileWrite({
            workspacePath: tmpDir,
            proposal: approvedEscape,
            updatedContent: "nope",
          }),
        AutofixSafetyError
      );

      await assert.rejects(
        () => resolveSafeWorkspaceFilePath(tmpDir, "/etc/passwd"),
        AutofixSafetyError
      );
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("generates unified diffs for .gitignore, TLS rejectUnauthorized, and SQL RLS", async () => {
    const tmpDir = await createTempProject("koshik-patchers-");
    try {
      const tlsFile = path.join(tmpDir, "src", "client.ts");
      const sqlFile = path.join(tmpDir, "supabase", "001_users.sql");
      await fs.mkdir(path.dirname(tlsFile), { recursive: true });
      await fs.mkdir(path.dirname(sqlFile), { recursive: true });

      await fs.writeFile(
        tlsFile,
        `export const opts = {\n  rejectUnauthorized: false,\n};\n`,
        "utf8"
      );
      await fs.writeFile(
        sqlFile,
        `CREATE TABLE public.profiles (\n  id uuid PRIMARY KEY\n);\n`,
        "utf8"
      );

      const envFinding: NormalizedFinding = {
        id: "f-env",
        tool: "koshik-builtin",
        ruleId: "koshik.secret.committed-env-file",
        title: "Environment secret file present (.env)",
        description: "desc",
        severity: "high",
        location: { file: ".env", startLine: 1 },
        verificationStatus: "candidate",
      };
      const envPlan = await generatePatchPlanForFinding({
        workspacePath: tmpDir,
        finding: envFinding,
      });
      assert.ok(envPlan);
      assert.equal(envPlan.filePath, ".gitignore");
      assert.match(envPlan.proposal.unifiedDiff, /\+\.env\*/);
      assert.match(envPlan.proposal.unifiedDiff, /\+!\.env\.example/);

      const tlsFinding: NormalizedFinding = {
        id: "f-tls",
        tool: "koshik-builtin",
        ruleId: "koshik.sast.tls-reject-unauthorized-false",
        title: "TLS disabled",
        description: "desc",
        severity: "high",
        location: { file: "src/client.ts", startLine: 2 },
        verificationStatus: "candidate",
      };
      const tlsPlan = await generatePatchPlanForFinding({
        workspacePath: tmpDir,
        finding: tlsFinding,
      });
      assert.ok(tlsPlan);
      assert.match(tlsPlan.proposal.unifiedDiff, /-  rejectUnauthorized: false,/);
      assert.match(tlsPlan.proposal.unifiedDiff, /\+  rejectUnauthorized: true,/);

      const rlsFinding: NormalizedFinding = {
        id: "f-rls",
        tool: "rls-static",
        ruleId: "koshik.rls.missing-enable-rls",
        title: 'Table "profiles" lacks ENABLE ROW LEVEL SECURITY',
        description: "desc",
        severity: "critical",
        location: { file: "supabase/001_users.sql", startLine: 1 },
        verificationStatus: "candidate",
        maskedSnippet: "CREATE TABLE public.profiles (...);",
      };
      const rlsPlan = await generatePatchPlanForFinding({
        workspacePath: tmpDir,
        finding: rlsFinding,
      });
      assert.ok(rlsPlan);
      assert.match(
        rlsPlan.proposal.unifiedDiff,
        /ENABLE ROW LEVEL SECURITY/
      );
      assert.match(
        rlsPlan.proposal.unifiedDiff,
        /FORCE ROW LEVEL SECURITY/
      );

      const diff = createUnifiedDiff("a.txt", "line1\n", "line1\nline2\n");
      assert.match(diff, /^--- a\/a\.txt\n\+\+\+ b\/a\.txt\n@@/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("executes closed-loop koshik fix (--dry-run then --apply --yes) and verifies 0 remaining findings", async () => {
    const tmpDir = await createTempProject("koshik-closed-loop-");
    try {
      const tlsFile = path.join(tmpDir, "src", "tls.ts");
      const sqlFile = path.join(tmpDir, "supabase", "001_items.sql");
      await fs.mkdir(path.dirname(tlsFile), { recursive: true });
      await fs.mkdir(path.dirname(sqlFile), { recursive: true });

      const originalTls = `export const tlsConfig = {\n  rejectUnauthorized: false,\n};\n`;
      const originalSql = `CREATE TABLE public.items (\n  id uuid PRIMARY KEY\n);\n`;
      await fs.writeFile(tlsFile, originalTls, "utf8");
      await fs.writeFile(sqlFile, originalSql, "utf8");

      const orchestrateNoExternal = (input: {
        workspacePath: string;
        includeTests?: boolean;
      }) =>
        runCodeScanOrchestrator(input, {
          externalRunnersFn: async () => [],
        });

      // 1. Dry-run writes 0 bytes to disk
      let dryOut = "";
      const dryCode = await runKoshikCli(["fix", tmpDir, "--dry-run"], {
        cwd: tmpDir,
        stdout: (t) => {
          dryOut += t;
        },
        stderr: () => {},
        orchestratorFn: orchestrateNoExternal,
      });
      assert.equal(dryCode, 0);
      assert.match(dryOut, /DRY-RUN PREVIEW/);
      assert.match(dryOut, /0 bytes written/);
      assert.equal(await fs.readFile(tlsFile, "utf8"), originalTls);
      assert.equal(await fs.readFile(sqlFile, "utf8"), originalSql);

      // 2. Apply with explicit --yes runs closed-loop verification & lifts score to 100
      let applyOut = "";
      const applyCode = await runKoshikCli(["fix", tmpDir, "--apply", "--yes"], {
        cwd: tmpDir,
        stdout: (t) => {
          applyOut += t;
        },
        stderr: () => {},
        orchestratorFn: orchestrateNoExternal,
      });
      assert.equal(applyCode, 0);
      assert.match(applyOut, /VERIFIED RESOLVED/);
      assert.match(applyOut, /-> 100\/100 \(Grade A\)/);

      // 3. Re-scan confirms 0 remaining findings
      const finalScan = await orchestrateNoExternal({ workspacePath: tmpDir });
      assert.equal(finalScan.findings.length, 0);
      assert.equal(finalScan.scoreSummary.score, 100);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("Skill Bundle Integrity — Business Logic Playbook Sync", () => {
  it("verifies skills/koshik and .agents/skills/koshik match including business-logic-audit.md", async () => {
    const repoRoot = process.cwd();
    const files = [
      "SKILL.md",
      path.join("references", "business-logic-audit.md"),
      path.join("references", "review-checklist.md"),
      path.join("references", "false-positive-gates.md"),
      path.join("references", "safe-fix-patterns.md"),
    ];

    for (const rel of files) {
      const a = await fs.readFile(path.join(repoRoot, "skills", "koshik", rel), "utf8");
      const b = await fs.readFile(
        path.join(repoRoot, ".agents", "skills", "koshik", rel),
        "utf8"
      );
      assert.ok(a.trim().length > 100);
      assert.equal(a, b);
    }
  });
});
