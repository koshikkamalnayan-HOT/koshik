import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createKoshikStore } from "../src/lib/db/store";
import {
  RepoAuthorizationError,
  validateLocalWorkspacePath,
} from "../src/lib/github/index";
import {
  MAX_AUDIT_FILE_BYTES,
  runBuiltinStaticAuditor,
} from "../src/lib/scanners/code/builtin-auditor";
import {
  normalizeSarifToFindings,
  type SarifLog210,
} from "../src/lib/scanners/code/index";
import {
  deduplicateFindings,
  runCodeScanOrchestrator,
} from "../src/lib/scanners/code/orchestrator";
import {
  parseGitleaksJsonReport,
  runExternalCliScanners,
} from "../src/lib/scanners/code/runners/cli-runners";
import {
  detectAvailableTools,
  resolveSafeBinary,
} from "../src/lib/scanners/code/runners/detect";
import type { NormalizedFinding } from "../src/lib/types/security";

describe("Phase 4 — Built-In Zero-Dependency Static Auditor", () => {
  it("detects hardcoded secrets (masked), unsafe SAST sinks, RLS gaps, and ignores .env.example & excluded dirs", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "koshik-code-"));
    try {
      const fakeAwsKey = "AKIAIOSFODNN7TEST999";
      const fakeStripeKey = "sk_live_TESTONLY99887766554433";

      await fs.mkdir(path.join(tmpDir, "src"), { recursive: true });
      await fs.mkdir(path.join(tmpDir, "supabase"), { recursive: true });
      await fs.mkdir(path.join(tmpDir, "node_modules", "badpkg"), {
        recursive: true,
      });

      // Ignored directory must NOT be scanned
      await fs.writeFile(
        path.join(tmpDir, "node_modules", "badpkg", "index.js"),
        `eval("ignored");\nconst k = "${fakeAwsKey}";\n`,
        "utf8"
      );

      // Binary / NUL file must be skipped
      await fs.writeFile(
        path.join(tmpDir, "src", "binary.ts"),
        Buffer.from([0x65, 0x76, 0x61, 0x6c, 0x28, 0x00, 0x29])
      );

      // Oversized (> 512 KB) file must be skipped
      await fs.writeFile(
        path.join(tmpDir, "src", "huge.ts"),
        `eval("x");\n${"a".repeat(MAX_AUDIT_FILE_BYTES + 100)}`,
        "utf8"
      );

      // .env.example is legitimate; .env is flagged
      await fs.writeFile(path.join(tmpDir, ".env.example"), "API_KEY=\n", "utf8");
      await fs.writeFile(path.join(tmpDir, ".env"), "SECRET=123\n", "utf8");

      // Vulnerable code & secrets
      await fs.writeFile(
        path.join(tmpDir, "src", "app.ts"),
        [
          `const aws = "${fakeAwsKey}";`,
          `const stripe = "${fakeStripeKey}";`,
          `const pub = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;`,
          `export function run(cmd: string, userHtml: string) {`,
          `  exec(\`ls \${cmd}\`);`,
          `  eval(cmd);`,
          `  return { __html: userHtml }; // dangerouslySetInnerHTML marker below`,
          `}`,
          `const view = "<div dangerouslySetInnerHTML={{ __html: x }} />";`,
        ].join("\n"),
        "utf8"
      );

      // Vulnerable SQL missing RLS + permissive policy
      await fs.writeFile(
        path.join(tmpDir, "supabase", "schema.sql"),
        [
          `CREATE TABLE public.orders (id uuid primary key);`,
          `CREATE TABLE public.items (id uuid primary key);`,
          `ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;`,
          `CREATE POLICY open_write ON public.items FOR ALL USING (true);`,
        ].join("\n"),
        "utf8"
      );

      // Unpinned dependency + missing lockfile
      await fs.writeFile(
        path.join(tmpDir, "package.json"),
        JSON.stringify({
          name: "fixture",
          dependencies: { lodash: "*" },
        }),
        "utf8"
      );

      const result = await runBuiltinStaticAuditor(tmpDir);
      const serialized = JSON.stringify(result.findings);

      // Raw secrets MUST NEVER appear in findings
      assert.equal(serialized.includes(fakeAwsKey), false);
      assert.equal(serialized.includes(fakeStripeKey), false);

      // Excluded dirs, binary, oversized, and .env.example must not trigger
      assert.equal(
        result.findings.some((f) => f.location.file.includes("node_modules")),
        false
      );
      assert.equal(
        result.findings.some((f) => f.location.file === ".env.example"),
        false
      );
      assert.equal(
        result.findings.some((f) => f.location.file === "src/huge.ts"),
        false
      );
      assert.equal(
        result.findings.some((f) => f.location.file === "src/binary.ts"),
        false
      );

      const ruleIds = new Set(result.findings.map((f) => f.ruleId));
      assert.equal(ruleIds.has("koshik.secret.committed-env-file"), true);
      assert.equal(ruleIds.has("koshik.secret.aws-access-key"), true);
      assert.equal(ruleIds.has("koshik.secret.stripe-live-key"), true);
      assert.equal(ruleIds.has("koshik.secret.client-exposed-secret-env"), true);
      assert.equal(ruleIds.has("koshik.sast.command-injection-exec"), true);
      assert.equal(ruleIds.has("koshik.sast.eval-usage"), true);
      assert.equal(ruleIds.has("koshik.sast.dangerously-set-inner-html"), true);
      assert.equal(ruleIds.has("koshik.rls.missing-enable-rls"), true);
      assert.equal(ruleIds.has("koshik.rls.missing-force-rls"), true);
      assert.equal(ruleIds.has("koshik.rls.permissive-policy-true"), true);
      assert.equal(ruleIds.has("koshik.deps.unpinned-wildcard"), true);
      assert.equal(ruleIds.has("koshik.deps.missing-lockfile"), true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("Phase 4 — SARIF Normalization & Cross-Tool Deduplication", () => {
  it("normalizes SARIF 2.1.0 with rule-inherited severity and relative POSIX paths", () => {
    const sarif: SarifLog210 = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep", rules: [
            {
              id: "javascript.lang.security.audit.eval-detected",
              shortDescription: { text: "Detected eval() usage" },
              defaultConfiguration: { level: "error" },
              properties: { tags: ["CWE-95"] },
            },
          ] } },
          results: [
            {
              ruleId: "javascript.lang.security.audit.eval-detected",
              ruleIndex: 0,
              message: { text: "eval() with dynamic input" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: "file:///D:/repo/src/handler.ts",
                    },
                    region: { startLine: 14 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const findings = normalizeSarifToFindings(sarif, "semgrep", "D:\\repo");
    assert.equal(findings.length, 1);
    assert.equal(findings[0].severity, "high");
    assert.equal(findings[0].location.file, "src/handler.ts");
    assert.equal(findings[0].location.startLine, 14);
    assert.equal(findings[0].cweId, "CWE-95");
    assert.equal(findings[0].owasp2025, "A05:2025");
  });

  it("deduplicates overlapping findings across tools and populates corroboratedBy", () => {
    const builtinEval: NormalizedFinding = {
      id: "builtin-eval",
      tool: "koshik-builtin",
      ruleId: "koshik.sast.eval-usage",
      title: "Dynamic code execution via eval()",
      description: "eval() usage",
      severity: "high",
      owasp2025: "A05:2025",
      cweId: "CWE-95",
      location: { file: "src\\handler.ts", startLine: 14 },
      verificationStatus: "candidate",
    };
    const semgrepEval: NormalizedFinding = {
      id: "semgrep-eval",
      tool: "semgrep",
      ruleId: "javascript.lang.security.audit.eval-detected",
      title: "Detected eval() usage",
      description: "eval() detected",
      severity: "medium",
      location: { file: "src/handler.ts", startLine: 14 },
      verificationStatus: "candidate",
    };
    const osvCve: NormalizedFinding = {
      id: "osv-cve",
      tool: "osv-scanner",
      ruleId: "CVE-2025-55182",
      title: "CVE-2025-55182 in react-server-dom-webpack",
      description: "RCE vulnerability",
      severity: "critical",
      owasp2025: "A03:2025",
      location: { file: "package-lock.json", startLine: 1 },
      verificationStatus: "candidate",
    };
    const trivyCve: NormalizedFinding = {
      id: "trivy-cve",
      tool: "trivy",
      ruleId: "CVE-2025-55182",
      title: "CVE-2025-55182 React Server Components",
      description: "Critical vulnerability",
      severity: "high",
      location: { file: "./package-lock.json", startLine: 1 },
      verificationStatus: "candidate",
    };

    const merged = deduplicateFindings([
      semgrepEval,
      builtinEval,
      trivyCve,
      osvCve,
    ]);

    assert.equal(merged.length, 2);
    const cveFinding = merged.find((f) => f.ruleId === "CVE-2025-55182");
    assert.equal(cveFinding?.severity, "critical");
    assert.deepEqual(cveFinding?.corroboratedBy, ["trivy", "osv-scanner"]);

    const evalFinding = merged.find((f) => f.cweId === "CWE-95");
    assert.equal(evalFinding?.severity, "high");
    assert.deepEqual(evalFinding?.corroboratedBy, ["semgrep", "koshik-builtin"]);
  });
});

describe("Phase 4 — Workspace Guards, Missing CLI Resilience & Redaction", () => {
  it("rejects unregistered repos, invalid paths, and unsafe scanner binaries", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "koshik-auth-"));
    try {
      const store = createKoshikStore({
        localFilePath: path.join(tmpDir, "store.json"),
      });
      const unregistered = await store.getConnectedRepoById(
        "missing-repo-id",
        "00000000-0000-4000-8000-000000000001"
      );
      assert.equal(unregistered, null);

      await assert.rejects(
        () => validateLocalWorkspacePath("../../etc"),
        RepoAuthorizationError
      );
      await assert.rejects(
        () => validateLocalWorkspacePath(tmpDir), // lacks .git or manifest
        RepoAuthorizationError
      );

      assert.throws(() => resolveSafeBinary("semgrep; calc.exe", "semgrep"));
      assert.throws(() => resolveSafeBinary("--eval", "semgrep"));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("handles missing external CLIs gracefully and masks Gitleaks JSON secrets", async () => {
    const missingInventory = await detectAvailableTools({
      execFileFn: async () => {
        const err = new Error("spawn ENOENT") as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      },
    });
    assert.equal(missingInventory.length, 5);
    assert.equal(
      missingInventory.every((t) => t.available === false && Boolean(t.installHint)),
      true
    );

    const skippedResults = await runExternalCliScanners(process.cwd(), {
      detectToolsFn: async () => missingInventory,
    });
    assert.equal(skippedResults.length, 5);
    assert.equal(
      skippedResults.every((r) => r.status === "skipped"),
      true
    );

    // Gitleaks JSON redaction check
    const rawSecret = "ghp_ABCDEF1234567890abcdef1234567890ABCD";
    const gitleaksFindings = parseGitleaksJsonReport(
      JSON.stringify([
        {
          RuleID: "github-pat",
          Description: "GitHub Personal Access Token",
          StartLine: 12,
          File: "src/config.ts",
          Secret: rawSecret,
          Match: rawSecret,
        },
      ]),
      "D:\\repo"
    );
    assert.equal(gitleaksFindings.length, 1);
    assert.equal(JSON.stringify(gitleaksFindings).includes(rawSecret), false);
    assert.ok(gitleaksFindings[0].maskedSnippet?.includes("[REDACTED]"));
  });

  it("completes full orchestration cleanly even when external CLIs are unavailable", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "koshik-orch-"));
    try {
      await fs.writeFile(
        path.join(tmpDir, "package.json"),
        JSON.stringify({ name: "clean-app", dependencies: { zod: "^3.24.0" } }),
        "utf8"
      );
      await fs.writeFile(path.join(tmpDir, "package-lock.json"), "{}", "utf8");

      const orchestratorResult = await runCodeScanOrchestrator(
        { workspacePath: tmpDir },
        {
          externalRunnersFn: async () => [
            {
              tool: "semgrep",
              status: "skipped",
              findings: [],
              findingsCount: 0,
              durationMs: 0,
              installHint: "pip install semgrep",
            },
          ],
        }
      );

      assert.equal(orchestratorResult.scoreSummary.score, 100);
      assert.equal(orchestratorResult.scoreSummary.grade, "A");
      assert.equal(orchestratorResult.filesScanned, 2);
      assert.equal(orchestratorResult.toolStatuses[0].tool, "koshik-builtin");
      assert.equal(orchestratorResult.toolStatuses[1].status, "skipped");
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
