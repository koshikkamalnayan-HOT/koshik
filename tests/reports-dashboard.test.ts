import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { createKoshikStore } from "../src/lib/db/store";
import type { ScanFindingRecord, ScanRunRecord } from "../src/lib/db/types";
import {
  buildContentDispositionHeader,
  buildSafeReportFilename,
  formatExecutiveMarkdownReport,
  formatJsonExport,
  formatSarifExport,
  redactSecretsInText,
} from "../src/lib/reports/export";

function buildFakeCredential(prefix: string, body: string): string {
  return `${prefix}${body}`;
}

describe("Report Exporters & Secret Redaction", () => {
  it("redacts raw credentials while preserving benign report text", () => {
    const aws = buildFakeCredential("AKIA", "IOSFODNN7EXAMPLE");
    const stripe = buildFakeCredential("sk_live_", "1234567890abcdef1234");
    const github = buildFakeCredential(
      "ghp_",
      "abcdefghijklmnopqrstuvwxyz0123456789"
    );
    const pemHeader = `-----BEGIN ${"RSA "}PRIVATE KEY-----`;

    const input = `Found aws=${aws}, stripe=${stripe}, gh=${github}, key=${pemHeader} in src/config.ts`;
    const redacted = redactSecretsInText(input);

    assert.equal(redacted.includes(aws), false);
    assert.equal(redacted.includes(stripe), false);
    assert.equal(redacted.includes(github), false);
    assert.equal(redacted.includes(pemHeader), false);
    assert.match(redacted, /…\[REDACTED\]/);
    assert.match(redacted, /in src\/config\.ts$/);
  });

  it("sanitizes download filenames and Content-Disposition headers against traversal/injection", () => {
    const mdName = buildSafeReportFilename(
      "../../../etc/passwd\r\nSet-Cookie: evil=1",
      "run_1234567890abcdef",
      "md"
    );
    assert.equal(mdName.includes(".."), false);
    assert.equal(mdName.includes("/"), false);
    assert.equal(mdName.includes("\r"), false);
    assert.equal(mdName.includes("\n"), false);
    assert.ok(mdName.endsWith(".md"));

    const sarifName = buildSafeReportFilename("app.example.com", "abcd1234", "sarif");
    assert.equal(sarifName, "koshik-report-app.example.com-abcd1234.sarif.json");

    const jsonName = buildSafeReportFilename("repo/name", "abcd1234", "json");
    assert.equal(jsonName, "koshik-report-repo-name-abcd1234.json");

    const header = buildContentDispositionHeader('bad";\r\nname.json');
    assert.equal(header.includes("\r"), false);
    assert.equal(header.includes("\n"), false);
    assert.match(header, /^attachment; filename="/);
  });

  it("formats Markdown, SARIF 2.1.0, and JSON exports with triage suppression & redacted evidence", () => {
    const rawSecret = buildFakeCredential("sk_live_", "998877665544332211aa");
    const run: ScanRunRecord = {
      id: "11111111-1111-4111-8111-111111111111",
      user_id: "00000000-0000-4000-8000-000000000001",
      target_type: "repo",
      target_id: "22222222-2222-4222-8222-222222222222",
      status: "completed",
      score: 85,
      summary_json: {},
      created_at: "2026-11-30T10:00:00.000Z",
      completed_at: "2026-11-30T10:01:00.000Z",
    };

    const findings: ScanFindingRecord[] = [
      {
        id: "f-open-high",
        scan_run_id: run.id,
        severity: "high",
        owasp_category: "A04:2025",
        rule_id: "koshik.secret.stripe",
        file_path: "src/billing.ts",
        line_start: 14,
        title: "Hardcoded payment key",
        evidence_json: {
          tool: "koshik-builtin",
          cweId: "CWE-798",
          description: `Secret found: ${rawSecret}`,
          maskedSnippet: `const key = "${rawSecret}";`,
          remediationSummary: "Move secret into process.env.STRIPE_SECRET_KEY.",
        },
        status: "open",
      },
      {
        id: "f-fp-medium",
        scan_run_id: run.id,
        severity: "medium",
        owasp_category: "A05:2025",
        rule_id: "koshik.sast.eval",
        file_path: "tests/fixture.ts",
        line_start: 8,
        title: "Dynamic code execution in test fixture",
        evidence_json: {
          tool: "semgrep",
          cweId: "CWE-95",
          description: "Test-only fixture string",
          remediationSummary: "Avoid eval in production paths.",
        },
        status: "false_positive",
      },
    ];

    const markdown = formatExecutiveMarkdownReport(run, findings, "acme/web");
    assert.match(markdown, /# Koshik Security Audit Report — acme\/web/);
    assert.match(markdown, /\*\*85\/100 \(Grade B\)\*\*/);
    assert.match(markdown, /## Active Findings \(1\)/);
    assert.match(markdown, /## Triaged \/ Closed Findings \(1\)/);
    assert.equal(markdown.includes(rawSecret), false);
    assert.match(markdown, /sk_live_…\[REDACTED\]/);

    const sarif = formatSarifExport(run, findings) as {
      version: string;
      runs: Array<{
        tool: { driver: { name: string; rules: Array<{ id: string }> } };
        results: Array<{
          ruleId: string;
          suppressions?: Array<{ kind: string; status: string }>;
          locations: Array<{
            physicalLocation: { region: { snippet?: { text: string } } };
          }>;
        }>;
      }>;
    };

    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].tool.driver.name, "Koshik");
    assert.equal(sarif.runs[0].tool.driver.rules.length, 2);
    assert.equal(sarif.runs[0].results.length, 2);
    assert.equal(sarif.runs[0].results[0].suppressions, undefined);
    assert.equal(sarif.runs[0].results[1].suppressions?.[0].kind, "external");
    assert.equal(sarif.runs[0].results[1].suppressions?.[0].status, "accepted");
    const sarifSerialized = JSON.stringify(sarif);
    assert.equal(sarifSerialized.includes(rawSecret), false);

    const jsonExport = formatJsonExport(run, findings, "acme/web") as {
      schemaVersion: string;
      scanRun: { effectiveScore: number; grade: string };
      findings: Array<{ id: string; description: string | null }>;
    };
    assert.equal(jsonExport.schemaVersion, "koshik.report.v1");
    assert.equal(jsonExport.scanRun.effectiveScore, 85);
    assert.equal(jsonExport.scanRun.grade, "B");
    assert.equal(JSON.stringify(jsonExport).includes(rawSecret), false);
  });
});

describe("Finding Triage & Dashboard KPI Aggregation", () => {
  it("recalculates effective score on triage updates and enforces user scoping", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "koshik-p5-"));
    try {
      const store = createKoshikStore({
        localFilePath: path.join(tmpDir, "store.json"),
      });
      const ownerId = "00000000-0000-4000-8000-000000000001";
      const otherUserId = "00000000-0000-4000-8000-000000000002";

      const domain = await store.upsertDomainChallenge({
        user_id: ownerId,
        domain: "app.example.org",
        method: "dns-txt",
        token: "tok_domain",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      });
      await store.updateDomainVerification(domain.id, ownerId, {
        method: "dns-txt",
        status: "verified",
        verified_at: "2026-11-30T09:00:00.000Z",
      });

      const repo = await store.upsertConnectedRepo({
        user_id: ownerId,
        provider: "local",
        repo_full_name_or_path: tmpDir,
        default_branch: "main",
        permission_level: "local-owner",
      });

      // Scan 1: Verified domain passive audit (1 medium finding -> score 92)
      const domainRun = await store.createScanRun({
        user_id: ownerId,
        target_type: "domain",
        target_id: domain.id,
        status: "completed",
        score: 92,
        summary_json: { domain: "app.example.org" },
        completed_at: "2026-11-30T09:05:00.000Z",
      });
      await store.insertFindings([
        {
          scan_run_id: domainRun.id,
          severity: "medium",
          owasp_category: "A02:2025",
          rule_id: "koshik.url.csp-missing",
          file_path: "https://app.example.org/",
          line_start: 1,
          title: "Missing Content-Security-Policy header",
          evidence_json: { tool: "koshik-url" },
          status: "open",
        },
      ]);

      // Scan 2: Repo code audit (critical 25 + high 15 + medium 8 = 48 -> score 52)
      const repoRun = await store.createScanRun({
        user_id: ownerId,
        target_type: "repo",
        target_id: repo.id,
        status: "completed",
        score: 52,
        summary_json: { repo: tmpDir },
        completed_at: "2026-11-30T10:05:00.000Z",
      });
      const inserted = await store.insertFindings([
        {
          scan_run_id: repoRun.id,
          severity: "critical",
          owasp_category: "A01:2025",
          rule_id: "koshik.rls.missing",
          file_path: "supabase/schema.sql",
          line_start: 12,
          title: "Table missing RLS",
          evidence_json: { tool: "koshik-builtin" },
          status: "open",
        },
        {
          scan_run_id: repoRun.id,
          severity: "high",
          owasp_category: "A05:2025",
          rule_id: "koshik.sqli.template",
          file_path: "src/db.ts",
          line_start: 33,
          title: "Unsanitized SQL interpolation",
          evidence_json: { tool: "koshik-builtin" },
          status: "open",
        },
        {
          scan_run_id: repoRun.id,
          severity: "medium",
          owasp_category: "A02:2025",
          rule_id: "koshik.cors.wildcard",
          file_path: "src/api.ts",
          line_start: 7,
          title: "Permissive CORS origin",
          evidence_json: { tool: "koshik-builtin" },
          status: "open",
        },
      ]);

      const crit = inserted.find((f) => f.severity === "critical");
      const high = inserted.find((f) => f.severity === "high");
      const med = inserted.find((f) => f.severity === "medium");
      assert.ok(crit && high && med);

      // Cross-user isolation: another user cannot triage owner's finding
      const denied = await store.updateFindingStatus(
        otherUserId,
        crit.id,
        "resolved"
      );
      assert.equal(denied, null);

      // Invalid status fails closed
      await assert.rejects(() =>
        store.updateFindingStatus(
          ownerId,
          crit.id,
          "hacked" as unknown as "resolved"
        )
      );

      // Resolving Critical (25pt) raises score from 52 -> 77
      const afterResolve = await store.updateFindingStatus(
        ownerId,
        crit.id,
        "resolved"
      );
      assert.ok(afterResolve);
      assert.equal(afterResolve.finding.status, "resolved");
      assert.equal(afterResolve.scanRun.score, 77);
      assert.equal(afterResolve.scoreSummary.grade, "C");

      // Marking High (15pt) as false_positive raises score from 77 -> 92
      const afterFp = await store.updateFindingStatus(
        ownerId,
        high.id,
        "false_positive"
      );
      assert.ok(afterFp);
      assert.equal(afterFp.scanRun.score, 92);
      assert.equal(afterFp.scoreSummary.grade, "A");

      // Moving Medium to in_progress still counts toward active deductions (score stays 92)
      const afterInProgress = await store.updateFindingStatus(
        ownerId,
        med.id,
        "in_progress"
      );
      assert.ok(afterInProgress);
      assert.equal(afterInProgress.scanRun.score, 92);

      // Dashboard aggregation across latest domain (92) + repo (92)
      const dashboard = await store.getDashboardSummary(ownerId);
      assert.equal(dashboard.storageMode, "local-json");
      assert.equal(dashboard.verifiedDomainsCount, 1);
      assert.equal(dashboard.connectedReposCount, 1);
      assert.equal(dashboard.totalScansCount, 2);
      assert.equal(dashboard.completedScansCount, 2);
      assert.equal(dashboard.latestAverageScore, 92);
      assert.equal(dashboard.latestGrade, "A");
      assert.equal(dashboard.openCriticalHighCount, 0);
      assert.equal(dashboard.openFindingsBySeverity.medium, 2);
      assert.equal(dashboard.owaspDistribution.length, 1);
      assert.equal(dashboard.owaspDistribution[0].category, "A02:2025");
      assert.equal(dashboard.owaspDistribution[0].count, 2);
      assert.equal(dashboard.scoreTrend.length, 2);
      assert.equal(dashboard.recentScans.length, 2);

      // Empty dashboard for unrelated user
      const otherDashboard = await store.getDashboardSummary(otherUserId);
      assert.equal(otherDashboard.totalScansCount, 0);
      assert.equal(otherDashboard.latestAverageScore, null);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
