import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import { generatePatchPlanForFinding } from "@/lib/autofix/patchers";
import {
  RepoAuthorizationError,
  validateLocalWorkspacePath,
} from "@/lib/github";
import type { NormalizedFinding, SecurityToolName } from "@/lib/types/security";

export async function POST(request: Request) {
  let body: { scanRunId?: unknown; findingId?: unknown };
  try {
    body = (await request.json()) as {
      scanRunId?: unknown;
      findingId?: unknown;
    };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  const scanRunId =
    typeof body.scanRunId === "string" ? body.scanRunId.trim() : "";
  const findingId =
    typeof body.findingId === "string" ? body.findingId.trim() : "";

  if (!scanRunId || !findingId) {
    return NextResponse.json(
      { error: "Fields 'scanRunId' and 'findingId' are required." },
      { status: 400 }
    );
  }

  const { store, userId } = await getRequestOperatorContext();
  const scanRun = await store.getScanRunById(scanRunId, userId);
  if (!scanRun) {
    return NextResponse.json(
      { error: "Scan run not found." },
      { status: 404 }
    );
  }

  if (scanRun.target_type !== "repo") {
    return NextResponse.json({
      supported: false,
      reason:
        "Automated workspace patches apply only to authorized local repositories.",
    });
  }

  const repo = await store.getConnectedRepoById(scanRun.target_id, userId);
  if (!repo || repo.provider !== "local") {
    return NextResponse.json(
      {
        supported: false,
        reason:
          "Repository must be registered as an authorized local workspace to preview patches.",
      },
      { status: 403 }
    );
  }

  let validated;
  try {
    validated = await validateLocalWorkspacePath(repo.repo_full_name_or_path);
  } catch (err) {
    if (err instanceof RepoAuthorizationError) {
      return NextResponse.json(
        { error: err.message },
        { status: err.statusCode }
      );
    }
    return NextResponse.json(
      { error: "Failed to validate authorized workspace path." },
      { status: 403 }
    );
  }

  const findings = await store.listFindingsByRunId(scanRun.id, userId);
  const record = findings.find((f) => f.id === findingId);
  if (!record) {
    return NextResponse.json(
      { error: "Finding not found in this scan run." },
      { status: 404 }
    );
  }

  const ev = (record.evidence_json ?? {}) as {
    tool?: SecurityToolName;
    cweId?: string | null;
    description?: string;
    remediationSummary?: string | null;
    maskedSnippet?: string | null;
  };

  const normalizedFinding: NormalizedFinding = {
    id: record.id,
    tool: ev.tool ?? "koshik-builtin",
    ruleId: record.rule_id,
    title: record.title,
    description: ev.description ?? record.title,
    severity: record.severity,
    owasp2025: record.owasp_category ?? undefined,
    cweId: ev.cweId ?? undefined,
    location: {
      file: record.file_path,
      startLine: record.line_start,
    },
    verificationStatus: "confirmed",
    remediationSummary: ev.remediationSummary ?? undefined,
    maskedSnippet: ev.maskedSnippet ?? undefined,
  };

  const plan = await generatePatchPlanForFinding({
    workspacePath: validated.resolvedPath,
    finding: normalizedFinding,
    repository: repo.repo_full_name_or_path,
    targetBranch: repo.default_branch,
  });

  if (!plan) {
    return NextResponse.json({
      supported: false,
      reason:
        "No deterministic auto-patch template is available for this finding (or the file already contains the fix).",
    });
  }

  return NextResponse.json({
    supported: true,
    proposal: plan.proposal,
    summary: plan.summary,
    cliCommand: `node ./bin/koshik.mjs fix "${validated.resolvedPath}" --apply --id ${plan.proposal.proposalId}`,
  });
}
