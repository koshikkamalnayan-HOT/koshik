import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";
import {
  RepoAuthorizationError,
  validateLocalWorkspacePath,
} from "@/lib/github";
import { runCodeScanOrchestrator } from "@/lib/scanners/code/orchestrator";
import { persistCodeScanResult } from "@/lib/scanners/code/report-adapter";

export async function POST(request: Request) {
  let body: { repoId?: unknown };
  try {
    body = (await request.json()) as { repoId?: unknown };
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }

  if (typeof body.repoId !== "string" || !body.repoId.trim()) {
    return NextResponse.json(
      { error: "Field 'repoId' is required." },
      { status: 400 }
    );
  }

  const { store, userId } = await getRequestOperatorContext();
  const repoRecord = await store.getConnectedRepoById(
    body.repoId.trim(),
    userId
  );

  if (!repoRecord) {
    return NextResponse.json(
      {
        error:
          "Repository is not registered or not authorized for the active operator.",
      },
      { status: 403 }
    );
  }

  if (repoRecord.provider !== "local") {
    return NextResponse.json(
      {
        error:
          "Remote GitHub repositories require a local workspace checkout registered via Local Workspace before scanning.",
      },
      { status: 400 }
    );
  }

  let validatedWorkspace;
  try {
    validatedWorkspace = await validateLocalWorkspacePath(
      repoRecord.repo_full_name_or_path
    );
  } catch (error) {
    if (error instanceof RepoAuthorizationError) {
      return NextResponse.json(
        { error: error.message },
        { status: error.statusCode }
      );
    }
    return NextResponse.json(
      { error: "Failed to validate authorized workspace path." },
      { status: 403 }
    );
  }

  try {
    const result = await runCodeScanOrchestrator({
      workspacePath: validatedWorkspace.resolvedPath,
    });

    const { scanRun, findings } = await persistCodeScanResult(store, {
      userId,
      repoRecordId: repoRecord.id,
      repoLabel: repoRecord.repo_full_name_or_path,
      defaultBranch: repoRecord.default_branch,
      result,
    });

    return NextResponse.json(
      {
        scanRun,
        findings,
        scoreSummary: result.scoreSummary,
        toolStatuses: result.toolStatuses,
      },
      { status: 201 }
    );
  } catch (error) {
    const message = (error as Error).message || "Static code scan failed.";
    await store.createScanRun({
      user_id: userId,
      target_type: "repo",
      target_id: repoRecord.id,
      status: "failed",
      score: null,
      completed_at: new Date().toISOString(),
      summary_json: {
        repo: repoRecord.repo_full_name_or_path,
        error: message,
      },
    });
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
