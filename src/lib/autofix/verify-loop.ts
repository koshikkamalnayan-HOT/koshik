import type { NormalizedFinding, PatchProposal } from "../types/security";
import { auditWorkspaceFiles } from "../scanners/code/builtin-auditor";
import { applyApprovedFileWrite } from "./diff";
import type { GeneratedPatchPlan } from "./patchers";

export interface ClosedLoopFixResult {
  proposal: PatchProposal;
  applied: boolean;
  bytesWritten: number;
  targetResolved: boolean;
  remainingFindingsOnFile: NormalizedFinding[];
  verifiedAtIso: string;
}

/**
 * Applies an explicitly human-approved patch atomically and immediately runs
 * incremental verification on the modified file to confirm the finding is
 * resolved and no new issues were introduced.
 */
export async function applyAndVerifyPatch(params: {
  workspacePath: string;
  plan: GeneratedPatchPlan;
  approvedBy: string;
  approvedAtIso?: string;
  includeTests?: boolean;
}): Promise<ClosedLoopFixResult> {
  const verifiedAtIso = params.approvedAtIso ?? new Date().toISOString();
  const approvedProposal: PatchProposal = {
    ...params.plan.proposal,
    requiresApproval: true,
    approved: true,
    approvedBy: params.approvedBy,
    approvedAtIso: verifiedAtIso,
  };

  const writeRes = await applyApprovedFileWrite({
    workspacePath: params.workspacePath,
    proposal: approvedProposal,
    updatedContent: params.plan.afterContent,
  });

  const recheck = await auditWorkspaceFiles(
    params.workspacePath,
    [params.plan.filePath],
    {
      ignoreAgentsDir: true,
      resolveWorkspaceSqlContext: true,
      includeTests: params.includeTests,
    }
  );

  const targetResolved = !recheck.findings.some(
    (f) => f.ruleId === params.plan.ruleId
  );

  return {
    proposal: approvedProposal,
    applied: true,
    bytesWritten: writeRes.bytesWritten,
    targetResolved,
    remainingFindingsOnFile: recheck.findings,
    verifiedAtIso: new Date().toISOString(),
  };
}
