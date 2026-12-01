import type { PatchProposal } from "../types/security";

export interface PullRequestDraft {
  repository: string;
  baseBranch: string;
  headBranch: string;
  title: string;
  body: string;
  filePath: string;
  unifiedDiff: string;
  approvedBy: string;
  approvedAtIso: string;
}

/**
 * Hard defensive guardrail for Part 6:
 * Koshik never pushes commits or generates PR payloads without explicit
 * human approval recorded on the PatchProposal.
 */
export function assertPatchApproved(proposal: PatchProposal): void {
  if (!proposal.requiresApproval) {
    throw new Error("All Koshik patches must enforce requiresApproval=true.");
  }

  if (!proposal.approved || !proposal.approvedBy || !proposal.approvedAtIso) {
    throw new Error(
      `Patch proposal "${proposal.proposalId}" cannot be applied without explicit human approval.`
    );
  }
}

/**
 * Prepares a reviewable GitHub PR draft strictly after approval validation.
 * Actual GitHub API PR submission is implemented in Phase 6.
 */
export function preparePullRequestDraft(
  proposal: PatchProposal
): PullRequestDraft {
  assertPatchApproved(proposal);

  return {
    repository: proposal.repository,
    baseBranch: proposal.targetBranch,
    headBranch: `koshik/fix-${proposal.findingId.replace(/[^a-zA-Z0-9_-]/g, "-")}`,
    title: `fix(security): remediate ${proposal.findingId}`,
    body: [
      `## Koshik Approval-Gated Security Remediation`,
      ``,
      `- **Proposal ID:** ${proposal.proposalId}`,
      `- **Finding ID:** ${proposal.findingId}`,
      `- **Approved By:** ${proposal.approvedBy}`,
      `- **Approved At:** ${proposal.approvedAtIso}`,
      ``,
      `### Rationale`,
      proposal.rationale,
    ].join("\n"),
    filePath: proposal.filePath,
    unifiedDiff: proposal.unifiedDiff,
    approvedBy: proposal.approvedBy!,
    approvedAtIso: proposal.approvedAtIso!,
  };
}
