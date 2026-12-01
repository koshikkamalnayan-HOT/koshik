import { NextResponse } from "next/server";
import { getRequestOperatorContext } from "@/lib/auth/context";

export async function GET() {
  const { store, userId } = await getRequestOperatorContext();
  const [runs, domains, repos] = await Promise.all([
    store.listScanRuns(userId),
    store.listDomains(userId),
    store.listConnectedRepos(userId),
  ]);

  const domainMap = new Map(domains.map((d) => [d.id, d.domain]));
  const repoMap = new Map(
    repos.map((r) => [r.id, r.repo_full_name_or_path])
  );

  const enrichedRuns = runs.map((run) => ({
    ...run,
    targetLabel:
      run.target_type === "domain"
        ? domainMap.get(run.target_id) ??
          (typeof run.summary_json?.domain === "string"
            ? run.summary_json.domain
            : run.target_id)
        : repoMap.get(run.target_id) ?? run.target_id,
  }));

  return NextResponse.json({
    storageMode: store.mode,
    scans: enrichedRuns,
  });
}
